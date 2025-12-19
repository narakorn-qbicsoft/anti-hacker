/**
 * AlertNotifier - Multi-Channel Alert System
 * 
 * Channels: Email, Slack, Discord, Line, Telegram, Webhook
 * Features: Rate limiting, deduplication, escalation, templates
 */

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const EventEmitter = require('events');

class AlertNotifier extends EventEmitter {
  constructor(options = {}) {
    super();
    
    this.dataPath = options.dataPath || '/home/tom/anti-hacker/data/alerts';
    this.configPath = path.join(this.dataPath, 'notifier_config.json');
    this.historyPath = path.join(this.dataPath, 'notification_history.json');
    
    // Ensure directories exist
    if (!fs.existsSync(this.dataPath)) {
      fs.mkdirSync(this.dataPath, { recursive: true });
    }
    
    // Load or create config
    this.config = this.loadConfig();
    
    // Notification history for deduplication
    this.history = this.loadHistory();
    
    // Rate limiting
    this.rateLimits = new Map(); // channel -> { count, resetTime }
    
    // Alert queue for batching
    this.alertQueue = [];
    this.batchTimeout = null;
    
    // Statistics
    this.stats = {
      totalSent: 0,
      byChannel: {},
      bySeverity: {},
      errors: 0,
      rateLimited: 0,
      deduplicated: 0
    };
    
    console.log('[AlertNotifier] Initialized with', Object.keys(this.config.channels).filter(c => this.config.channels[c].enabled).length, 'active channels');
  }
  
  loadConfig() {
    const defaultConfig = {
      channels: {
        email: {
          enabled: false,
          type: 'smtp',
          smtp: {
            host: 'smtp.gmail.com',
            port: 587,
            secure: false,
            user: '',
            pass: ''
          },
          from: 'security@yourdomain.com',
          to: ['admin@yourdomain.com'],
          cc: [],
          minSeverity: 'medium'
        },
        slack: {
          enabled: false,
          webhookUrl: '',
          channel: '#security-alerts',
          username: 'ThreatShield',
          iconEmoji: ':shield:',
          minSeverity: 'low'
        },
        discord: {
          enabled: false,
          webhookUrl: '',
          username: 'ThreatShield Security',
          avatarUrl: '',
          minSeverity: 'low'
        },
        line: {
          enabled: false,
          accessToken: '',
          minSeverity: 'medium'
        },
        telegram: {
          enabled: false,
          botToken: '',
          chatId: '',
          minSeverity: 'low'
        },
        webhook: {
          enabled: false,
          url: '',
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          authType: 'none', // none, bearer, basic
          authToken: '',
          minSeverity: 'low'
        }
      },
      rules: {
        rateLimit: {
          enabled: true,
          maxPerMinute: 10,
          maxPerHour: 100
        },
        deduplication: {
          enabled: true,
          windowMinutes: 30
        },
        batching: {
          enabled: false,
          intervalSeconds: 60,
          maxBatchSize: 10
        },
        escalation: {
          enabled: true,
          rules: [
            { severity: 'critical', channels: ['email', 'slack', 'telegram'], immediate: true },
            { severity: 'high', channels: ['slack', 'discord'], immediate: true },
            { severity: 'medium', channels: ['slack'], immediate: false },
            { severity: 'low', channels: ['discord'], immediate: false }
          ]
        },
        quietHours: {
          enabled: false,
          start: '22:00',
          end: '08:00',
          timezone: 'Asia/Bangkok',
          exceptSeverities: ['critical']
        }
      },
      templates: {
        default: {
          title: '�� Security Alert: {{severity}} - {{type}}',
          body: `**Alert Details**
━━━━━━━━━━━━━━━━━━━━
**Type:** {{type}}
**Severity:** {{severity}}
**Source:** {{source}}
**Time:** {{timestamp}}

**Description:**
{{description}}

**Details:**
{{details}}

━━━━━━━━━━━━━━━━━━━━
ThreatShield Security Platform`
        }
      }
    };
    
    if (fs.existsSync(this.configPath)) {
      try {
        const saved = JSON.parse(fs.readFileSync(this.configPath, 'utf8'));
        return { ...defaultConfig, ...saved };
      } catch (e) {
        console.error('[AlertNotifier] Error loading config:', e.message);
      }
    }
    
    this.saveConfig(defaultConfig);
    return defaultConfig;
  }
  
  saveConfig(config = this.config) {
    fs.writeFileSync(this.configPath, JSON.stringify(config, null, 2));
  }
  
  loadHistory() {
    if (fs.existsSync(this.historyPath)) {
      try {
        return JSON.parse(fs.readFileSync(this.historyPath, 'utf8'));
      } catch (e) {
        return [];
      }
    }
    return [];
  }
  
  saveHistory() {
    // Keep only last 24 hours
    const cutoff = Date.now() - 24 * 60 * 60 * 1000;
    this.history = this.history.filter(h => h.timestamp > cutoff);
    fs.writeFileSync(this.historyPath, JSON.stringify(this.history.slice(-1000), null, 2));
  }
  
  /**
   * Send alert to all configured channels
   */
  async sendAlert(alert) {
    const {
      type = 'security_alert',
      severity = 'medium',
      title = 'Security Alert',
      description = '',
      details = {},
      source = 'ThreatShield',
      timestamp = new Date().toISOString(),
      metadata = {}
    } = alert;
    
    // Check deduplication
    if (this.isDuplicate(alert)) {
      this.stats.deduplicated++;
      console.log('[AlertNotifier] Alert deduplicated:', title);
      return { success: false, reason: 'deduplicated' };
    }
    
    // Check quiet hours
    if (this.isQuietHours() && !this.config.rules.quietHours.exceptSeverities.includes(severity)) {
      console.log('[AlertNotifier] Quiet hours, alert queued:', title);
      this.queueAlert(alert);
      return { success: true, queued: true };
    }
    
    // Get channels based on escalation rules
    const channels = this.getChannelsForSeverity(severity);
    
    const results = {
      success: true,
      channels: {},
      timestamp: new Date().toISOString()
    };
    
    // Send to each channel
    for (const channel of channels) {
      if (!this.config.channels[channel]?.enabled) continue;
      
      // Check rate limit
      if (this.isRateLimited(channel)) {
        this.stats.rateLimited++;
        results.channels[channel] = { success: false, reason: 'rate_limited' };
        continue;
      }
      
      try {
        const result = await this.sendToChannel(channel, {
          type, severity, title, description, details, source, timestamp, metadata
        });
        results.channels[channel] = result;
        
        if (result.success) {
          this.stats.totalSent++;
          this.stats.byChannel[channel] = (this.stats.byChannel[channel] || 0) + 1;
          this.stats.bySeverity[severity] = (this.stats.bySeverity[severity] || 0) + 1;
          this.updateRateLimit(channel);
        }
      } catch (error) {
        this.stats.errors++;
        results.channels[channel] = { success: false, error: error.message };
      }
    }
    
    // Record in history
    this.history.push({
      timestamp: Date.now(),
      alert: { type, severity, title },
      results
    });
    this.saveHistory();
    
    this.emit('alert_sent', { alert, results });
    
    return results;
  }
  
  /**
   * Send to specific channel
   */
  async sendToChannel(channel, alert) {
    switch (channel) {
      case 'email':
        return this.sendEmail(alert);
      case 'slack':
        return this.sendSlack(alert);
      case 'discord':
        return this.sendDiscord(alert);
      case 'line':
        return this.sendLine(alert);
      case 'telegram':
        return this.sendTelegram(alert);
      case 'webhook':
        return this.sendWebhook(alert);
      default:
        return { success: false, error: 'Unknown channel' };
    }
  }
  
  /**
   * Send Email via sendmail/SMTP
   */
  async sendEmail(alert) {
    const config = this.config.channels.email;
    
    const severityEmoji = {
      critical: '🔴',
      high: '🟠',
      medium: '🟡',
      low: '🟢',
      info: '🔵'
    };
    
    const subject = `${severityEmoji[alert.severity] || '⚪'} [${alert.severity.toUpperCase()}] ${alert.title}`;
    
    const body = `
<!DOCTYPE html>
<html>
<head>
  <style>
    body { font-family: Arial, sans-serif; background: #f5f5f5; padding: 20px; }
    .container { max-width: 600px; margin: 0 auto; background: white; border-radius: 10px; overflow: hidden; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
    .header { background: ${alert.severity === 'critical' ? '#dc3545' : alert.severity === 'high' ? '#fd7e14' : alert.severity === 'medium' ? '#ffc107' : '#28a745'}; color: white; padding: 20px; text-align: center; }
    .header h1 { margin: 0; font-size: 24px; }
    .content { padding: 20px; }
    .field { margin-bottom: 15px; }
    .label { font-weight: bold; color: #666; font-size: 12px; text-transform: uppercase; }
    .value { margin-top: 5px; font-size: 14px; }
    .details { background: #f8f9fa; padding: 15px; border-radius: 5px; font-family: monospace; font-size: 12px; }
    .footer { background: #f8f9fa; padding: 15px; text-align: center; font-size: 12px; color: #666; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>${severityEmoji[alert.severity]} Security Alert</h1>
      <p style="margin: 5px 0 0 0; opacity: 0.9;">${alert.severity.toUpperCase()} Severity</p>
    </div>
    <div class="content">
      <div class="field">
        <div class="label">Alert Type</div>
        <div class="value">${alert.type}</div>
      </div>
      <div class="field">
        <div class="label">Title</div>
        <div class="value">${alert.title}</div>
      </div>
      <div class="field">
        <div class="label">Description</div>
        <div class="value">${alert.description}</div>
      </div>
      <div class="field">
        <div class="label">Source</div>
        <div class="value">${alert.source}</div>
      </div>
      <div class="field">
        <div class="label">Time</div>
        <div class="value">${new Date(alert.timestamp).toLocaleString('th-TH', { timeZone: 'Asia/Bangkok' })}</div>
      </div>
      <div class="field">
        <div class="label">Details</div>
        <div class="details"><pre>${JSON.stringify(alert.details, null, 2)}</pre></div>
      </div>
    </div>
    <div class="footer">
      ThreatShield Security Platform | ${new Date().toISOString()}
    </div>
  </div>
</body>
</html>`;

    try {
      // Try using sendmail if available
      const toList = config.to.join(',');
      const mailContent = `To: ${toList}
From: ${config.from}
Subject: ${subject}
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

${body}`;
      
      fs.writeFileSync('/tmp/mail_content.txt', mailContent);
      execSync(`cat /tmp/mail_content.txt | sendmail -t 2>/dev/null || echo "sendmail not available"`, { timeout: 10000 });
      
      return { success: true, method: 'sendmail', recipients: config.to.length };
    } catch (error) {
      console.log('[AlertNotifier] Email error (sendmail not configured):', error.message);
      return { success: false, error: error.message, note: 'Configure SMTP for email alerts' };
    }
  }
  
  /**
   * Send Slack notification
   */
  async sendSlack(alert) {
    const config = this.config.channels.slack;
    
    if (!config.webhookUrl) {
      return { success: false, error: 'Webhook URL not configured' };
    }
    
    const colorMap = {
      critical: '#dc3545',
      high: '#fd7e14',
      medium: '#ffc107',
      low: '#28a745',
      info: '#17a2b8'
    };
    
    const payload = {
      channel: config.channel,
      username: config.username,
      icon_emoji: config.iconEmoji,
      attachments: [{
        color: colorMap[alert.severity] || '#6c757d',
        title: `🚨 ${alert.title}`,
        text: alert.description,
        fields: [
          { title: 'Severity', value: alert.severity.toUpperCase(), short: true },
          { title: 'Type', value: alert.type, short: true },
          { title: 'Source', value: alert.source, short: true },
          { title: 'Time', value: new Date(alert.timestamp).toLocaleString('th-TH'), short: true }
        ],
        footer: 'ThreatShield Security Platform',
        ts: Math.floor(Date.now() / 1000)
      }]
    };
    
    if (Object.keys(alert.details).length > 0) {
      payload.attachments[0].fields.push({
        title: 'Details',
        value: '```' + JSON.stringify(alert.details, null, 2).substring(0, 500) + '```',
        short: false
      });
    }
    
    return this.sendWebhookRequest(config.webhookUrl, payload);
  }
  
  /**
   * Send Discord notification
   */
  async sendDiscord(alert) {
    const config = this.config.channels.discord;
    
    if (!config.webhookUrl) {
      return { success: false, error: 'Webhook URL not configured' };
    }
    
    const colorMap = {
      critical: 0xdc3545,
      high: 0xfd7e14,
      medium: 0xffc107,
      low: 0x28a745,
      info: 0x17a2b8
    };
    
    const payload = {
      username: config.username,
      avatar_url: config.avatarUrl,
      embeds: [{
        title: `🚨 ${alert.title}`,
        description: alert.description,
        color: colorMap[alert.severity] || 0x6c757d,
        fields: [
          { name: 'Severity', value: alert.severity.toUpperCase(), inline: true },
          { name: 'Type', value: alert.type, inline: true },
          { name: 'Source', value: alert.source, inline: true }
        ],
        footer: { text: 'ThreatShield Security Platform' },
        timestamp: alert.timestamp
      }]
    };
    
    if (Object.keys(alert.details).length > 0) {
      payload.embeds[0].fields.push({
        name: 'Details',
        value: '```json\n' + JSON.stringify(alert.details, null, 2).substring(0, 500) + '\n```',
        inline: false
      });
    }
    
    return this.sendWebhookRequest(config.webhookUrl, payload);
  }
  
  /**
   * Send Line notification
   */
  async sendLine(alert) {
    const config = this.config.channels.line;
    
    if (!config.accessToken) {
      return { success: false, error: 'Access token not configured' };
    }
    
    const message = `🚨 Security Alert
━━━━━━━━━━━━━━━
⚠️ ${alert.severity.toUpperCase()}: ${alert.title}

📋 Type: ${alert.type}
📍 Source: ${alert.source}
🕐 Time: ${new Date(alert.timestamp).toLocaleString('th-TH')}

📝 ${alert.description}
━━━━━━━━━━━━━━━
ThreatShield Security`;

    return this.sendWebhookRequest('https://notify-api.line.me/api/notify', 
      `message=${encodeURIComponent(message)}`,
      {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Authorization': `Bearer ${config.accessToken}`
      }
    );
  }
  
  /**
   * Send Telegram notification
   */
  async sendTelegram(alert) {
    const config = this.config.channels.telegram;
    
    if (!config.botToken || !config.chatId) {
      return { success: false, error: 'Bot token or chat ID not configured' };
    }
    
    const severityEmoji = {
      critical: '🔴',
      high: '🟠',
      medium: '🟡',
      low: '🟢',
      info: '🔵'
    };
    
    const text = `${severityEmoji[alert.severity]} *Security Alert*

*${alert.title}*

📋 *Type:* ${alert.type}
⚠️ *Severity:* ${alert.severity.toUpperCase()}
📍 *Source:* ${alert.source}
🕐 *Time:* ${new Date(alert.timestamp).toLocaleString('th-TH')}

📝 ${alert.description}

\`\`\`
${JSON.stringify(alert.details, null, 2).substring(0, 500)}
\`\`\``;

    const url = `https://api.telegram.org/bot${config.botToken}/sendMessage`;
    
    return this.sendWebhookRequest(url, {
      chat_id: config.chatId,
      text: text,
      parse_mode: 'Markdown'
    });
  }
  
  /**
   * Send custom webhook
   */
  async sendWebhook(alert) {
    const config = this.config.channels.webhook;
    
    if (!config.url) {
      return { success: false, error: 'Webhook URL not configured' };
    }
    
    const headers = { ...config.headers };
    
    if (config.authType === 'bearer') {
      headers['Authorization'] = `Bearer ${config.authToken}`;
    } else if (config.authType === 'basic') {
      headers['Authorization'] = `Basic ${Buffer.from(config.authToken).toString('base64')}`;
    }
    
    const payload = {
      event: 'security_alert',
      alert: {
        type: alert.type,
        severity: alert.severity,
        title: alert.title,
        description: alert.description,
        details: alert.details,
        source: alert.source,
        timestamp: alert.timestamp
      },
      metadata: {
        platform: 'ThreatShield',
        version: '3.0',
        sentAt: new Date().toISOString()
      }
    };
    
    return this.sendWebhookRequest(config.url, payload, headers, config.method);
  }
  
  /**
   * Generic webhook request
   */
  sendWebhookRequest(url, data, headers = {}, method = 'POST') {
    return new Promise((resolve) => {
      try {
        const urlObj = new URL(url);
        const isHttps = urlObj.protocol === 'https:';
        const lib = isHttps ? https : http;
        
        const postData = typeof data === 'string' ? data : JSON.stringify(data);
        
        const options = {
          hostname: urlObj.hostname,
          port: urlObj.port || (isHttps ? 443 : 80),
          path: urlObj.pathname + urlObj.search,
          method: method,
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': Buffer.byteLength(postData),
            'User-Agent': 'ThreatShield/3.0',
            ...headers
          },
          timeout: 10000
        };
        
        const req = lib.request(options, (res) => {
          let body = '';
          res.on('data', chunk => body += chunk);
          res.on('end', () => {
            if (res.statusCode >= 200 && res.statusCode < 300) {
              resolve({ success: true, statusCode: res.statusCode });
            } else {
              resolve({ success: false, statusCode: res.statusCode, body });
            }
          });
        });
        
        req.on('error', (error) => {
          resolve({ success: false, error: error.message });
        });
        
        req.on('timeout', () => {
          req.destroy();
          resolve({ success: false, error: 'Request timeout' });
        });
        
        req.write(postData);
        req.end();
      } catch (error) {
        resolve({ success: false, error: error.message });
      }
    });
  }
  
  /**
   * Check if alert is duplicate
   */
  isDuplicate(alert) {
    if (!this.config.rules.deduplication.enabled) return false;
    
    const windowMs = this.config.rules.deduplication.windowMinutes * 60 * 1000;
    const cutoff = Date.now() - windowMs;
    
    const key = `${alert.type}:${alert.severity}:${alert.title}`;
    
    return this.history.some(h => 
      h.timestamp > cutoff && 
      `${h.alert.type}:${h.alert.severity}:${h.alert.title}` === key
    );
  }
  
  /**
   * Check rate limiting
   */
  isRateLimited(channel) {
    if (!this.config.rules.rateLimit.enabled) return false;
    
    const now = Date.now();
    const limit = this.rateLimits.get(channel);
    
    if (!limit || now > limit.resetTime) {
      return false;
    }
    
    return limit.count >= this.config.rules.rateLimit.maxPerMinute;
  }
  
  updateRateLimit(channel) {
    const now = Date.now();
    const limit = this.rateLimits.get(channel);
    
    if (!limit || now > limit.resetTime) {
      this.rateLimits.set(channel, { count: 1, resetTime: now + 60000 });
    } else {
      limit.count++;
    }
  }
  
  /**
   * Check quiet hours
   */
  isQuietHours() {
    if (!this.config.rules.quietHours.enabled) return false;
    
    const now = new Date();
    const hours = now.getHours();
    const minutes = now.getMinutes();
    const currentTime = hours * 60 + minutes;
    
    const [startH, startM] = this.config.rules.quietHours.start.split(':').map(Number);
    const [endH, endM] = this.config.rules.quietHours.end.split(':').map(Number);
    
    const startTime = startH * 60 + startM;
    const endTime = endH * 60 + endM;
    
    if (startTime > endTime) {
      return currentTime >= startTime || currentTime < endTime;
    }
    return currentTime >= startTime && currentTime < endTime;
  }
  
  /**
   * Get channels for severity
   */
  getChannelsForSeverity(severity) {
    const rule = this.config.rules.escalation.rules.find(r => r.severity === severity);
    return rule ? rule.channels : ['slack'];
  }
  
  /**
   * Queue alert for batching
   */
  queueAlert(alert) {
    this.alertQueue.push(alert);
    
    if (!this.batchTimeout && this.config.rules.batching.enabled) {
      this.batchTimeout = setTimeout(() => {
        this.processBatch();
      }, this.config.rules.batching.intervalSeconds * 1000);
    }
  }
  
  /**
   * Process queued alerts
   */
  async processBatch() {
    this.batchTimeout = null;
    
    if (this.alertQueue.length === 0) return;
    
    const batch = this.alertQueue.splice(0, this.config.rules.batching.maxBatchSize);
    
    // Send batch summary
    await this.sendAlert({
      type: 'batch_summary',
      severity: 'medium',
      title: `Alert Batch: ${batch.length} alerts`,
      description: `${batch.length} alerts were batched during quiet hours`,
      details: {
        alerts: batch.map(a => ({ type: a.type, severity: a.severity, title: a.title }))
      }
    });
  }
  
  /**
   * Configure a channel
   */
  configureChannel(channel, settings) {
    if (!this.config.channels[channel]) {
      return { success: false, error: 'Unknown channel' };
    }
    
    this.config.channels[channel] = {
      ...this.config.channels[channel],
      ...settings
    };
    
    this.saveConfig();
    
    return { success: true, channel, settings: this.config.channels[channel] };
  }
  
  /**
   * Test channel
   */
  async testChannel(channel) {
    const testAlert = {
      type: 'test',
      severity: 'info',
      title: 'Test Alert from ThreatShield',
      description: 'This is a test notification to verify your channel configuration.',
      details: { test: true, timestamp: new Date().toISOString() },
      source: 'ThreatShield Test'
    };
    
    return this.sendToChannel(channel, testAlert);
  }
  
  /**
   * Get notification stats
   */
  getStats() {
    return {
      ...this.stats,
      channels: Object.entries(this.config.channels).map(([name, config]) => ({
        name,
        enabled: config.enabled,
        minSeverity: config.minSeverity,
        sent: this.stats.byChannel[name] || 0
      })),
      recentHistory: this.history.slice(-20).reverse(),
      queueSize: this.alertQueue.length
    };
  }
  
  /**
   * Get config (masked)
   */
  getConfig() {
    const masked = JSON.parse(JSON.stringify(this.config));
    
    // Mask sensitive data
    for (const [name, config] of Object.entries(masked.channels)) {
      if (config.webhookUrl) config.webhookUrl = config.webhookUrl ? '***configured***' : '';
      if (config.accessToken) config.accessToken = config.accessToken ? '***configured***' : '';
      if (config.botToken) config.botToken = config.botToken ? '***configured***' : '';
      if (config.authToken) config.authToken = config.authToken ? '***configured***' : '';
      if (config.smtp?.pass) config.smtp.pass = config.smtp.pass ? '***configured***' : '';
    }
    
    return masked;
  }
}

module.exports = AlertNotifier;
