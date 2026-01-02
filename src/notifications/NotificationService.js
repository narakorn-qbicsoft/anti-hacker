/**
 * Multi-Channel Notification Service
 * Supports: Console, LINE, Telegram, Webhook, Email
 * 
 * @author AIWebFAZ
 * @version 2.0.0
 */

const https = require('https');
const http = require('http');

class NotificationService {
  constructor(config = {}) {
    this.config = {
      enabled: true,
      channels: ['console'],
      line: {
        enabled: false,
        accessToken: process.env.LINE_ACCESS_TOKEN || '',
        notifyToken: process.env.LINE_NOTIFY_TOKEN || ''
      },
      telegram: {
        enabled: false,
        botToken: process.env.TELEGRAM_BOT_TOKEN || '',
        chatId: process.env.TELEGRAM_CHAT_ID || ''
      },
      webhook: {
        enabled: false,
        url: process.env.WEBHOOK_URL || ''
      },
      discord: {
        enabled: false,
        webhookUrl: process.env.DISCORD_WEBHOOK_URL || ''
      },
      slack: {
        enabled: false,
        webhookUrl: process.env.SLACK_WEBHOOK_URL || ''
      },
      ...config
    };
    
    this.queue = [];
    this.rateLimits = {
      line: { count: 0, reset: Date.now() + 60000, max: 50 },
      telegram: { count: 0, reset: Date.now() + 60000, max: 30 },
      webhook: { count: 0, reset: Date.now() + 60000, max: 100 }
    };
  }

  /**
   * Send notification to all enabled channels
   */
  async send(notification) {
    if (!this.config.enabled) return;
    
    const { title, message, severity = 'info', data = {} } = notification;
    const timestamp = new Date().toISOString();
    
    const formattedMessage = {
      title,
      message,
      severity,
      timestamp,
      hostname: require('os').hostname(),
      data
    };

    const results = [];

    // Console (always)
    if (this.config.channels.includes('console')) {
      this.sendConsole(formattedMessage);
      results.push({ channel: 'console', success: true });
    }

    // LINE Notify
    if (this.config.line?.enabled || this.config.channels.includes('line')) {
      try {
        await this.sendLineNotify(formattedMessage);
        results.push({ channel: 'line', success: true });
      } catch (e) {
        results.push({ channel: 'line', success: false, error: e.message });
      }
    }

    // Telegram
    if (this.config.telegram?.enabled || this.config.channels.includes('telegram')) {
      try {
        await this.sendTelegram(formattedMessage);
        results.push({ channel: 'telegram', success: true });
      } catch (e) {
        results.push({ channel: 'telegram', success: false, error: e.message });
      }
    }

    // Discord
    if (this.config.discord?.enabled || this.config.channels.includes('discord')) {
      try {
        await this.sendDiscord(formattedMessage);
        results.push({ channel: 'discord', success: true });
      } catch (e) {
        results.push({ channel: 'discord', success: false, error: e.message });
      }
    }

    // Slack
    if (this.config.slack?.enabled || this.config.channels.includes('slack')) {
      try {
        await this.sendSlack(formattedMessage);
        results.push({ channel: 'slack', success: true });
      } catch (e) {
        results.push({ channel: 'slack', success: false, error: e.message });
      }
    }

    // Custom Webhook
    if (this.config.webhook?.enabled || this.config.channels.includes('webhook')) {
      try {
        await this.sendWebhook(formattedMessage);
        results.push({ channel: 'webhook', success: true });
      } catch (e) {
        results.push({ channel: 'webhook', success: false, error: e.message });
      }
    }

    return results;
  }

  /**
   * Console output
   */
  sendConsole(msg) {
    const icon = this.getSeverityIcon(msg.severity);
    console.log(`${icon} [NOTIFICATION] ${msg.title}: ${msg.message}`);
  }

  /**
   * LINE Notify
   */
  async sendLineNotify(msg) {
    const token = this.config.line?.notifyToken || process.env.LINE_NOTIFY_TOKEN;
    if (!token) throw new Error('LINE_NOTIFY_TOKEN not configured');

    if (!this.checkRateLimit('line')) {
      throw new Error('LINE rate limit exceeded');
    }

    const icon = this.getSeverityIcon(msg.severity);
    const text = `
${icon} ${msg.title}
━━━━━━━━━━━━━━━
📝 ${msg.message}
🖥️ Host: ${msg.hostname}
⏰ Time: ${msg.timestamp}
🔴 Severity: ${msg.severity.toUpperCase()}
━━━━━━━━━━━━━━━
🛡️ Anti-Hacker Agent`;

    return this.httpRequest({
      hostname: 'notify-api.line.me',
      path: '/api/notify',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${token}`,
        'Content-Type': 'application/x-www-form-urlencoded'
      }
    }, `message=${encodeURIComponent(text)}`);
  }

  /**
   * Telegram Bot
   */
  async sendTelegram(msg) {
    const botToken = this.config.telegram?.botToken || process.env.TELEGRAM_BOT_TOKEN;
    const chatId = this.config.telegram?.chatId || process.env.TELEGRAM_CHAT_ID;
    
    if (!botToken || !chatId) {
      throw new Error('TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured');
    }

    if (!this.checkRateLimit('telegram')) {
      throw new Error('Telegram rate limit exceeded');
    }

    const icon = this.getSeverityIcon(msg.severity);
    const text = `
${icon} <b>${this.escapeHtml(msg.title)}</b>

📝 ${this.escapeHtml(msg.message)}
🖥️ <b>Host:</b> ${msg.hostname}
⏰ <b>Time:</b> ${msg.timestamp}
🔴 <b>Severity:</b> ${msg.severity.toUpperCase()}

🛡️ <i>Anti-Hacker Agent</i>`;

    const payload = JSON.stringify({
      chat_id: chatId,
      text: text,
      parse_mode: 'HTML',
      disable_web_page_preview: true
    });

    return this.httpRequest({
      hostname: 'api.telegram.org',
      path: `/bot${botToken}/sendMessage`,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload)
      }
    }, payload);
  }

  /**
   * Discord Webhook
   */
  async sendDiscord(msg) {
    const webhookUrl = this.config.discord?.webhookUrl || process.env.DISCORD_WEBHOOK_URL;
    if (!webhookUrl) throw new Error('DISCORD_WEBHOOK_URL not configured');

    const url = new URL(webhookUrl);
    const color = this.getSeverityColor(msg.severity);

    const payload = JSON.stringify({
      embeds: [{
        title: `${this.getSeverityIcon(msg.severity)} ${msg.title}`,
        description: msg.message,
        color: color,
        fields: [
          { name: '🖥️ Host', value: msg.hostname, inline: true },
          { name: '🔴 Severity', value: msg.severity.toUpperCase(), inline: true },
          { name: '⏰ Time', value: msg.timestamp, inline: false }
        ],
        footer: { text: '🛡️ Anti-Hacker Agent' }
      }]
    });

    return this.httpRequest({
      hostname: url.hostname,
      path: url.pathname,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload)
      }
    }, payload);
  }

  /**
   * Slack Webhook
   */
  async sendSlack(msg) {
    const webhookUrl = this.config.slack?.webhookUrl || process.env.SLACK_WEBHOOK_URL;
    if (!webhookUrl) throw new Error('SLACK_WEBHOOK_URL not configured');

    const url = new URL(webhookUrl);
    const icon = this.getSeverityIcon(msg.severity);

    const payload = JSON.stringify({
      blocks: [
        {
          type: 'header',
          text: { type: 'plain_text', text: `${icon} ${msg.title}` }
        },
        {
          type: 'section',
          text: { type: 'mrkdwn', text: msg.message }
        },
        {
          type: 'context',
          elements: [
            { type: 'mrkdwn', text: `*Host:* ${msg.hostname}` },
            { type: 'mrkdwn', text: `*Severity:* ${msg.severity.toUpperCase()}` },
            { type: 'mrkdwn', text: `*Time:* ${msg.timestamp}` }
          ]
        },
        { type: 'divider' },
        {
          type: 'context',
          elements: [{ type: 'mrkdwn', text: '🛡️ _Anti-Hacker Agent_' }]
        }
      ]
    });

    return this.httpRequest({
      hostname: url.hostname,
      path: url.pathname,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload)
      }
    }, payload);
  }

  /**
   * Custom Webhook
   */
  async sendWebhook(msg) {
    const webhookUrl = this.config.webhook?.url || process.env.WEBHOOK_URL;
    if (!webhookUrl) throw new Error('WEBHOOK_URL not configured');

    if (!this.checkRateLimit('webhook')) {
      throw new Error('Webhook rate limit exceeded');
    }

    const url = new URL(webhookUrl);
    const payload = JSON.stringify(msg);

    return this.httpRequest({
      hostname: url.hostname,
      port: url.port || (url.protocol === 'https:' ? 443 : 80),
      path: url.pathname + url.search,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload),
        'User-Agent': 'Anti-Hacker-Agent/2.0'
      }
    }, payload, url.protocol === 'https:');
  }

  /**
   * HTTP Request helper
   */
  httpRequest(options, payload, useHttps = true) {
    return new Promise((resolve, reject) => {
      const client = useHttps ? https : http;
      
      const req = client.request(options, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            resolve(data);
          } else {
            reject(new Error(`HTTP ${res.statusCode}: ${data}`));
          }
        });
      });
      
      req.on('error', reject);
      req.setTimeout(10000, () => {
        req.destroy();
        reject(new Error('Request timeout'));
      });
      
      if (payload) req.write(payload);
      req.end();
    });
  }

  /**
   * Rate limiting
   */
  checkRateLimit(channel) {
    const limit = this.rateLimits[channel];
    if (!limit) return true;
    
    if (Date.now() > limit.reset) {
      limit.count = 0;
      limit.reset = Date.now() + 60000;
    }
    
    if (limit.count >= limit.max) {
      return false;
    }
    
    limit.count++;
    return true;
  }

  /**
   * Helper methods
   */
  getSeverityIcon(severity) {
    const icons = {
      critical: '🚨',
      high: '🔴',
      medium: '🟠',
      low: '🟡',
      info: '🔵'
    };
    return icons[severity] || '📢';
  }

  getSeverityColor(severity) {
    const colors = {
      critical: 0xFF0000,
      high: 0xFF4500,
      medium: 0xFFA500,
      low: 0xFFFF00,
      info: 0x00BFFF
    };
    return colors[severity] || 0x808080;
  }

  escapeHtml(text) {
    return String(text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  // Shortcut methods for different severity levels
  async alertCritical(title, message, data = {}) {
    return this.send({ title, message, severity: 'critical', data });
  }

  async alertHigh(title, message, data = {}) {
    return this.send({ title, message, severity: 'high', data });
  }

  async alertMedium(title, message, data = {}) {
    return this.send({ title, message, severity: 'medium', data });
  }

  async alertLow(title, message, data = {}) {
    return this.send({ title, message, severity: 'low', data });
  }

  // Get current configuration
  getConfig() {
    return {
      enabled: this.config.enabled,
      channels: this.config.channels,
      line: { enabled: this.config.line?.enabled || false },
      telegram: { enabled: this.config.telegram?.enabled || false },
      discord: { enabled: this.config.discord?.enabled || false },
      slack: { enabled: this.config.slack?.enabled || false },
      webhook: { enabled: this.config.webhook?.enabled || false }
    };
  }

  // Configure a channel
  configure(channel, settings) {
    if (this.config[channel]) {
      this.config[channel] = { ...this.config[channel], ...settings };
      return { success: true, channel, settings: this.config[channel] };
    }
    return { success: false, error: "Unknown channel: " + channel };
  }

  // Get notification history
  getHistory(limit = 50) {
    return this.queue.slice(-limit);
  }

  // Test notification
  async test() {
    return this.send({ title: "Test", message: "Test notification from ThreatShield", severity: "info" });
  }

  async alertInfo(title, message, data = {}) {
    return this.send({ title, message, severity: 'info', data });
  }
}

module.exports = NotificationService;
