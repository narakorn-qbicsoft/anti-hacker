/**
 * ThreatShield Notification Service
 * Enterprise-grade multi-channel alert system
 */

const https = require('https');
const http = require('http');

class NotificationService {
  constructor() {
    this.config = {
      line: {
        enabled: false,
        token: process.env.LINE_TOKEN || '',
      },
      telegram: {
        enabled: false,
        botToken: process.env.TELEGRAM_BOT_TOKEN || '',
        chatId: process.env.TELEGRAM_CHAT_ID || '',
      },
      email: {
        enabled: false,
        smtp: {
          host: process.env.SMTP_HOST || 'smtp.gmail.com',
          port: parseInt(process.env.SMTP_PORT) || 587,
          user: process.env.SMTP_USER || '',
          pass: process.env.SMTP_PASS || '',
        },
        to: process.env.ALERT_EMAIL || '',
      },
      webhook: {
        enabled: false,
        url: process.env.WEBHOOK_URL || '',
      },
      // Notification rules
      rules: {
        critical: ['line', 'telegram', 'email', 'webhook'],
        high: ['line', 'telegram'],
        medium: ['line'],
        low: [],
      },
      // Rate limiting (prevent spam)
      rateLimit: {
        maxPerMinute: 10,
        cooldownMinutes: 5,
      },
    };
    
    this.history = [];
    this.rateLimitCounter = 0;
    this.lastReset = Date.now();
    
    // Reset rate limit every minute
    setInterval(() => {
      this.rateLimitCounter = 0;
      this.lastReset = Date.now();
    }, 60000);
  }

  // Configure notification channels
  configure(channel, settings) {
    if (this.config[channel]) {
      this.config[channel] = { ...this.config[channel], ...settings };
      console.log(`[Notification] ${channel} configured:`, settings.enabled ? 'enabled' : 'disabled');
      return true;
    }
    return false;
  }

  // Get current configuration (hide sensitive data)
  getConfig() {
    return {
      line: { enabled: this.config.line.enabled, hasToken: !!this.config.line.token },
      telegram: { enabled: this.config.telegram.enabled, hasBotToken: !!this.config.telegram.botToken },
      email: { enabled: this.config.email.enabled, to: this.config.email.to },
      webhook: { enabled: this.config.webhook.enabled, hasUrl: !!this.config.webhook.url },
      rules: this.config.rules,
    };
  }

  // Check rate limit
  checkRateLimit() {
    if (this.rateLimitCounter >= this.config.rateLimit.maxPerMinute) {
      return false;
    }
    this.rateLimitCounter++;
    return true;
  }

  // Main send method - routes to appropriate channels based on severity
  async send(alert) {
    if (!this.checkRateLimit()) {
      console.log('[Notification] Rate limit exceeded, skipping notification');
      return { success: false, error: 'Rate limit exceeded' };
    }

    const { severity = 'medium', title, message, details = {} } = alert;
    const channels = this.config.rules[severity] || [];
    
    const results = {
      timestamp: new Date().toISOString(),
      severity,
      title,
      channels: {},
    };

    // Send to each enabled channel for this severity
    for (const channel of channels) {
      if (this.config[channel]?.enabled) {
        try {
          switch (channel) {
            case 'line':
              results.channels.line = await this.sendLine(title, message, severity);
              break;
            case 'telegram':
              results.channels.telegram = await this.sendTelegram(title, message, severity, details);
              break;
            case 'email':
              results.channels.email = await this.sendEmail(title, message, severity, details);
              break;
            case 'webhook':
              results.channels.webhook = await this.sendWebhook(alert);
              break;
          }
        } catch (error) {
          results.channels[channel] = { success: false, error: error.message };
        }
      }
    }

    // Store in history
    this.history.unshift(results);
    if (this.history.length > 100) this.history.pop();

    return results;
  }

  // LINE Notify
  async sendLine(title, message, severity) {
    if (!this.config.line.token) {
      return { success: false, error: 'LINE token not configured' };
    }

    const emoji = this.getSeverityEmoji(severity);
    const text = `${emoji} ${title}\n\n${message}\n\n⏰ ${new Date().toLocaleString('th-TH')}`;

    return new Promise((resolve) => {
      const data = `message=${encodeURIComponent(text)}`;
      
      const options = {
        hostname: 'notify-api.line.me',
        path: '/api/notify',
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'Authorization': `Bearer ${this.config.line.token}`,
          'Content-Length': Buffer.byteLength(data),
        },
      };

      const req = https.request(options, (res) => {
        let body = '';
        res.on('data', chunk => body += chunk);
        res.on('end', () => {
          resolve({
            success: res.statusCode === 200,
            statusCode: res.statusCode,
          });
        });
      });

      req.on('error', (e) => resolve({ success: false, error: e.message }));
      req.write(data);
      req.end();
    });
  }

  // Telegram Bot
  async sendTelegram(title, message, severity, details = {}) {
    if (!this.config.telegram.botToken || !this.config.telegram.chatId) {
      return { success: false, error: 'Telegram not configured' };
    }

    const emoji = this.getSeverityEmoji(severity);
    const severityLabel = severity.toUpperCase();
    
    let text = `${emoji} <b>${title}</b>\n\n`;
    text += `🔴 Severity: <code>${severityLabel}</code>\n`;
    text += `📝 ${message}\n\n`;
    
    if (details.ip) text += `🌐 IP: <code>${details.ip}</code>\n`;
    if (details.pid) text += `⚙️ PID: <code>${details.pid}</code>\n`;
    if (details.path) text += `📁 Path: <code>${details.path}</code>\n`;
    
    text += `\n⏰ ${new Date().toLocaleString('th-TH')}`;

    return new Promise((resolve) => {
      const payload = JSON.stringify({
        chat_id: this.config.telegram.chatId,
        text: text,
        parse_mode: 'HTML',
      });

      const options = {
        hostname: 'api.telegram.org',
        path: `/bot${this.config.telegram.botToken}/sendMessage`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
      };

      const req = https.request(options, (res) => {
        let body = '';
        res.on('data', chunk => body += chunk);
        res.on('end', () => {
          try {
            const result = JSON.parse(body);
            resolve({ success: result.ok, messageId: result.result?.message_id });
          } catch {
            resolve({ success: false, error: 'Invalid response' });
          }
        });
      });

      req.on('error', (e) => resolve({ success: false, error: e.message }));
      req.write(payload);
      req.end();
    });
  }

  // Email (simple SMTP - for production use nodemailer)
  async sendEmail(title, message, severity, details = {}) {
    // For now, return a stub - real implementation would use nodemailer
    if (!this.config.email.to) {
      return { success: false, error: 'Email not configured' };
    }

    // Log the email that would be sent
    console.log('[Email Alert]', {
      to: this.config.email.to,
      subject: `[ThreatShield ${severity.toUpperCase()}] ${title}`,
      body: message,
    });

    return { success: true, note: 'Email queued (stub)' };
  }

  // Webhook
  async sendWebhook(alert) {
    if (!this.config.webhook.url) {
      return { success: false, error: 'Webhook URL not configured' };
    }

    return new Promise((resolve) => {
      const url = new URL(this.config.webhook.url);
      const payload = JSON.stringify({
        ...alert,
        timestamp: new Date().toISOString(),
        source: 'ThreatShield',
      });

      const options = {
        hostname: url.hostname,
        port: url.port || (url.protocol === 'https:' ? 443 : 80),
        path: url.pathname,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(payload),
        },
      };

      const protocol = url.protocol === 'https:' ? https : http;
      const req = protocol.request(options, (res) => {
        resolve({ success: res.statusCode >= 200 && res.statusCode < 300 });
      });

      req.on('error', (e) => resolve({ success: false, error: e.message }));
      req.write(payload);
      req.end();
    });
  }

  // Helper: Get emoji for severity
  getSeverityEmoji(severity) {
    const emojis = {
      critical: '🚨',
      high: '⚠️',
      medium: '⚡',
      low: 'ℹ️',
    };
    return emojis[severity] || '📢';
  }

  // Get notification history
  getHistory(limit = 50) {
    return this.history.slice(0, limit);
  }

  // Test notification to all configured channels
  async test() {
    return this.send({
      severity: 'medium',
      title: '🧪 Test Notification',
      message: 'This is a test notification from ThreatShield Security Platform.',
      details: { test: true },
    });
  }

  // Quick alert methods
  async alertCritical(title, message, details = {}) {
    return this.send({ severity: 'critical', title, message, details });
  }

  async alertHigh(title, message, details = {}) {
    return this.send({ severity: 'high', title, message, details });
  }

  async alertMedium(title, message, details = {}) {
    return this.send({ severity: 'medium', title, message, details });
  }

  async alertLow(title, message, details = {}) {
    return this.send({ severity: 'low', title, message, details });
  }
}

module.exports = new NotificationService();
