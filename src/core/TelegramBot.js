/**
 * TelegramBot - Telegram Alert Bot
 * แจ้งเตือนผ่าน Telegram
 * @version 5.3.0
 */

const fs = require('fs');
const path = require('path');
const https = require('https');

class TelegramBot {
  constructor() {
    this.configFile = path.join(__dirname, '../../data/telegram_config.json');
    this.config = this.loadConfig();
    this.messageQueue = [];
    this.rateLimitDelay = 1000; // 1 second between messages
    this.lastSent = 0;
  }

  loadConfig() {
    try {
      if (fs.existsSync(this.configFile)) {
        return JSON.parse(fs.readFileSync(this.configFile, 'utf8'));
      }
    } catch (e) {}
    return {
      botToken: '',
      chatIds: [],
      enabled: false,
      minSeverity: 'high', // critical, high, medium, low
      quietHours: { start: 23, end: 7 }
    };
  }

  saveConfig() {
    try {
      const dir = path.dirname(this.configFile);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(this.configFile, JSON.stringify(this.config, null, 2));
    } catch (e) {}
  }

  // Configure bot
  configure(options) {
    this.config = { ...this.config, ...options };
    this.saveConfig();
    return { success: true, config: this.getStatus() };
  }

  // Get status (without exposing token)
  getStatus() {
    return {
      enabled: this.config.enabled,
      configured: !!this.config.botToken,
      chatCount: this.config.chatIds.length,
      minSeverity: this.config.minSeverity,
      quietHours: this.config.quietHours
    };
  }

  // Check if should send based on severity and quiet hours
  shouldSend(severity) {
    if (!this.config.enabled || !this.config.botToken) return false;
    
    // Check severity
    const severityOrder = ['low', 'medium', 'high', 'critical'];
    const minIndex = severityOrder.indexOf(this.config.minSeverity);
    const msgIndex = severityOrder.indexOf(severity);
    if (msgIndex < minIndex) return false;
    
    // Check quiet hours (except critical)
    if (severity !== 'critical') {
      const hour = new Date().getHours();
      const { start, end } = this.config.quietHours;
      if (start > end) {
        if (hour >= start || hour < end) return false;
      } else {
        if (hour >= start && hour < end) return false;
      }
    }
    
    return true;
  }

  // Send message via Telegram API
  async sendMessage(chatId, text, options = {}) {
    return new Promise((resolve, reject) => {
      const data = JSON.stringify({
        chat_id: chatId,
        text,
        parse_mode: options.parseMode || 'HTML',
        disable_web_page_preview: true
      });

      const req = https.request({
        hostname: 'api.telegram.org',
        path: `/bot${this.config.botToken}/sendMessage`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data)
        }
      }, (res) => {
        let body = '';
        res.on('data', chunk => body += chunk);
        res.on('end', () => {
          try {
            const result = JSON.parse(body);
            resolve(result);
          } catch (e) {
            reject(e);
          }
        });
      });

      req.on('error', reject);
      req.write(data);
      req.end();
    });
  }

  // Format alert message
  formatAlert(alert) {
    const emoji = {
      critical: '🚨',
      high: '⚠️',
      medium: '📢',
      low: 'ℹ️'
    };

    const e = emoji[alert.severity] || '📢';
    
    return `${e} <b>${alert.title}</b>

<b>Severity:</b> ${alert.severity.toUpperCase()}
<b>Time:</b> ${new Date().toLocaleString()}

${alert.message}

${alert.details ? `<pre>${alert.details}</pre>` : ''}

#AntiHacker #${alert.severity}`;
  }

  // Send alert to all configured chats
  async sendAlert(alert) {
    if (!this.shouldSend(alert.severity)) {
      return { sent: false, reason: 'Filtered by settings' };
    }

    const text = this.formatAlert(alert);
    const results = [];

    for (const chatId of this.config.chatIds) {
      try {
        // Rate limiting
        const now = Date.now();
        const wait = this.lastSent + this.rateLimitDelay - now;
        if (wait > 0) await new Promise(r => setTimeout(r, wait));
        
        const result = await this.sendMessage(chatId, text);
        this.lastSent = Date.now();
        results.push({ chatId, success: result.ok });
      } catch (e) {
        results.push({ chatId, success: false, error: e.message });
      }
    }

    return { sent: true, results };
  }

  // Test connection
  async test() {
    if (!this.config.botToken) {
      return { success: false, error: 'Bot token not configured' };
    }

    try {
      const result = await this.sendMessage(
        this.config.chatIds[0] || '',
        '🧪 <b>Test Message</b>\n\nAnti-Hacker Telegram integration is working!',
        { parseMode: 'HTML' }
      );
      return { success: result.ok, result };
    } catch (e) {
      return { success: false, error: e.message };
    }
  }

  // Add chat ID
  addChat(chatId) {
    if (!this.config.chatIds.includes(chatId)) {
      this.config.chatIds.push(chatId);
      this.saveConfig();
    }
    return { success: true, chatIds: this.config.chatIds };
  }

  // Remove chat ID
  removeChat(chatId) {
    this.config.chatIds = this.config.chatIds.filter(id => id !== chatId);
    this.saveConfig();
    return { success: true, chatIds: this.config.chatIds };
  }

  // Quick alert methods
  async alertCritical(title, message, details = '') {
    return this.sendAlert({ severity: 'critical', title, message, details });
  }

  async alertHigh(title, message, details = '') {
    return this.sendAlert({ severity: 'high', title, message, details });
  }

  async alertMedium(title, message, details = '') {
    return this.sendAlert({ severity: 'medium', title, message, details });
  }
}

module.exports = TelegramBot;
