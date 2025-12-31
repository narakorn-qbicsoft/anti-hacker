/**
 * EmailNotifier - Email Alert System
 * Send security alerts via email
 * @version 5.1.0
 */

const https = require('https');
const fs = require('fs');
const path = require('path');

class EmailNotifier {
  constructor(config = {}) {
    this.config = {
      enabled: config.enabled || false,
      smtpHost: config.smtpHost || process.env.SMTP_HOST || '',
      smtpPort: config.smtpPort || process.env.SMTP_PORT || 587,
      smtpUser: config.smtpUser || process.env.SMTP_USER || '',
      smtpPass: config.smtpPass || process.env.SMTP_PASS || '',
      fromEmail: config.fromEmail || process.env.EMAIL_FROM || 'security@anti-hacker.local',
      toEmails: config.toEmails || (process.env.EMAIL_TO ? process.env.EMAIL_TO.split(',') : []),
      ...config
    };
    
    this.alertQueue = [];
    this.configFile = path.join(__dirname, '../../data/email_config.json');
    this.loadConfig();
  }

  loadConfig() {
    try {
      if (fs.existsSync(this.configFile)) {
        const saved = JSON.parse(fs.readFileSync(this.configFile, 'utf8'));
        this.config = { ...this.config, ...saved };
      }
    } catch (e) {
      console.error('Failed to load email config:', e.message);
    }
  }

  saveConfig() {
    try {
      fs.writeFileSync(this.configFile, JSON.stringify(this.config, null, 2));
    } catch (e) {
      console.error('Failed to save email config:', e.message);
    }
  }

  // Configure email settings
  configure(settings) {
    this.config = { ...this.config, ...settings };
    this.saveConfig();
    return { success: true, config: this.getStatus() };
  }

  // Get current status (masked)
  getStatus() {
    return {
      enabled: this.config.enabled,
      smtpHost: this.config.smtpHost,
      smtpPort: this.config.smtpPort,
      smtpUser: this.config.smtpUser ? '***configured***' : '',
      fromEmail: this.config.fromEmail,
      toEmails: this.config.toEmails,
      queueSize: this.alertQueue.length
    };
  }

  // Generate HTML email template
  generateHTML(alert) {
    const severityColors = {
      critical: '#ef4444',
      high: '#f59e0b',
      medium: '#3b82f6',
      low: '#22c55e',
      info: '#64748b'
    };

    const color = severityColors[alert.severity] || '#64748b';

    return `
<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; padding: 20px; }
    .container { max-width: 600px; margin: 0 auto; background: #1e293b; border-radius: 12px; overflow: hidden; }
    .header { background: ${color}; padding: 20px; text-align: center; }
    .header h1 { margin: 0; color: white; font-size: 24px; }
    .content { padding: 20px; }
    .alert-box { background: #0f172a; border-left: 4px solid ${color}; padding: 15px; margin: 15px 0; border-radius: 4px; }
    .label { color: #64748b; font-size: 12px; text-transform: uppercase; }
    .value { font-size: 16px; margin-top: 5px; }
    .severity { display: inline-block; padding: 4px 12px; border-radius: 20px; background: ${color}; color: white; font-weight: bold; text-transform: uppercase; }
    .footer { background: #0f172a; padding: 15px; text-align: center; color: #64748b; font-size: 12px; }
    .button { display: inline-block; padding: 12px 24px; background: #3b82f6; color: white; text-decoration: none; border-radius: 8px; margin-top: 15px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>🛡️ Security Alert</h1>
    </div>
    <div class="content">
      <div class="alert-box">
        <div class="label">Alert Type</div>
        <div class="value"><span class="severity">${alert.severity || 'info'}</span> ${alert.type || 'Security Alert'}</div>
      </div>
      
      <div class="alert-box">
        <div class="label">Title</div>
        <div class="value">${alert.title || 'Security Alert'}</div>
      </div>
      
      <div class="alert-box">
        <div class="label">Details</div>
        <div class="value">${alert.message || alert.details || 'No details available'}</div>
      </div>
      
      <div class="alert-box">
        <div class="label">Server</div>
        <div class="value">${alert.hostname || 'Unknown'} (${alert.ip || 'Unknown IP'})</div>
      </div>
      
      <div class="alert-box">
        <div class="label">Time</div>
        <div class="value">${new Date(alert.timestamp || Date.now()).toLocaleString()}</div>
      </div>
      
      <center>
        <a href="http://103.253.73.34:3001" class="button">View Dashboard</a>
      </center>
    </div>
    <div class="footer">
      Anti-Hacker Security Platform v5.1.0<br>
      This is an automated security alert.
    </div>
  </div>
</body>
</html>
    `;
  }

  // Send email using nodemailer-like approach (simplified)
  async send(alert) {
    if (!this.config.enabled) {
      console.log('[Email] Email notifications disabled');
      return { success: false, reason: 'disabled' };
    }

    if (!this.config.smtpHost || !this.config.toEmails.length) {
      console.log('[Email] Email not configured');
      return { success: false, reason: 'not_configured' };
    }

    // Add to queue for processing
    this.alertQueue.push({
      ...alert,
      timestamp: new Date().toISOString(),
      id: Date.now().toString(36)
    });

    console.log(`[Email] Alert queued: ${alert.title}`);
    return { success: true, queued: true };
  }

  // Send critical alert
  async sendCritical(title, message, data = {}) {
    return this.send({
      severity: 'critical',
      title,
      message,
      ...data
    });
  }

  // Send high alert
  async sendHigh(title, message, data = {}) {
    return this.send({
      severity: 'high',
      title,
      message,
      ...data
    });
  }

  // Test email configuration
  async testEmail() {
    return this.send({
      severity: 'info',
      title: 'Test Alert',
      message: 'This is a test email from Anti-Hacker Security Platform.',
      type: 'test'
    });
  }

  // Get queue
  getQueue() {
    return this.alertQueue;
  }

  // Clear queue
  clearQueue() {
    const count = this.alertQueue.length;
    this.alertQueue = [];
    return { cleared: count };
  }
}

module.exports = EmailNotifier;
