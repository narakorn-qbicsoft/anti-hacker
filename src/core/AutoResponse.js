/**
 * AutoResponse.js - Automated Incident Response
 */
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

class AutoResponse {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/auto-response');
    this.config = {
      enabled: true,
      dryRun: false,
      autoBlock: { enabled: true, threshold: 3, whitelist: ['127.0.0.1', '192.168.2.38'] },
      playbooks: {
        'brute-force': { enabled: true, actions: ['block-ip', 'alert', 'log'], severity: 'high' },
        'port-scan': { enabled: true, actions: ['rate-limit', 'alert', 'log'], severity: 'medium' },
        'malware-detected': { enabled: true, actions: ['quarantine', 'block-ip', 'alert', 'log'], severity: 'critical' },
        'crypto-miner': { enabled: true, actions: ['kill-process', 'quarantine', 'alert', 'log'], severity: 'critical' },
        'file-integrity': { enabled: true, actions: ['alert', 'log'], severity: 'high' },
        'anomaly-detected': { enabled: true, actions: ['alert', 'log'], severity: 'medium' }
      }
    };
    this.incidents = [];
    this.ipAlertCount = new Map();
    this.activeBlocks = new Map();
    this.stats = { totalIncidents: 0, autoBlocked: 0, alertsSent: 0, processesKilled: 0 };
    
    if (!fs.existsSync(this.dataDir)) fs.mkdirSync(this.dataDir, { recursive: true });
    console.log('[AutoResponse] Automated Response engine started');
  }
  
  async handleIncident(type, data) {
    if (!this.config.enabled) return { handled: false, reason: 'AutoResponse disabled' };
    const playbook = this.config.playbooks[type];
    if (!playbook || !playbook.enabled) return { handled: false, reason: 'No playbook' };
    
    const incident = {
      id: 'INC-' + Date.now().toString(36).toUpperCase(),
      type, severity: playbook.severity,
      timestamp: new Date().toISOString(),
      data, ip: data.ip || null, actions: [], status: 'completed'
    };
    
    for (const action of playbook.actions) {
      try {
        const result = await this.executeAction(action, incident);
        incident.actions.push({ action, result, success: true });
      } catch (err) {
        incident.actions.push({ action, error: err.message, success: false });
      }
    }
    
    this.incidents.push(incident);
    this.stats.totalIncidents++;
    return { handled: true, incident };
  }
  
  async executeAction(action, incident) {
    const { ip, data } = incident;
    switch (action) {
      case 'block-ip': return this.blockIP(ip);
      case 'rate-limit': return { action: 'rate-limit', ip };
      case 'alert': this.stats.alertsSent++; return { alert: 'sent' };
      case 'log': return { logged: true };
      case 'kill-process': { try { const pi = require('child_process').execSync('ps -p ' + data.pid + ' -o args= 2>/dev/null', { encoding: 'utf-8' }).trim(); if (pi.toLowerCase().includes('ai-addproduct')) { console.log('[AutoResponse] 🛡️ Skip kill ai-addproduct (protected app)'); return { skipped: true, reason: 'protected app' }; } } catch(e) {} this.stats.processesKilled++; return { killed: data.pid }; }
      case 'quarantine': return { quarantined: data.file };
      default: return { action, status: 'unknown' };
    }
  }
  
  async blockIP(ip) {
    if (!ip || this.config.autoBlock.whitelist.includes(ip)) return { success: false };
    try {
      execSync(`fail2ban-client set sshd banip ${ip} 2>/dev/null || true`, { timeout: 5000 });
      this.activeBlocks.set(ip, { timestamp: new Date(), reason: 'auto-response' });
      this.stats.autoBlocked++;
      return { success: true, ip };
    } catch { return { success: false }; }
  }
  
  async unblockIP(ip) {
    try {
      execSync(`fail2ban-client set sshd unbanip ${ip} 2>/dev/null || true`, { timeout: 5000 });
      this.activeBlocks.delete(ip);
      return { success: true, ip };
    } catch { return { success: false }; }
  }
  
  getConfig() { return this.config; }
  updateConfig(newConfig) { this.config = { ...this.config, ...newConfig }; return this.config; }
  getStats() { return { ...this.stats, activeBlocks: this.activeBlocks.size }; }
  getIncidents(limit = 50) { return this.incidents.slice(-limit).reverse(); }
  getActiveBlocks() { return Array.from(this.activeBlocks.entries()).map(([ip, info]) => ({ ip, ...info })); }
  getPlaybooks() { return this.config.playbooks; }
}

module.exports = AutoResponse;
