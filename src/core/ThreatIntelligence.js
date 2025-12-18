/**
 * ThreatIntelligence.js - Global Threat Intelligence Feed
 */
const fs = require('fs');
const path = require('path');

class ThreatIntelligence {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/threat-intel');
    this.ipReputation = new Map();
    this.knownBadActors = new Set();
    this.torExitNodes = new Set();
    this.stats = { totalIPs: 0, maliciousIPs: 0, feedsActive: 0, lastUpdate: null };
    
    if (!fs.existsSync(this.dataDir)) fs.mkdirSync(this.dataDir, { recursive: true });
    this.loadLocalThreats();
    console.log('[ThreatIntel] Threat Intelligence engine started');
  }
  
  async loadLocalThreats() {
    try {
      const { execSync } = require('child_process');
      const output = execSync('fail2ban-client status sshd 2>/dev/null || echo ""', { encoding: 'utf8', timeout: 5000 });
      const bannedMatch = output.match(/Banned IP list:\s*(.+)/);
      if (bannedMatch) {
        const ips = bannedMatch[1].trim().split(/\s+/);
        ips.forEach(ip => {
          if (this.isValidIP(ip)) {
            this.knownBadActors.add(ip);
            this.ipReputation.set(ip, { score: 90, tags: ['fail2ban-banned'], lastSeen: new Date().toISOString() });
          }
        });
      }
      this.stats.maliciousIPs = this.knownBadActors.size;
      this.stats.totalIPs = this.ipReputation.size;
      console.log('[ThreatIntel] Loaded ' + this.knownBadActors.size + ' banned IPs from fail2ban');
    } catch (err) {}
  }
  
  checkIP(ip) {
    if (!this.isValidIP(ip)) return { score: 0, threat: 'none', details: 'Invalid IP' };
    const rep = this.ipReputation.get(ip);
    const isBadActor = this.knownBadActors.has(ip);
    const isTor = this.torExitNodes.has(ip);
    let score = rep?.score || 0;
    const tags = rep?.tags || [];
    
    if (isBadActor) { score = Math.max(score, 90); if (!tags.includes('Known Bad Actor')) tags.push('Known Bad Actor'); }
    if (isTor) { score = Math.max(score, 60); if (!tags.includes('TOR')) tags.push('TOR'); }
    
    let threat = 'none', recommendation = 'Allow';
    if (score >= 80) { threat = 'critical'; recommendation = 'Block immediately'; }
    else if (score >= 60) { threat = 'high'; recommendation = 'Block or rate-limit'; }
    else if (score >= 40) { threat = 'medium'; recommendation = 'Monitor closely'; }
    else if (score >= 20) { threat = 'low'; recommendation = 'Log and allow'; }
    
    return { ip, score, threat, recommendation, tags, isTor, isBadActor, isLocalThreat: isBadActor, inDatabase: !!rep };
  }
  
  checkMultipleIPs(ips) { return ips.map(ip => this.checkIP(ip)); }
  
  reportIP(ip, reason, severity = 5) {
    if (!this.isValidIP(ip)) return false;
    const existing = this.ipReputation.get(ip) || { score: 0, tags: [], reports: [] };
    existing.score = Math.min(100, existing.score + (severity * 5));
    existing.tags.push(reason);
    existing.reports = existing.reports || [];
    existing.reports.push({ reason, severity, timestamp: new Date().toISOString() });
    existing.lastSeen = new Date().toISOString();
    this.ipReputation.set(ip, existing);
    this.stats.totalIPs = this.ipReputation.size;
    return true;
  }
  
  getStats() { return { ...this.stats, torExitNodes: this.torExitNodes.size }; }
  
  getTopThreats(limit = 20) {
    const threats = [];
    this.ipReputation.forEach((info, ip) => { if (info.score >= 50) threats.push({ ip, ...info }); });
    return threats.sort((a, b) => b.score - a.score).slice(0, limit);
  }
  
  search(query) {
    const results = [];
    this.ipReputation.forEach((info, ip) => {
      if (ip.includes(query) || info.tags.some(t => t.toLowerCase().includes(query.toLowerCase()))) {
        results.push({ ip, ...info });
      }
    });
    return results.slice(0, 50);
  }
  
  isValidIP(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return false;
    return parts.every(p => { const n = parseInt(p, 10); return n >= 0 && n <= 255; });
  }
}

module.exports = ThreatIntelligence;
