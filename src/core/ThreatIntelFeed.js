/**
 * ThreatIntelFeed - External Threat Intelligence Integration
 * Fetch IOCs from public feeds
 * @version 5.1.0
 */

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');

class ThreatIntelFeed {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/threat-intel');
    this.iocCache = {
      maliciousIPs: new Set(),
      maliciousDomains: new Set(),
      maliciousHashes: new Set(),
      lastUpdate: null
    };
    this.ensureDir();
    this.loadCache();
  }

  ensureDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
  }

  loadCache() {
    try {
      const cacheFile = path.join(this.dataDir, 'ioc_cache.json');
      if (fs.existsSync(cacheFile)) {
        const data = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
        this.iocCache.maliciousIPs = new Set(data.maliciousIPs || []);
        this.iocCache.maliciousDomains = new Set(data.maliciousDomains || []);
        this.iocCache.maliciousHashes = new Set(data.maliciousHashes || []);
        this.iocCache.lastUpdate = data.lastUpdate;
      }
    } catch (e) {
      console.error('Failed to load IOC cache:', e.message);
    }
  }

  saveCache() {
    try {
      const cacheFile = path.join(this.dataDir, 'ioc_cache.json');
      fs.writeFileSync(cacheFile, JSON.stringify({
        maliciousIPs: Array.from(this.iocCache.maliciousIPs),
        maliciousDomains: Array.from(this.iocCache.maliciousDomains),
        maliciousHashes: Array.from(this.iocCache.maliciousHashes),
        lastUpdate: this.iocCache.lastUpdate
      }, null, 2));
    } catch (e) {
      console.error('Failed to save IOC cache:', e.message);
    }
  }

  // Fetch from URL
  async fetch(url) {
    return new Promise((resolve, reject) => {
      const lib = url.startsWith('https') ? https : http;
      lib.get(url, { timeout: 30000 }, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => resolve(data));
      }).on('error', reject);
    });
  }

  // Update from Feodo Tracker (Banking Trojans C2)
  async updateFeodoTracker() {
    try {
      const data = await this.fetch('https://feodotracker.abuse.ch/downloads/ipblocklist.txt');
      const ips = data.split('\n')
        .filter(line => line && !line.startsWith('#'))
        .map(line => line.trim())
        .filter(ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip));
      
      ips.forEach(ip => this.iocCache.maliciousIPs.add(ip));
      console.log(`[ThreatIntel] Feodo Tracker: ${ips.length} IPs loaded`);
      return ips.length;
    } catch (e) {
      console.error('[ThreatIntel] Feodo Tracker failed:', e.message);
      return 0;
    }
  }

  // Update from URLhaus (Malware URLs)
  async updateURLhaus() {
    try {
      const data = await this.fetch('https://urlhaus.abuse.ch/downloads/text/');
      const urls = data.split('\n')
        .filter(line => line && !line.startsWith('#'))
        .map(line => {
          try {
            return new URL(line.trim()).hostname;
          } catch {
            return null;
          }
        })
        .filter(Boolean);
      
      urls.forEach(domain => this.iocCache.maliciousDomains.add(domain));
      console.log(`[ThreatIntel] URLhaus: ${urls.length} domains loaded`);
      return urls.length;
    } catch (e) {
      console.error('[ThreatIntel] URLhaus failed:', e.message);
      return 0;
    }
  }

  // Update from SSL Blacklist
  async updateSSLBlacklist() {
    try {
      const data = await this.fetch('https://sslbl.abuse.ch/blacklist/sslipblacklist.txt');
      const ips = data.split('\n')
        .filter(line => line && !line.startsWith('#'))
        .map(line => line.split(',')[0]?.trim())
        .filter(ip => ip && /^\d+\.\d+\.\d+\.\d+$/.test(ip));
      
      ips.forEach(ip => this.iocCache.maliciousIPs.add(ip));
      console.log(`[ThreatIntel] SSL Blacklist: ${ips.length} IPs loaded`);
      return ips.length;
    } catch (e) {
      console.error('[ThreatIntel] SSL Blacklist failed:', e.message);
      return 0;
    }
  }

  // Update from Emerging Threats
  async updateEmergingThreats() {
    try {
      const data = await this.fetch('https://rules.emergingthreats.net/blockrules/compromised-ips.txt');
      const ips = data.split('\n')
        .filter(line => line && !line.startsWith('#'))
        .map(line => line.trim())
        .filter(ip => /^\d+\.\d+\.\d+\.\d+$/.test(ip));
      
      ips.forEach(ip => this.iocCache.maliciousIPs.add(ip));
      console.log(`[ThreatIntel] Emerging Threats: ${ips.length} IPs loaded`);
      return ips.length;
    } catch (e) {
      console.error('[ThreatIntel] Emerging Threats failed:', e.message);
      return 0;
    }
  }

  // Update all feeds
  async updateAll() {
    console.log('[ThreatIntel] Updating all feeds...');
    
    const results = await Promise.all([
      this.updateFeodoTracker(),
      this.updateURLhaus(),
      this.updateSSLBlacklist(),
      this.updateEmergingThreats()
    ]);

    this.iocCache.lastUpdate = new Date().toISOString();
    this.saveCache();

    return {
      success: true,
      feeds: {
        feodoTracker: results[0],
        urlhaus: results[1],
        sslBlacklist: results[2],
        emergingThreats: results[3]
      },
      totals: {
        maliciousIPs: this.iocCache.maliciousIPs.size,
        maliciousDomains: this.iocCache.maliciousDomains.size,
        maliciousHashes: this.iocCache.maliciousHashes.size
      },
      lastUpdate: this.iocCache.lastUpdate
    };
  }

  // Check if IP is malicious
  checkIP(ip) {
    return {
      ip,
      malicious: this.iocCache.maliciousIPs.has(ip),
      source: 'ThreatIntelFeed'
    };
  }

  // Check if domain is malicious
  checkDomain(domain) {
    return {
      domain,
      malicious: this.iocCache.maliciousDomains.has(domain),
      source: 'ThreatIntelFeed'
    };
  }

  // Check multiple IPs
  checkIPs(ips) {
    return ips.map(ip => this.checkIP(ip));
  }

  // Get statistics
  getStats() {
    return {
      maliciousIPs: this.iocCache.maliciousIPs.size,
      maliciousDomains: this.iocCache.maliciousDomains.size,
      maliciousHashes: this.iocCache.maliciousHashes.size,
      lastUpdate: this.iocCache.lastUpdate,
      feeds: ['Feodo Tracker', 'URLhaus', 'SSL Blacklist', 'Emerging Threats']
    };
  }

  // Get sample of IOCs
  getSample(type = 'ips', count = 10) {
    let source;
    switch (type) {
      case 'domains':
        source = this.iocCache.maliciousDomains;
        break;
      case 'hashes':
        source = this.iocCache.maliciousHashes;
        break;
      default:
        source = this.iocCache.maliciousIPs;
    }
    return Array.from(source).slice(0, count);
  }
}

module.exports = ThreatIntelFeed;
