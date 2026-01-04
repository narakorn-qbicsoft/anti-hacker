/**
 * 🌐 Threat Intelligence Module
 * ดึงข้อมูลภัยคุกคามจากภายนอกเพื่อป้องกันเชิงรุก
 */

const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

class ThreatIntel {
  constructor(options = {}) {
    this.dataDir = options.dataDir || '/home/moo/anti-hacker/data/intel';
    this.updateInterval = options.updateInterval || 6 * 60 * 60 * 1000;
    this.logFile = options.logFile || '/home/moo/anti-hacker/logs/threat-intel.log';
    
    this.abuseIPDBKey = process.env.ABUSEIPDB_API_KEY || '';
    
    this.blacklistedIPs = new Set();
    this.maliciousRanges = [];
    this.lastUpdate = null;
    
    this.freeSources = [
      { name: 'Blocklist.de (SSH)', url: 'https://lists.blocklist.de/lists/ssh.txt', type: 'ip-list' },
      { name: 'Blocklist.de (Brute Force)', url: 'https://lists.blocklist.de/lists/bruteforcelogin.txt', type: 'ip-list' },
      { name: 'Feodo Tracker (Botnet)', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt', type: 'ip-list' },
      { name: 'Spamhaus DROP', url: 'https://www.spamhaus.org/drop/drop.txt', type: 'cidr-list' }
    ];
    
    this.ensureDirectories();
    this.loadCachedData();
    this.log('🌐 [ThreatIntel] Initialized');
  }

  ensureDirectories() {
    [this.dataDir, path.dirname(this.logFile)].forEach(dir => {
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    });
  }

  async updateAll() {
    this.log('🔄 [ThreatIntel] Starting update...');
    const startTime = Date.now();
    let successCount = 0;
    
    this.blacklistedIPs.clear();
    this.maliciousRanges = [];
    
    for (const source of this.freeSources) {
      try {
        const count = await this.fetchSource(source);
        successCount++;
        this.log('   ✅ ' + source.name + ': ' + count + ' entries');
      } catch (error) {
        this.log('   ❌ ' + source.name + ': ' + error.message);
      }
    }
    
    this.saveCache();
    this.lastUpdate = new Date().toISOString();
    
    const duration = ((Date.now() - startTime) / 1000).toFixed(1);
    this.log('🌐 [ThreatIntel] Update complete!');
    this.log('   📊 Total IPs: ' + this.blacklistedIPs.size);
    this.log('   📊 CIDR Ranges: ' + this.maliciousRanges.length);
    this.log('   ⏱️ Duration: ' + duration + 's');
    
    return { success: true, totalIPs: this.blacklistedIPs.size, ranges: this.maliciousRanges.length };
  }

  fetchSource(source) {
    return new Promise((resolve, reject) => {
      const protocol = source.url.startsWith('https') ? https : http;
      
      const request = protocol.get(source.url, { timeout: 30000, headers: { 'User-Agent': 'ThreatIntel/1.0' } }, (response) => {
        if (response.statusCode !== 200) {
          reject(new Error('HTTP ' + response.statusCode));
          return;
        }
        
        let data = '';
        response.on('data', chunk => data += chunk);
        response.on('end', () => resolve(this.parseSource(data, source.type)));
      });
      
      request.on('error', reject);
      request.on('timeout', () => { request.destroy(); reject(new Error('Timeout')); });
    });
  }

  parseSource(data, type) {
    let count = 0;
    for (let line of data.split('\n')) {
      line = line.trim();
      if (!line || line.startsWith('#') || line.startsWith(';')) continue;
      
      if (type === 'ip-list') {
        const match = line.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
        if (match) { this.blacklistedIPs.add(match[1]); count++; }
      } else if (type === 'cidr-list') {
        const match = line.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\/\d{1,2})/);
        if (match) { this.maliciousRanges.push(match[1]); count++; }
      }
    }
    return count;
  }

  isBlacklisted(ip) {
    if (this.blacklistedIPs.has(ip)) {
      return { blacklisted: true, reason: 'IP in blacklist' };
    }
    for (const cidr of this.maliciousRanges) {
      if (this.ipInCIDR(ip, cidr)) {
        return { blacklisted: true, reason: 'IP in malicious range ' + cidr };
      }
    }
    return { blacklisted: false };
  }

  ipInCIDR(ip, cidr) {
    try {
      const [range, bits] = cidr.split('/');
      const mask = ~(2 ** (32 - parseInt(bits)) - 1);
      const ipNum = ip.split('.').reduce((a, o) => (a << 8) + parseInt(o), 0) >>> 0;
      const rangeNum = range.split('.').reduce((a, o) => (a << 8) + parseInt(o), 0) >>> 0;
      return (ipNum & mask) === (rangeNum & mask);
    } catch (e) { return false; }
  }

  async proactiveBlock() {
    this.log('🛡️ [ThreatIntel] Proactive blocking...');
    let blocked = 0;
    
    try {
      const output = execSync("ss -tn | awk '{print $5}' | cut -d: -f1 | sort -u | grep -E '^[0-9]' 2>/dev/null || true", { encoding: 'utf-8' });
      const ips = output.trim().split('\n').filter(ip => ip && ip !== '127.0.0.1');
      
      for (const ip of ips) {
        const check = this.isBlacklisted(ip);
        if (check.blacklisted) {
          this.log('   🚨 Found threat: ' + ip);
          try {
            execSync('fail2ban-client set sshd banip ' + ip + ' 2>/dev/null');
            this.log('   ✅ Blocked: ' + ip);
            blocked++;
          } catch (e) {}
        }
      }
    } catch (e) {}
    
    this.log('🛡️ [ThreatIntel] Done: ' + blocked + ' blocked');
    return blocked;
  }

  saveCache() {
    try {
      fs.writeFileSync(path.join(this.dataDir, 'threat-cache.json'), JSON.stringify({
        lastUpdate: new Date().toISOString(),
        blacklistedIPs: Array.from(this.blacklistedIPs),
        maliciousRanges: this.maliciousRanges
      }, null, 2));
    } catch (e) {}
  }

  loadCachedData() {
    try {
      const file = path.join(this.dataDir, 'threat-cache.json');
      if (fs.existsSync(file)) {
        const data = JSON.parse(fs.readFileSync(file, 'utf-8'));
        this.blacklistedIPs = new Set(data.blacklistedIPs || []);
        this.maliciousRanges = data.maliciousRanges || [];
        this.lastUpdate = data.lastUpdate;
        this.log('📂 Loaded: ' + this.blacklistedIPs.size + ' IPs');
      }
    } catch (e) {}
  }

  startAutoUpdate() {
    this.log('⏰ Starting auto-update (every 6h)');
    this.updateAll().then(() => this.proactiveBlock());
    this.updateTimer = setInterval(() => {
      this.updateAll().then(() => this.proactiveBlock());
    }, this.updateInterval);
  }

  stopAutoUpdate() {
    if (this.updateTimer) clearInterval(this.updateTimer);
  }

  log(msg) {
    const line = '[' + new Date().toISOString() + '] ' + msg;
    console.log(line);
    try { fs.appendFileSync(this.logFile, line + '\n'); } catch (e) {}
  }

  getStatus() {
    return {
      blacklistedIPs: this.blacklistedIPs.size,
      maliciousRanges: this.maliciousRanges.length,
      lastUpdate: this.lastUpdate,
      sources: this.freeSources.length
    };
  }
}

module.exports = ThreatIntel;

if (require.main === module) {
  const intel = new ThreatIntel();
  intel.updateAll().then(() => {
    console.log('\n--- Status ---');
    console.log(intel.getStatus());
    console.log('\n--- Test IPs ---');
    ['8.8.8.8', '1.1.1.1'].forEach(ip => {
      const r = intel.isBlacklisted(ip);
      console.log(ip + ': ' + (r.blacklisted ? '🚨 BLACKLISTED' : '✅ Clean'));
    });
    intel.proactiveBlock();
  });
}
