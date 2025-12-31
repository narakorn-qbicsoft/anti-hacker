/**
 * SSLMonitor - SSL/TLS Certificate Monitor
 * ตรวจสอบ certificate หมดอายุ
 * @version 5.3.0
 */

const fs = require('fs');
const path = require('path');
const https = require('https');
const tls = require('tls');

class SSLMonitor {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/ssl');
    this.ensureDir();
    this.domains = [];
    this.results = new Map();
    this.loadConfig();
  }

  ensureDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
  }

  loadConfig() {
    try {
      const file = path.join(this.dataDir, 'config.json');
      if (fs.existsSync(file)) {
        const data = JSON.parse(fs.readFileSync(file, 'utf8'));
        this.domains = data.domains || [];
      }
    } catch (e) {}
  }

  saveConfig() {
    try {
      const file = path.join(this.dataDir, 'config.json');
      fs.writeFileSync(file, JSON.stringify({ domains: this.domains }, null, 2));
    } catch (e) {}
  }

  // Add domain to monitor
  addDomain(domain) {
    const clean = domain.replace(/^https?:\/\//, '').split('/')[0];
    if (!this.domains.includes(clean)) {
      this.domains.push(clean);
      this.saveConfig();
    }
    return { success: true, domains: this.domains };
  }

  // Remove domain
  removeDomain(domain) {
    this.domains = this.domains.filter(d => d !== domain);
    this.results.delete(domain);
    this.saveConfig();
    return { success: true, domains: this.domains };
  }

  // Check certificate for a domain
  async checkCertificate(domain) {
    return new Promise((resolve) => {
      const options = {
        host: domain,
        port: 443,
        method: 'GET',
        rejectUnauthorized: false,
        timeout: 10000
      };

      try {
        const req = https.request(options, (res) => {
          const cert = res.socket.getPeerCertificate();
          
          if (!cert || Object.keys(cert).length === 0) {
            resolve({
              domain,
              valid: false,
              error: 'No certificate found',
              checkedAt: new Date().toISOString()
            });
            return;
          }

          const validFrom = new Date(cert.valid_from);
          const validTo = new Date(cert.valid_to);
          const now = new Date();
          const daysLeft = Math.floor((validTo - now) / (1000 * 60 * 60 * 24));

          let status = 'valid';
          if (daysLeft < 0) status = 'expired';
          else if (daysLeft < 7) status = 'critical';
          else if (daysLeft < 30) status = 'warning';

          const result = {
            domain,
            valid: daysLeft >= 0,
            status,
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown',
            subject: cert.subject?.CN || domain,
            validFrom: validFrom.toISOString(),
            validTo: validTo.toISOString(),
            daysLeft,
            serialNumber: cert.serialNumber,
            fingerprint: cert.fingerprint,
            checkedAt: new Date().toISOString()
          };

          this.results.set(domain, result);
          resolve(result);
        });

        req.on('error', (e) => {
          const result = {
            domain,
            valid: false,
            status: 'error',
            error: e.message,
            checkedAt: new Date().toISOString()
          };
          this.results.set(domain, result);
          resolve(result);
        });

        req.on('timeout', () => {
          req.destroy();
          resolve({
            domain,
            valid: false,
            status: 'error',
            error: 'Connection timeout',
            checkedAt: new Date().toISOString()
          });
        });

        req.end();
      } catch (e) {
        resolve({
          domain,
          valid: false,
          status: 'error',
          error: e.message,
          checkedAt: new Date().toISOString()
        });
      }
    });
  }

  // Check all domains
  async checkAll() {
    const results = [];
    for (const domain of this.domains) {
      const result = await this.checkCertificate(domain);
      results.push(result);
    }
    return results;
  }

  // Get certificates expiring soon
  getExpiringCerts(days = 30) {
    const expiring = [];
    this.results.forEach((result, domain) => {
      if (result.daysLeft !== undefined && result.daysLeft <= days) {
        expiring.push(result);
      }
    });
    return expiring.sort((a, b) => a.daysLeft - b.daysLeft);
  }

  // Get summary
  getSummary() {
    let valid = 0, warning = 0, critical = 0, expired = 0, error = 0;

    this.results.forEach((result) => {
      switch (result.status) {
        case 'valid': valid++; break;
        case 'warning': warning++; break;
        case 'critical': critical++; break;
        case 'expired': expired++; break;
        case 'error': error++; break;
      }
    });

    return {
      totalDomains: this.domains.length,
      checked: this.results.size,
      valid,
      warning,
      critical,
      expired,
      error,
      expiringIn30Days: this.getExpiringCerts(30),
      lastCheck: this.results.size > 0 ? 
        [...this.results.values()][0].checkedAt : null
    };
  }

  // Get all results
  getAllResults() {
    return Array.from(this.results.values());
  }

  // Get domains list
  getDomains() {
    return this.domains;
  }

  // Check local certificates
  async checkLocalCerts() {
    const certPaths = [
      '/etc/ssl/certs',
      '/etc/letsencrypt/live',
      '/etc/nginx/ssl',
      '/etc/apache2/ssl'
    ];

    const localCerts = [];

    for (const certPath of certPaths) {
      try {
        if (fs.existsSync(certPath)) {
          const files = fs.readdirSync(certPath);
          for (const file of files) {
            if (file.endsWith('.pem') || file.endsWith('.crt')) {
              try {
                const fullPath = path.join(certPath, file);
                const stat = fs.statSync(fullPath);
                localCerts.push({
                  path: fullPath,
                  name: file,
                  size: stat.size,
                  modified: stat.mtime.toISOString()
                });
              } catch (e) {}
            }
          }
        }
      } catch (e) {}
    }

    return localCerts;
  }
}

module.exports = SSLMonitor;
