// 🛡️ Global Error Handlers
process.on('uncaughtException', (err) => {
  console.error('[Watchdog] ❌ Uncaught Exception:', err.message);
  console.error(err.stack);
  setTimeout(() => process.exit(1), 1000);
});
process.on('unhandledRejection', (reason) => {
  console.error('[Watchdog] ❌ Unhandled Rejection:', reason);
});

/**
 * 🐕 System Watchdog - ตัวเฝ้าดูระบบ
 * 
 * คอยเช็คว่าทุก service ทำงานอยู่หรือไม่
 * หากมี service ตาย จะรีสตาร์ทอัตโนมัติ
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

class Watchdog {
  constructor(options = {}) {
    this.checkInterval = options.interval || 30000; // 30 วินาที
    this.logFile = options.logFile || '/home/moo/anti-hacker/logs/watchdog.log';
    this.alertFile = '/home/moo/anti-hacker/data/watchdog-alerts.json';
    this.running = false;
    this.checkCount = 0;
    
    // Services to monitor
    this.services = [
      { name: 'anti-hacker-dashboard', displayName: 'Dashboard', port: 3001, critical: true },
      { name: 'anti-hacker-api', displayName: 'API Server', port: 3002, critical: true },
      { name: 'anti-hacker-agent', displayName: 'Agent', critical: true },
      { name: 'anti-hacker-patrol', displayName: 'AI Patrol', critical: false }
    ];
    
    this.alerts = [];
    this.loadAlerts();
    
    console.log('🐕 [Watchdog] Initialized - Monitoring', this.services.length, 'services');
  }

  start() {
    if (this.running) {
      console.log('🐕 [Watchdog] Already running');
      return;
    }

    this.running = true;
    this.log('🐕 Watchdog started - คอยเฝ้าดูระบบ 24/7');
    
    // First check immediately
    this.checkAll();
    
    // Then check periodically
    this.timer = setInterval(() => {
      this.checkAll();
    }, this.checkInterval);
    
    console.log(`🐕 [Watchdog] Running - checking every ${this.checkInterval / 1000}s`);
  }

  stop() {
    if (!this.running) return;
    
    this.running = false;
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
    
    this.log('🐕 Watchdog stopped');
    console.log('🐕 [Watchdog] Stopped');
  }

  async checkAll() {
    this.checkCount++;
    const timestamp = new Date().toISOString();
    const results = {
      timestamp,
      checkNumber: this.checkCount,
      services: [],
      issues: [],
      actions: []
    };

    this.log(`\n🐕 Watchdog Check #${this.checkCount} - ${new Date().toLocaleString('th-TH')}`);

    for (const service of this.services) {
      const status = this.checkService(service);
      results.services.push(status);

      if (!status.running) {
        results.issues.push({
          service: service.displayName,
          issue: 'Service is down',
          critical: service.critical
        });

        // Try to restart
        const restarted = this.restartService(service);
        results.actions.push({
          service: service.displayName,
          action: 'restart',
          success: restarted
        });

        if (!restarted && service.critical) {
          this.createAlert({
            severity: 'critical',
            service: service.displayName,
            message: `Critical service ${service.displayName} failed to restart`,
            timestamp
          });
        }
      } else {
        this.log(`  ✅ ${service.displayName}: Running`);
      }
    }

    // Check ports
    for (const service of this.services.filter(s => s.port)) {
      const portOpen = this.checkPort(service.port);
      if (!portOpen) {
        this.log(`  ⚠️ Port ${service.port} (${service.displayName}) is not responding`);
        results.issues.push({
          service: service.displayName,
          issue: `Port ${service.port} not responding`,
          critical: service.critical
        });
      }
    }

    if (results.issues.length > 0) {
      this.log(`  ⚠️ Found ${results.issues.length} issue(s)`);
    } else {
      this.log(`  ✅ All services healthy`);
    }

    return results;
  }

  checkService(service) {
    try {
      const output = execSync(`systemctl is-active ${service.name} 2>/dev/null`, { 
        encoding: 'utf-8' 
      }).trim();
      
      return {
        name: service.displayName,
        systemdName: service.name,
        running: output === 'active',
        status: output
      };
    } catch (e) {
      // Service not found or not active
      return {
        name: service.displayName,
        systemdName: service.name,
        running: false,
        status: 'inactive'
      };
    }
  }

  checkPort(port) {
    try {
      const result = execSync(`nc -zv localhost ${port} 2>&1`, { 
        encoding: 'utf-8',
        timeout: 3000
      });
      return result.includes('succeeded') || result.includes('open');
    } catch (e) {
      return false;
    }
  }

  restartService(service) {
    try {
      this.log(`  🔄 Attempting to restart ${service.displayName}...`);
      execSync(`systemctl restart ${service.name}`, { 
        encoding: 'utf-8',
        timeout: 10000
      });
      
      // Wait and check if it started
      const output = execSync(`sleep 3 && systemctl is-active ${service.name} 2>/dev/null`, { 
        encoding: 'utf-8' 
      }).trim();
      
      const success = output === 'active';
      if (success) {
        this.log(`  ✅ ${service.displayName} restarted successfully`);
      } else {
        this.log(`  ❌ ${service.displayName} failed to restart`);
      }
      
      return success;
    } catch (e) {
      this.log(`  ❌ Error restarting ${service.displayName}: ${e.message}`);
      return false;
    }
  }

  createAlert(alert) {
    this.alerts.unshift(alert);
    if (this.alerts.length > 100) {
      this.alerts = this.alerts.slice(0, 100);
    }
    this.saveAlerts();
    
    // Also log to main alert system
    try {
      const alertsFile = '/home/moo/anti-hacker/data/alerts.json';
      let alerts = [];
      if (fs.existsSync(alertsFile)) {
        alerts = JSON.parse(fs.readFileSync(alertsFile, 'utf-8'));
      }
      alerts.unshift({
        ...alert,
        type: 'WATCHDOG',
        id: Date.now()
      });
      fs.writeFileSync(alertsFile, JSON.stringify(alerts.slice(0, 1000), null, 2));
    } catch (e) {}
  }

  loadAlerts() {
    try {
      if (fs.existsSync(this.alertFile)) {
        this.alerts = JSON.parse(fs.readFileSync(this.alertFile, 'utf-8'));
      }
    } catch (e) {
      this.alerts = [];
    }
  }

  saveAlerts() {
    try {
      const dir = path.dirname(this.alertFile);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.writeFileSync(this.alertFile, JSON.stringify(this.alerts, null, 2));
    } catch (e) {}
  }

  log(message) {
    const timestamp = new Date().toISOString();
    const logLine = `[${timestamp}] ${message}`;
    console.log(logLine);
    
    try {
      const dir = path.dirname(this.logFile);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      fs.appendFileSync(this.logFile, logLine + '\n');
    } catch (e) {}
  }

  getStatus() {
    return {
      running: this.running,
      checkCount: this.checkCount,
      services: this.services.map(s => ({
        name: s.displayName,
        status: this.checkService(s)
      })),
      recentAlerts: this.alerts.slice(0, 10)
    };
  }
}

module.exports = Watchdog;

// Run standalone
if (require.main === module) {
  const watchdog = new Watchdog({
    interval: 30000  // Check every 30 seconds
  });
  
  watchdog.start();
  
  // Graceful shutdown
  process.on('SIGINT', () => {
    console.log('\n🐕 Stopping watchdog...');
    watchdog.stop();
    process.exit(0);
  });
}
