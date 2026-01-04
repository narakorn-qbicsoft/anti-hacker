/**
 * 🚔 AI Security Patrol
 * ตำรวจ AI คอยตรวจตราระบบอัตโนมัติ 24/7
 * 
 * Features:
 * - ตรวจตราตาม schedule (ทุก 5 นาที)
 * - วิเคราะห์แบบ AI (บอกเหตุผล)
 * - แก้ไขอัตโนมัติ (ถ้าอนุญาต)
 * - รายงานผล (Log + Notification)
 */

const { execSync, exec } = require('child_process');
const fs = require('fs');
const path = require('path');

class SecurityPatrol {
  constructor(options = {}) {
    this.patrolInterval = options.interval || 5 * 60 * 1000; // 5 นาที
    this.logFile = options.logFile || '/home/moo/anti-hacker/logs/patrol.log';
    this.autoFix = options.autoFix || false; // เปิด/ปิด auto fix
    this.running = false;
    this.patrolCount = 0;
    this.findings = [];
    
    // Thresholds
    this.thresholds = {
      cpu: 80,           // % CPU ที่ถือว่าสูง
      memory: 85,        // % Memory ที่ถือว่าสูง
      disk: 90,          // % Disk ที่ถือว่าสูง
      failedLogins: 10,  // จำนวน failed login ใน 5 นาทีที่ถือว่าผิดปกติ
      connections: 500,  // จำนวน connections ที่ถือว่าเยอะ
      zombieProcess: 5   // จำนวน zombie process ที่ถือว่าผิดปกติ
    };
    
    // Ensure log directory exists
    const logDir = path.dirname(this.logFile);
    if (!fs.existsSync(logDir)) {
      fs.mkdirSync(logDir, { recursive: true });
    }
    
    console.log('🚔 [Security Patrol] Initialized');
  }

  /**
   * เริ่มตรวจตรา
   */
  start() {
    if (this.running) {
      console.log('🚔 [Security Patrol] Already running');
      return;
    }
    
    this.running = true;
    this.log('🚔 Security Patrol started - ตำรวจ AI เริ่มตรวจตราแล้ว');
    
    // ตรวจทันทีครั้งแรก
    this.patrol();
    
    // ตั้ง schedule
    this.intervalId = setInterval(() => {
      this.patrol();
    }, this.patrolInterval);
    
    console.log(`🚔 [Security Patrol] Running every ${this.patrolInterval / 1000}s`);
  }

  /**
   * หยุดตรวจตรา
   */
  stop() {
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.running = false;
      this.log('🚔 Security Patrol stopped');
      console.log('🚔 [Security Patrol] Stopped');
    }
  }

  /**
   * ตรวจตราครั้งเดียว (หลัก)
   */
  async patrol() {
    this.patrolCount++;
    const startTime = Date.now();
    const report = {
      timestamp: new Date().toISOString(),
      patrolNumber: this.patrolCount,
      status: 'OK',
      findings: [],
      actions: [],
      summary: ''
    };
    
    this.log(`\n${'='.repeat(60)}`);
    this.log(`🚔 Patrol #${this.patrolCount} - ${new Date().toLocaleString('th-TH')}`);
    this.log(`${'='.repeat(60)}`);

    try {
      // 1. ตรวจ CPU
      const cpuCheck = await this.checkCPU();
      if (cpuCheck.alert) report.findings.push(cpuCheck);

      // 2. ตรวจ Memory
      const memCheck = await this.checkMemory();
      if (memCheck.alert) report.findings.push(memCheck);

      // 3. ตรวจ Disk
      const diskCheck = await this.checkDisk();
      if (diskCheck.alert) report.findings.push(diskCheck);

      // 4. ตรวจ Failed Logins
      const loginCheck = await this.checkFailedLogins();
      if (loginCheck.alert) report.findings.push(loginCheck);

      // 5. ตรวจ Suspicious Processes
      const procCheck = await this.checkSuspiciousProcesses();
      if (procCheck.alert) report.findings.push(procCheck);

      // 6. ตรวจ Network Connections
      const netCheck = await this.checkNetworkConnections();
      if (netCheck.alert) report.findings.push(netCheck);

      // 7. ตรวจ Crypto Miners
      const cryptoCheck = await this.checkCryptoMiners();
      if (cryptoCheck.alert) report.findings.push(cryptoCheck);

      // 8. ตรวจ Docker Containers
      const dockerCheck = await this.checkDockerContainers();
      if (dockerCheck.alert) report.findings.push(dockerCheck);

      // 9. ตรวจ Fail2ban Status
      const f2bCheck = await this.checkFail2ban();
      if (f2bCheck.alert) report.findings.push(f2bCheck);

      // 10. ตรวจ PM2 Services
      const pm2Check = await this.checkPM2Services();
      if (pm2Check.alert) report.findings.push(pm2Check);

      // สรุปผล
      const duration = Date.now() - startTime;
      if (report.findings.length === 0) {
        report.status = 'OK';
        report.summary = `✅ ระบบปกติ - ไม่พบความผิดปกติ (ตรวจใน ${duration}ms)`;
      } else {
        report.status = 'ALERT';
        report.summary = `⚠️ พบ ${report.findings.length} รายการที่ต้องตรวจสอบ`;
        
        // Auto fix ถ้าเปิดไว้
        if (this.autoFix) {
          report.actions = await this.autoFixIssues(report.findings);
        }
      }

      this.log(report.summary);
      this.logFindings(report.findings);
      
      // Save report
      this.saveReport(report);
      
    } catch (error) {
      this.log(`❌ Patrol error: ${error.message}`);
      report.status = 'ERROR';
      report.summary = `Error during patrol: ${error.message}`;
    }

    return report;
  }

  // ==================== CHECK FUNCTIONS ====================

  async checkCPU() {
    const result = { type: 'CPU', alert: false, message: '', details: {} };
    try {
      const load = execSync("cat /proc/loadavg | awk '{print $1}'", { encoding: 'utf-8' }).trim();
      const cpuCount = parseInt(execSync('nproc', { encoding: 'utf-8' }).trim());
      const loadNum = parseFloat(load);
      const loadPercent = (loadNum / cpuCount) * 100;
      
      result.details = { load: loadNum, cpuCount, loadPercent: loadPercent.toFixed(1) };
      
      if (loadPercent > this.thresholds.cpu) {
        result.alert = true;
        result.message = `🔥 CPU สูงผิดปกติ: ${loadPercent.toFixed(1)}% (Load: ${load})`;
        result.suggestion = 'ตรวจสอบ process ที่ใช้ CPU สูง';
      } else {
        this.log(`✅ CPU: ${loadPercent.toFixed(1)}% - ปกติ`);
      }
    } catch (e) {
      result.message = `Cannot check CPU: ${e.message}`;
    }
    return result;
  }

  async checkMemory() {
    const result = { type: 'Memory', alert: false, message: '', details: {} };
    try {
      const memInfo = execSync("free -m | grep Mem | awk '{print $2,$3,$4}'", { encoding: 'utf-8' }).trim();
      const [total, used, free] = memInfo.split(' ').map(Number);
      const usedPercent = (used / total) * 100;
      
      result.details = { total, used, free, usedPercent: usedPercent.toFixed(1) };
      
      if (usedPercent > this.thresholds.memory) {
        result.alert = true;
        result.message = `💾 Memory สูง: ${usedPercent.toFixed(1)}% (${used}MB/${total}MB)`;
        result.suggestion = 'พิจารณา restart services หรือเพิ่ม RAM';
      } else {
        this.log(`✅ Memory: ${usedPercent.toFixed(1)}% - ปกติ`);
      }
    } catch (e) {
      result.message = `Cannot check memory: ${e.message}`;
    }
    return result;
  }

  async checkDisk() {
    const result = { type: 'Disk', alert: false, message: '', details: {} };
    try {
      const diskInfo = execSync("df -h / | tail -1 | awk '{print $5}'", { encoding: 'utf-8' }).trim();
      const usedPercent = parseInt(diskInfo.replace('%', ''));
      
      result.details = { usedPercent };
      
      if (usedPercent > this.thresholds.disk) {
        result.alert = true;
        result.message = `�� Disk เกือบเต็ม: ${usedPercent}%`;
        result.suggestion = 'ลบไฟล์ log เก่าหรือไฟล์ไม่จำเป็น';
      } else {
        this.log(`✅ Disk: ${usedPercent}% - ปกติ`);
      }
    } catch (e) {
      result.message = `Cannot check disk: ${e.message}`;
    }
    return result;
  }

  async checkFailedLogins() {
    const result = { type: 'Failed Logins', alert: false, message: '', details: {} };
    try {
      // นับ failed login ใน 5 นาทีที่ผ่านมา
      const count = execSync(
        "grep 'Failed password' /var/log/auth.log 2>/dev/null | grep \"$(date +'%b %d %H')\" | wc -l",
        { encoding: 'utf-8' }
      ).trim();
      const failedCount = parseInt(count) || 0;
      
      result.details = { failedCount };
      
      if (failedCount > this.thresholds.failedLogins) {
        result.alert = true;
        result.message = `🔐 Failed logins สูง: ${failedCount} ครั้งใน 1 ชม.ที่ผ่านมา`;
        result.suggestion = 'อาจมี brute force attack - ตรวจสอบ IP ที่โจมตี';
        
        // หา IP ที่โจมตี
        const attackerIPs = execSync(
          "grep 'Failed password' /var/log/auth.log 2>/dev/null | grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+' | sort | uniq -c | sort -rn | head -5",
          { encoding: 'utf-8' }
        ).trim();
        result.details.attackerIPs = attackerIPs;
      } else {
        this.log(`✅ Failed logins: ${failedCount} - ปกติ`);
      }
    } catch (e) {
      // ไม่มี auth.log หรือไม่มี failed login
    }
    return result;
  }

  async checkSuspiciousProcesses() {
    const result = { type: 'Suspicious Process', alert: false, message: '', details: {} };
    try {
      // ตรวจ zombie processes
      const zombies = execSync("ps aux | grep -c 'Z' 2>/dev/null || echo 0", { encoding: 'utf-8' }).trim();
      const zombieCount = parseInt(zombies) - 1; // -1 for grep itself
      
      // ตรวจ process แปลกๆ
      const suspicious = execSync(
        "ps aux | grep -iE 'xmrig|cpuminer|minerd|kworker.*-c|ld-linux|/tmp/\\.' 2>/dev/null | grep -v grep | head -5",
        { encoding: 'utf-8' }
      ).trim();
      
      result.details = { zombieCount };
      
      if (zombieCount > this.thresholds.zombieProcess) {
        result.alert = true;
        result.message = `👻 Zombie processes: ${zombieCount}`;
        result.suggestion = 'มี zombie process มากเกินไป';
      }
      
      if (suspicious) {
        result.alert = true;
        result.message = `🦠 พบ process น่าสงสัย!`;
        result.details.suspicious = suspicious;
        result.suggestion = 'ตรวจสอบและ kill process ที่น่าสงสัย';
      }
      
      if (!result.alert) {
        this.log(`✅ Processes: ปกติ`);
      }
    } catch (e) {
      // ไม่พบ process น่าสงสัย = ดี
      this.log(`✅ Processes: ปกติ`);
    }
    return result;
  }

  async checkNetworkConnections() {
    const result = { type: 'Network', alert: false, message: '', details: {} };
    try {
      const connCount = execSync("ss -t state established | wc -l", { encoding: 'utf-8' }).trim();
      const count = parseInt(connCount) - 1;
      
      // ตรวจ connections ไปยัง port แปลกๆ (mining ports)
      const suspiciousPorts = execSync(
        "ss -tn 2>/dev/null | grep -E ':3333|:4444|:5555|:7777|:8888|:9999' | head -5",
        { encoding: 'utf-8' }
      ).trim();
      
      result.details = { connectionCount: count };
      
      if (count > this.thresholds.connections) {
        result.alert = true;
        result.message = `🌐 Connections สูงมาก: ${count}`;
        result.suggestion = 'อาจมี DDoS หรือ connection leak';
      }
      
      if (suspiciousPorts) {
        result.alert = true;
        result.message = `🎯 พบ connection ไปยัง port น่าสงสัย (mining?)`;
        result.details.suspiciousPorts = suspiciousPorts;
      }
      
      if (!result.alert) {
        this.log(`✅ Network: ${count} connections - ปกติ`);
      }
    } catch (e) {
      // ok
    }
    return result;
  }

  async checkCryptoMiners() {
    const result = { type: 'Crypto Miner', alert: false, message: '', details: {} };
    try {
      // ตรวจ process ที่ใช้ CPU สูงและเป็น miner
      const miners = execSync(
        "ps aux --sort=-%cpu | head -20 | grep -iE 'xmrig|miner|crypto|stratum|pool\\.' | head -5",
        { encoding: 'utf-8' }
      ).trim();
      
      if (miners) {
        result.alert = true;
        result.message = `⛏️ ตรวจพบ Crypto Miner!`;
        result.details.miners = miners;
        result.suggestion = 'Kill miner process และตรวจสอบว่าเข้ามาได้ยังไง';
      } else {
        this.log(`✅ Crypto Miners: ไม่พบ`);
      }
    } catch (e) {
      this.log(`✅ Crypto Miners: ไม่พบ`);
    }
    return result;
  }

  async checkDockerContainers() {
    const result = { type: 'Docker', alert: false, message: '', details: {} };
    try {
      const containers = execSync("docker ps --format '{{.Names}}:{{.Status}}' 2>/dev/null", { encoding: 'utf-8' }).trim();
      const lines = containers.split('\n').filter(l => l);
      
      const unhealthy = lines.filter(l => l.includes('unhealthy') || l.includes('Exited'));
      
      result.details = { total: lines.length, unhealthy: unhealthy.length };
      
      if (unhealthy.length > 0) {
        result.alert = true;
        result.message = `🐳 Docker containers มีปัญหา: ${unhealthy.join(', ')}`;
        result.suggestion = 'ตรวจสอบและ restart containers';
      } else {
        this.log(`✅ Docker: ${lines.length} containers ทำงานปกติ`);
      }
    } catch (e) {
      // Docker ไม่ได้ติดตั้งหรือไม่ทำงาน
    }
    return result;
  }

  async checkFail2ban() {
    const result = { type: 'Fail2ban', alert: false, message: '', details: {} };
    try {
      const status = execSync("systemctl is-active fail2ban 2>/dev/null", { encoding: 'utf-8' }).trim();
      
      if (status !== 'active') {
        result.alert = true;
        result.message = `🛡️ Fail2ban ไม่ทำงาน!`;
        result.suggestion = 'systemctl start fail2ban';
      } else {
        const banned = execSync("fail2ban-client status sshd 2>/dev/null | grep 'Currently banned' | awk '{print $NF}'", { encoding: 'utf-8' }).trim();
        result.details = { status: 'active', banned: parseInt(banned) || 0 };
        this.log(`✅ Fail2ban: Active (${banned} IPs banned)`);
      }
    } catch (e) {
      // Fail2ban ไม่ได้ติดตั้ง
    }
    return result;
  }

  async checkPM2Services() {
    const result = { type: 'PM2', alert: false, message: '', details: {} };
    try {
      const status = execSync("pm2 jlist 2>/dev/null", { encoding: 'utf-8' });
      const apps = JSON.parse(status);
      
      const stopped = apps.filter(app => app.pm2_env.status !== 'online');
      const highRestarts = apps.filter(app => app.pm2_env.restart_time > 100);
      
      result.details = { total: apps.length, stopped: stopped.length };
      
      if (stopped.length > 0) {
        result.alert = true;
        result.message = `📦 PM2 apps หยุดทำงาน: ${stopped.map(a => a.name).join(', ')}`;
        result.suggestion = 'pm2 restart all';
      }
      
      if (highRestarts.length > 0) {
        result.alert = true;
        result.message = `🔄 PM2 apps restart เยอะ: ${highRestarts.map(a => `${a.name}(${a.pm2_env.restart_time})`).join(', ')}`;
      }
      
      if (!result.alert) {
        this.log(`✅ PM2: ${apps.length} apps ทำงานปกติ`);
      }
    } catch (e) {
      // PM2 ไม่ได้ติดตั้ง
    }
    return result;
  }

  // ==================== AUTO FIX ====================

  async autoFixIssues(findings) {
    const actions = [];
    
    for (const finding of findings) {
      if (!this.autoFix) continue;
      
      switch (finding.type) {
        case 'Fail2ban':
          if (finding.message.includes('ไม่ทำงาน')) {
            try {
              execSync('systemctl start fail2ban');
              actions.push({ type: 'Fail2ban', action: 'Started', success: true });
              this.log(`🔧 Auto-fix: Started Fail2ban`);
            } catch (e) {
              actions.push({ type: 'Fail2ban', action: 'Start failed', success: false });
            }
          }
          break;
          
        case 'Crypto Miner':
          if (finding.details.miners) {
            this.log(`⚠️ Found miner but NOT auto-killing (safety). Manual review required.`);
            actions.push({ type: 'Crypto Miner', action: 'Logged for review', success: true });
          }
          break;
          
        case 'PM2':
          if (finding.message.includes('หยุดทำงาน')) {
            try {
              execSync('pm2 restart all');
              actions.push({ type: 'PM2', action: 'Restarted all', success: true });
              this.log(`�� Auto-fix: Restarted PM2 apps`);
            } catch (e) {
              actions.push({ type: 'PM2', action: 'Restart failed', success: false });
            }
          }
          break;
      }
    }
    
    return actions;
  }

  // ==================== LOGGING ====================

  log(message) {
    const timestamp = new Date().toISOString();
    const logLine = `[${timestamp}] ${message}`;
    console.log(logLine);
    
    try {
      fs.appendFileSync(this.logFile, logLine + '\n');
    } catch (e) {
      // Cannot write log
    }
  }

  logFindings(findings) {
    if (findings.length === 0) return;
    
    this.log(`\n⚠️ รายการที่พบ:`);
    findings.forEach((f, i) => {
      this.log(`  ${i + 1}. [${f.type}] ${f.message}`);
      if (f.suggestion) this.log(`     💡 แนะนำ: ${f.suggestion}`);
    });
  }

  saveReport(report) {
    const reportFile = `/home/moo/anti-hacker/logs/patrol-${Date.now()}.json`;
    try {
      fs.writeFileSync(reportFile, JSON.stringify(report, null, 2));
    } catch (e) {
      // Cannot save report
    }
  }

  // ==================== STATUS ====================

  getStatus() {
    return {
      running: this.running,
      patrolCount: this.patrolCount,
      interval: this.patrolInterval,
      autoFix: this.autoFix,
      lastFindings: this.findings
    };
  }
}

module.exports = SecurityPatrol;

// Run standalone
if (require.main === module) {
  const patrol = new SecurityPatrol({
    interval: 5 * 60 * 1000,  // ทุก 5 นาที
    autoFix: false            // เปลี่ยนเป็น true เพื่อให้แก้อัตโนมัติ
  });
  
  patrol.start();
  
  // Graceful shutdown
  process.on('SIGINT', () => {
    console.log('\n🚔 Stopping patrol...');
    patrol.stop();
    process.exit(0);
  });
}
