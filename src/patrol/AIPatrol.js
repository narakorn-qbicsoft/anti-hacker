// 🛡️ Global Error Handlers
process.on('uncaughtException', (err) => {
  console.error('[Patrol] ❌ Uncaught Exception:', err.message);
  console.error(err.stack);
  setTimeout(() => process.exit(1), 1000);
});
process.on('unhandledRejection', (reason) => {
  console.error('[Patrol] ❌ Unhandled Rejection:', reason);
});

/**
 * 🚔 AI Security Patrol v2.0 - Adaptive Learning
 * 
 * ตำรวจ AI ที่เรียนรู้และปรับตัวได้
 * - เรียนรู้ "baseline" พฤติกรรมปกติของระบบ
 * - ตรวจจับความผิดปกติแบบ anomaly detection
 * - ปรับ threshold อัตโนมัติตามเวลา
 * - เก็บประวัติการโจมตีเพื่อเรียนรู้ pattern
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

class AIPatrol {
  constructor(options = {}) {
    this.patrolInterval = options.interval || 5 * 60 * 1000;
    this.logFile = options.logFile || '/home/moo/anti-hacker/logs/ai-patrol.log';
    this.dataFile = options.dataFile || '/home/moo/anti-hacker/data/patrol-learning.json';
    this.autoFix = options.autoFix ?? true;
    this.running = false;
    this.patrolCount = 0;
    
    // 🧠 AI Learning Data
    this.learningData = this.loadLearningData();
    
    // Ensure directories
    this.ensureDirectories();
    
    console.log('🚔 [AI Patrol] Initialized with Adaptive Learning');
  }

  ensureDirectories() {
    const dirs = [
      path.dirname(this.logFile),
      path.dirname(this.dataFile)
    ];
    dirs.forEach(dir => {
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    });
  }

  // ==================== AI LEARNING ====================

  loadLearningData() {
    try {
      if (fs.existsSync(this.dataFile)) {
        const data = JSON.parse(fs.readFileSync(this.dataFile, 'utf-8'));
        console.log('🧠 [AI Patrol] Loaded learning data');
        return data;
      }
    } catch (e) {
      console.log('🧠 [AI Patrol] Starting fresh learning');
    }
    
    // Default learning structure
    return {
      baseline: {
        cpu: { avg: 20, max: 50, samples: [] },
        memory: { avg: 30, max: 60, samples: [] },
        connections: { avg: 50, max: 200, samples: [] },
        processes: { avg: 100, max: 200, samples: [] },
        failedLogins: { avg: 5, max: 20, samples: [] }
      },
      patterns: {
        attackIPs: [],           // IP ที่เคยโจมตี
        suspiciousProcesses: [], // Process ที่น่าสงสัย
        normalProcesses: [],     // Process ปกติ
        peakHours: [],           // ชั่วโมงที่ traffic สูง
        quietHours: []           // ชั่วโมงที่ traffic ต่ำ
      },
      history: {
        attacks: [],             // ประวัติการโจมตี
        falsePositives: [],      // สิ่งที่เตือนผิด
        fixes: []                // สิ่งที่แก้ไขแล้ว
      },
      learningStarted: new Date().toISOString(),
      lastUpdated: new Date().toISOString(),
      totalSamples: 0
    };
  }

  saveLearningData() {
    try {
      this.learningData.lastUpdated = new Date().toISOString();
      fs.writeFileSync(this.dataFile, JSON.stringify(this.learningData, null, 2));
    } catch (e) {
      this.log(`❌ Cannot save learning data: ${e.message}`);
    }
  }

  /**
   * 🧠 เรียนรู้จากข้อมูลปัจจุบัน
   */
  learn(metric, value) {
    const baseline = this.learningData.baseline[metric];
    if (!baseline) return;
    
    // เก็บ sample (เก็บไว้ 1000 ตัวอย่างล่าสุด)
    baseline.samples.push({ value, time: Date.now() });
    if (baseline.samples.length > 1000) {
      baseline.samples = baseline.samples.slice(-1000);
    }
    
    // คำนวณ avg และ max ใหม่
    const values = baseline.samples.map(s => s.value);
    baseline.avg = Math.round(values.reduce((a, b) => a + b, 0) / values.length);
    baseline.max = Math.max(...values);
    
    // คำนวณ standard deviation
    const mean = baseline.avg;
    const squareDiffs = values.map(v => Math.pow(v - mean, 2));
    baseline.stdDev = Math.round(Math.sqrt(squareDiffs.reduce((a, b) => a + b, 0) / values.length));
    
    this.learningData.totalSamples++;
  }

  /**
   * 🔍 ตรวจจับความผิดปกติแบบ AI
   */
  isAnomaly(metric, value) {
    const baseline = this.learningData.baseline[metric];
    if (!baseline || baseline.samples.length < 10) {
      // ยังเรียนรู้ไม่พอ ใช้ค่า default
      return value > baseline.max * 1.5;
    }
    
    // Anomaly = ค่าที่สูงกว่า avg + 2*stdDev
    const threshold = baseline.avg + (baseline.stdDev || 20) * 2;
    return value > threshold;
  }

  /**
   * 📊 วิเคราะห์ความผิดปกติพร้อมเหตุผล
   */
  analyzeAnomaly(metric, value) {
    const baseline = this.learningData.baseline[metric];
    const isAbnormal = this.isAnomaly(metric, value);
    
    return {
      metric,
      value,
      baseline: baseline.avg,
      max: baseline.max,
      stdDev: baseline.stdDev || 0,
      isAbnormal,
      severity: this.calculateSeverity(metric, value, baseline),
      reason: isAbnormal 
        ? `ค่า ${value} สูงกว่าปกติ (avg: ${baseline.avg}, max: ${baseline.max})`
        : `ค่า ${value} อยู่ในเกณฑ์ปกติ`
    };
  }

  calculateSeverity(metric, value, baseline) {
    if (!baseline.stdDev) return 'unknown';
    
    const zScore = (value - baseline.avg) / (baseline.stdDev || 1);
    
    if (zScore > 4) return 'critical';
    if (zScore > 3) return 'high';
    if (zScore > 2) return 'medium';
    if (zScore > 1) return 'low';
    return 'normal';
  }

  // ==================== PATROL ====================

  start() {
    if (this.running) return;
    
    this.running = true;
    this.log('🚔 AI Patrol started - เริ่มตรวจตราด้วย AI Learning');
    
    this.patrol();
    this.intervalId = setInterval(() => this.patrol(), this.patrolInterval);
  }

  stop() {
    if (this.intervalId) {
      clearInterval(this.intervalId);
      this.running = false;
      this.saveLearningData();
      this.log('🚔 AI Patrol stopped - บันทึกข้อมูลการเรียนรู้แล้ว');
    }
  }

  async patrol() {
    this.patrolCount++;
    const report = {
      timestamp: new Date().toISOString(),
      patrol: this.patrolCount,
      findings: [],
      actions: [],
      learned: []
    };
    
    this.log(`\n${'═'.repeat(60)}`);
    this.log(`🚔 AI Patrol #${this.patrolCount} - ${new Date().toLocaleString('th-TH')}`);
    this.log(`🧠 Total samples learned: ${this.learningData.totalSamples}`);
    this.log(`${'═'.repeat(60)}`);

    try {
      // 1. CPU Check with Learning
      const cpu = this.getCPU();
      this.learn('cpu', cpu);
      const cpuAnalysis = this.analyzeAnomaly('cpu', cpu);
      this.log(`📊 CPU: ${cpu}% (baseline: ${cpuAnalysis.baseline}%, severity: ${cpuAnalysis.severity})`);
      if (cpuAnalysis.isAbnormal) {
        report.findings.push({ type: 'CPU', ...cpuAnalysis });
        await this.investigateCPU(report);
      }

      // 2. Memory Check with Learning
      const memory = this.getMemory();
      this.learn('memory', memory);
      const memAnalysis = this.analyzeAnomaly('memory', memory);
      this.log(`📊 Memory: ${memory}% (baseline: ${memAnalysis.baseline}%, severity: ${memAnalysis.severity})`);
      if (memAnalysis.isAbnormal) {
        report.findings.push({ type: 'Memory', ...memAnalysis });
        await this.investigateMemory(report);
      }

      // 3. Connections Check with Learning
      const connections = this.getConnections();
      this.learn('connections', connections);
      const connAnalysis = this.analyzeAnomaly('connections', connections);
      this.log(`📊 Connections: ${connections} (baseline: ${connAnalysis.baseline}, severity: ${connAnalysis.severity})`);
      if (connAnalysis.isAbnormal) {
        report.findings.push({ type: 'Connections', ...connAnalysis });
        await this.investigateConnections(report);
      }

      // 4. Failed Logins Check
      const failedLogins = this.getFailedLogins();
      this.learn('failedLogins', failedLogins);
      const loginAnalysis = this.analyzeAnomaly('failedLogins', failedLogins);
      this.log(`📊 Failed logins (5min): ${failedLogins} (baseline: ${loginAnalysis.baseline}, severity: ${loginAnalysis.severity})`);
      if (loginAnalysis.isAbnormal) {
        report.findings.push({ type: 'Brute Force', ...loginAnalysis });
        await this.investigateBruteForce(report);
      }

      // 5. Suspicious Process Detection
      await this.detectSuspiciousProcesses(report);

      // 6. New Attack Pattern Detection
      await this.detectNewPatterns(report);

      // Summary
      this.log(`\n📋 สรุป: พบ ${report.findings.length} รายการผิดปกติ`);
      if (report.findings.length > 0) {
        report.findings.forEach(f => {
          this.log(`   ⚠️ [${f.type}] ${f.reason} (${f.severity})`);
        });
      } else {
        this.log(`   ✅ ระบบปกติ ไม่พบความผิดปกติ`);
      }

      // Auto-fix if enabled
      if (this.autoFix && report.findings.length > 0) {
        await this.autoFixIssues(report);
      }

      // Save learning data periodically
      if (this.patrolCount % 10 === 0) {
        this.saveLearningData();
        this.log(`💾 บันทึกข้อมูลการเรียนรู้แล้ว`);
      }

    } catch (error) {
      this.log(`❌ Patrol error: ${error.message}`);
    }

    return report;
  }

  // ==================== METRICS ====================

  getCPU() {
    try {
      const output = execSync("top -bn1 | grep 'Cpu(s)' | awk '{print $2}'", { encoding: 'utf-8' });
      return Math.round(parseFloat(output) || 0);
    } catch (e) { return 0; }
  }

  getMemory() {
    try {
      const output = execSync("free | grep Mem | awk '{print ($3/$2)*100}'", { encoding: 'utf-8' });
      return Math.round(parseFloat(output) || 0);
    } catch (e) { return 0; }
  }

  getConnections() {
    try {
      const output = execSync("ss -s | grep 'estab' | awk '{print $4}' | tr -d ','", { encoding: 'utf-8' });
      return parseInt(output) || 0;
    } catch (e) { return 0; }
  }

  getFailedLogins() {
    try {
      const output = execSync("grep 'Failed password' /var/log/auth.log 2>/dev/null | tail -100 | wc -l", { encoding: 'utf-8' });
      return parseInt(output) || 0;
    } catch (e) { return 0; }
  }

  // ==================== INVESTIGATION ====================

  async investigateCPU(report) {
    this.log(`\n🔍 สืบสวน CPU สูงผิดปกติ...`);
    try {
      const output = execSync("ps aux --sort=-%cpu | head -5", { encoding: 'utf-8' });
      const lines = output.trim().split('\n').slice(1);
      
      lines.forEach(line => {
        const parts = line.split(/\s+/);
        const cpu = parseFloat(parts[2]);
        const process = parts[10];
        
        if (cpu > 50) {
          this.log(`   ⚠️ Process "${process}" ใช้ CPU ${cpu}%`);
          
          // เช็คว่าเป็น crypto miner ไหม
          if (this.isSuspiciousProcess(process)) {
            this.log(`   🚨 น่าสงสัย! อาจเป็น malware`);
            this.learnSuspiciousProcess(process);
            report.findings.push({
              type: 'Suspicious Process',
              process,
              cpu,
              reason: 'Process ใช้ CPU สูง และชื่อน่าสงสัย'
            });
          }
        }
      });
    } catch (e) {}
  }

  async investigateMemory(report) {
    this.log(`\n🔍 สืบสวน Memory สูงผิดปกติ...`);
    try {
      const output = execSync("ps aux --sort=-%mem | head -5", { encoding: 'utf-8' });
      this.log(`   Top memory processes:\n${output}`);
    } catch (e) {}
  }

  async investigateConnections(report) {
    this.log(`\n🔍 สืบสวน Connections มากผิดปกติ...`);
    try {
      // หา IP ที่ connect มาเยอะผิดปกติ
      const output = execSync("ss -tn | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -rn | head -10", { encoding: 'utf-8' });
      const lines = output.trim().split('\n');
      
      lines.forEach(line => {
        const match = line.trim().match(/(\d+)\s+(\S+)/);
        if (match) {
          const count = parseInt(match[1]);
          const ip = match[2];
          
          if (count > 50 && ip !== '127.0.0.1' && ip !== '10.') {
            this.log(`   ⚠️ IP ${ip} มี ${count} connections (อาจเป็น DDoS)`);
            this.learnAttackIP(ip, 'high_connections');
            report.findings.push({
              type: 'Possible DDoS',
              ip,
              connections: count,
              reason: `IP มี connections มากผิดปกติ (${count})`
            });
          }
        }
      });
    } catch (e) {}
  }

  async investigateBruteForce(report) {
    this.log(`\n🔍 สืบสวน Brute Force...`);
    try {
      // หา IP ที่พยายาม login ผิดเยอะ
      const output = execSync("grep 'Failed password' /var/log/auth.log 2>/dev/null | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -5", { encoding: 'utf-8' });
      const lines = output.trim().split('\n');
      
      lines.forEach(line => {
        const match = line.trim().match(/(\d+)\s+(\S+)/);
        if (match) {
          const count = parseInt(match[1]);
          const ip = match[2];
          
          if (count > 5) {
            this.log(`   ⚠️ IP ${ip} พยายาม login ${count} ครั้ง`);
            this.learnAttackIP(ip, 'brute_force');
            
            // Auto-ban if not already banned
            if (this.autoFix) {
              this.banIP(ip, report);
            }
          }
        }
      });
    } catch (e) {}
  }

  async detectSuspiciousProcesses(report) {
    const suspiciousNames = [
      'xmrig', 'cpuminer', 'minerd', 'kdevtmpfsi',
      'crypto', 'miner', 'stratum', 'nicehash', 'monero',
      'ld-linux', 'systemd-', '.hidden', 'base64', 'perl -e'
    ];
    
    try {
      const output = execSync("ps aux", { encoding: 'utf-8' });
      const lines = output.split('\n');
      
      lines.forEach(line => {
        const lower = line.toLowerCase();
        suspiciousNames.forEach(name => {
          if (lower.includes(name) && !this.isKnownSafe(line)) {
            this.log(`   🚨 พบ process น่าสงสัย: ${name}`);
            report.findings.push({
              type: 'Suspicious Process',
              name,
              line: line.substring(0, 100),
              reason: `ชื่อตรงกับ pattern malware: ${name}`
            });
          }
        });
      });
    } catch (e) {}
  }

  async detectNewPatterns(report) {
    // ตรวจจับ pattern ใหม่ที่ไม่เคยเห็น
    const hour = new Date().getHours();
    
    // เรียนรู้ว่าชั่วโมงไหน traffic ปกติเท่าไหร่
    if (!this.learningData.patterns.hourlyBaseline) {
      this.learningData.patterns.hourlyBaseline = {};
    }
    
    const connections = this.getConnections();
    const hourKey = `hour_${hour}`;
    
    if (!this.learningData.patterns.hourlyBaseline[hourKey]) {
      this.learningData.patterns.hourlyBaseline[hourKey] = { samples: [], avg: 0 };
    }
    
    const hourData = this.learningData.patterns.hourlyBaseline[hourKey];
    hourData.samples.push(connections);
    if (hourData.samples.length > 100) {
      hourData.samples = hourData.samples.slice(-100);
    }
    hourData.avg = Math.round(hourData.samples.reduce((a, b) => a + b, 0) / hourData.samples.length);
    
    // ถ้าค่าสูงกว่าปกติของชั่วโมงนี้มาก
    if (connections > hourData.avg * 2 && hourData.samples.length > 10) {
      this.log(`   📊 ชั่วโมงนี้ปกติมี ${hourData.avg} connections แต่ตอนนี้มี ${connections}`);
    }
  }

  // ==================== LEARNING HELPERS ====================

  isSuspiciousProcess(name) {
    const suspicious = ['xmrig', 'miner', 'crypto', 'kdevtmpfsi', 'hidden'];
    return suspicious.some(s => name.toLowerCase().includes(s));
  }

  isKnownSafe(processLine) {
    const safe = ['node ', 'pm2', 'kworker', '[kworker', 'nginx', 'postgres', 'docker', 'sshd', 'systemd'];
    return safe.some(s => processLine.includes(s));
  }

  learnAttackIP(ip, type) {
    const existing = this.learningData.patterns.attackIPs.find(a => a.ip === ip);
    if (existing) {
      existing.count++;
      existing.lastSeen = new Date().toISOString();
      existing.types.push(type);
    } else {
      this.learningData.patterns.attackIPs.push({
        ip,
        count: 1,
        types: [type],
        firstSeen: new Date().toISOString(),
        lastSeen: new Date().toISOString()
      });
    }
    
    // เก็บไว้ 1000 IP ล่าสุด
    if (this.learningData.patterns.attackIPs.length > 1000) {
      this.learningData.patterns.attackIPs = this.learningData.patterns.attackIPs.slice(-1000);
    }
  }

  learnSuspiciousProcess(process) {
    if (!this.learningData.patterns.suspiciousProcesses.includes(process)) {
      this.learningData.patterns.suspiciousProcesses.push(process);
    }
  }

  // ==================== AUTO-FIX ====================

  async autoFixIssues(report) {
    this.log(`\n🔧 Auto-fix กำลังทำงาน...`);
    
    for (const finding of report.findings) {
      switch (finding.type) {
        case 'Brute Force':
        case 'Possible DDoS':
          if (finding.ip) {
            this.banIP(finding.ip, report);
          }
          break;
          
        case 'Suspicious Process':
          // ไม่ auto-kill เพื่อความปลอดภัย แค่ log
          this.log(`   ⚠️ พบ process น่าสงสัย แต่ไม่ auto-kill (ต้อง manual review)`);
          break;
      }
    }
  }

  banIP(ip, report) {
    // Whitelist check - ไม่ block IP ที่อยู่ใน whitelist
    const whitelistedIPs = ['127.0.0.1', '192.168.2.38'];
    if (whitelistedIPs.includes(ip)) { this.log(`   ⚪ IP ${ip} อยู่ใน whitelist - ข้าม`); return; }
    // ตรวจสอบว่า ban แล้วหรือยัง
    try {
      const status = execSync(`fail2ban-client status sshd 2>/dev/null | grep -F ${ip}`, { encoding: 'utf-8' });
      if (status.includes(ip)) {
        this.log(`   ℹ️ IP ${ip} ถูก ban อยู่แล้ว`);
        return;
      }
    } catch (e) {}
    
    try {
      execSync(`fail2ban-client set sshd banip ${ip}`, { encoding: 'utf-8' });
      this.log(`   ✅ Ban IP ${ip} สำเร็จ`);
      report.actions.push({ type: 'ban', ip, success: true });
      
      // บันทึกประวัติ
      this.learningData.history.fixes.push({
        type: 'ban_ip',
        ip,
        time: new Date().toISOString()
      });
    } catch (e) {
      this.log(`   ❌ ไม่สามารถ ban IP ${ip}: ${e.message}`);
    }
  }

  // ==================== LOGGING ====================

  log(message) {
    const timestamp = new Date().toISOString();
    const logLine = `[${timestamp}] ${message}`;
    console.log(logLine);
    
    try {
      fs.appendFileSync(this.logFile, logLine + '\n');
    } catch (e) {}
  }

  // ==================== STATUS ====================

  getStatus() {
    return {
      running: this.running,
      patrolCount: this.patrolCount,
      learningData: {
        totalSamples: this.learningData.totalSamples,
        attackIPsKnown: this.learningData.patterns.attackIPs.length,
        baseline: this.learningData.baseline
      }
    };
  }

  getInsights() {
    return {
      baseline: this.learningData.baseline,
      topAttackers: this.learningData.patterns.attackIPs
        .sort((a, b) => b.count - a.count)
        .slice(0, 10),
      recentFixes: this.learningData.history.fixes.slice(-10),
      learningProgress: `${this.learningData.totalSamples} samples collected`
    };
  }
}

module.exports = AIPatrol;

// Run standalone
if (require.main === module) {
  const patrol = new AIPatrol({
    interval: 5 * 60 * 1000,  // ทุก 5 นาที
    autoFix: true
  });
  
  patrol.start();
  
  process.on('SIGINT', () => {
    console.log('\n🚔 Stopping AI Patrol...');
    patrol.stop();
    process.exit(0);
  });
}
