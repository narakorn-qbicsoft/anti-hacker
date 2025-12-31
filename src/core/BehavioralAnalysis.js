/**
 * Behavioral Analysis Engine
 * Real-time process behavior monitoring and anomaly detection
 * เทียบเท่า CrowdStrike/SentinelOne behavioral AI
 * 
 * @version 1.0.0
 * @author Anti-Hacker Team
 */

const { execSync, spawn } = require('child_process');
const fs = require('fs');
const path = require('path');
const EventEmitter = require('events');

class BehavioralAnalysis extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/behavioral');
    this.processBaseline = new Map(); // Normal behavior baseline
    this.alerts = [];
    this.monitoring = false;
    this.checkInterval = null;
    
    // Behavioral rules
    this.rules = {
      // High CPU for extended period
      highCPU: {
        threshold: 90,
        duration: 60000, // 1 minute
        severity: 'medium'
      },
      // Rapid file operations
      rapidFileOps: {
        threshold: 100, // files per second
        severity: 'high'
      },
      // Network spike
      networkSpike: {
        threshold: 10000000, // 10MB/s
        severity: 'medium'
      },
      // Process spawning other processes rapidly
      forkBomb: {
        threshold: 50, // children in 10 seconds
        severity: 'critical'
      },
      // Privilege escalation attempts
      privEsc: {
        commands: ['sudo', 'su', 'pkexec', 'chmod +s', 'setuid'],
        severity: 'high'
      }
    };
    
    // Suspicious behaviors to detect
    this.suspiciousBehaviors = [
      { name: 'Reverse Shell', pattern: /nc.*-e|bash.*-i.*>&.*\/dev\/tcp/i, severity: 'critical' },
      { name: 'Data Exfiltration', pattern: /curl.*\|.*base64|wget.*-O.*-\s*\|/i, severity: 'high' },
      { name: 'Crypto Mining', pattern: /stratum|xmrig|minerd|cpuminer/i, severity: 'high' },
      { name: 'Credential Access', pattern: /\/etc\/shadow|\/etc\/passwd.*cat|mimikatz/i, severity: 'critical' },
      { name: 'Defense Evasion', pattern: /history.*-c|unset.*HISTFILE|rm.*\.bash_history/i, severity: 'high' },
      { name: 'Persistence', pattern: /crontab.*-e|systemctl.*enable|\.bashrc.*echo/i, severity: 'medium' },
      { name: 'Lateral Movement', pattern: /ssh.*@|scp.*@|rsync.*@/i, severity: 'medium' }
    ];
    
    // Track process history
    this.processHistory = new Map();
    
    // Ensure data directory
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    console.log('[BehavioralAnalysis] 🧠 Behavioral Analysis Engine initialized');
  }

  /**
   * Start continuous monitoring
   */
  startMonitoring(interval = 5000) {
    if (this.monitoring) {
      console.log('[BehavioralAnalysis] Already monitoring');
      return;
    }
    
    this.monitoring = true;
    console.log('[BehavioralAnalysis] ��️ Starting behavioral monitoring...');
    
    // Initial baseline
    this.buildBaseline();
    
    // Continuous monitoring
    this.checkInterval = setInterval(() => {
      this.analyzeCurrentState();
    }, interval);
    
    return { status: 'monitoring', interval };
  }

  /**
   * Stop monitoring
   */
  stopMonitoring() {
    if (this.checkInterval) {
      clearInterval(this.checkInterval);
      this.checkInterval = null;
    }
    this.monitoring = false;
    console.log('[BehavioralAnalysis] ⏹️ Monitoring stopped');
  }

  /**
   * Build baseline of normal behavior
   */
  buildBaseline() {
    console.log('[BehavioralAnalysis] 📊 Building behavior baseline...');
    
    try {
      // Get current process stats
      const processes = this.getProcessStats();
      
      for (const proc of processes) {
        this.processBaseline.set(proc.pid, {
          cpu: proc.cpu,
          mem: proc.mem,
          name: proc.name,
          timestamp: Date.now()
        });
      }
      
      console.log(`[BehavioralAnalysis] Baseline built for ${processes.length} processes`);
      
    } catch (e) {
      console.error('[BehavioralAnalysis] Baseline error:', e.message);
    }
  }

  /**
   * Get current process statistics
   */
  getProcessStats() {
    try {
      const output = execSync(
        'ps aux --sort=-%cpu | head -50',
        { encoding: 'utf8', timeout: 5000 }
      );
      
      const lines = output.trim().split('\n').slice(1);
      return lines.map(line => {
        const parts = line.split(/\s+/);
        return {
          user: parts[0],
          pid: parseInt(parts[1]),
          cpu: parseFloat(parts[2]),
          mem: parseFloat(parts[3]),
          name: parts[10] || parts[parts.length - 1]
        };
      });
    } catch (e) {
      return [];
    }
  }

  /**
   * Analyze current system state
   */
  async analyzeCurrentState() {
    const findings = [];
    
    try {
      const currentProcesses = this.getProcessStats();
      
      for (const proc of currentProcesses) {
        const baseline = this.processBaseline.get(proc.pid);
        
        // Check for CPU anomaly
        if (proc.cpu > this.rules.highCPU.threshold) {
          if (baseline && proc.cpu > baseline.cpu * 3) {
            findings.push({
              type: 'CPU_SPIKE',
              pid: proc.pid,
              name: proc.name,
              current: proc.cpu,
              baseline: baseline?.cpu || 0,
              severity: 'medium',
              timestamp: new Date().toISOString()
            });
          }
        }
        
        // Check command line for suspicious patterns
        const cmdline = await this.getProcessCmdline(proc.pid);
        for (const behavior of this.suspiciousBehaviors) {
          if (behavior.pattern.test(cmdline)) {
            findings.push({
              type: 'SUSPICIOUS_BEHAVIOR',
              behavior: behavior.name,
              pid: proc.pid,
              name: proc.name,
              cmdline: cmdline.substring(0, 200),
              severity: behavior.severity,
              timestamp: new Date().toISOString()
            });
          }
        }
        
        // Update history
        this.updateProcessHistory(proc);
      }
      
      // Check for fork bomb
      const forkBombCheck = this.detectForkBomb();
      if (forkBombCheck) {
        findings.push(forkBombCheck);
      }
      
      // Check for rapid process creation
      const rapidSpawn = this.detectRapidProcessSpawn();
      if (rapidSpawn) {
        findings.push(rapidSpawn);
      }
      
      // Emit alerts
      for (const finding of findings) {
        this.alerts.push(finding);
        this.emit('anomaly', finding);
        console.log(`[BehavioralAnalysis] ⚠️ ${finding.type}: ${finding.name || finding.behavior} (${finding.severity})`);
      }
      
      // Cleanup old history
      this.cleanupHistory();
      
    } catch (e) {
      // Silent fail for continuous monitoring
    }
    
    return findings;
  }

  /**
   * Get process command line
   */
  async getProcessCmdline(pid) {
    try {
      return fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0/g, ' ');
    } catch (e) {
      return '';
    }
  }

  /**
   * Update process history for trend analysis
   */
  updateProcessHistory(proc) {
    if (!this.processHistory.has(proc.pid)) {
      this.processHistory.set(proc.pid, []);
    }
    
    const history = this.processHistory.get(proc.pid);
    history.push({
      cpu: proc.cpu,
      mem: proc.mem,
      timestamp: Date.now()
    });
    
    // Keep only last 60 entries (5 minutes at 5s interval)
    if (history.length > 60) {
      history.shift();
    }
  }

  /**
   * Detect fork bomb attack
   */
  detectForkBomb() {
    try {
      const procCount = fs.readdirSync('/proc').filter(f => /^\d+$/.test(f)).length;
      
      // If more than 1000 processes, might be fork bomb
      if (procCount > 1000) {
        return {
          type: 'FORK_BOMB',
          processCount: procCount,
          severity: 'critical',
          timestamp: new Date().toISOString()
        };
      }
    } catch (e) {}
    
    return null;
  }

  /**
   * Detect rapid process spawning
   */
  detectRapidProcessSpawn() {
    try {
      // Check recent process creation
      const recent = execSync(
        'find /proc -maxdepth 1 -type d -name "[0-9]*" -mmin -1 2>/dev/null | wc -l',
        { encoding: 'utf8', timeout: 5000 }
      );
      
      const count = parseInt(recent.trim());
      if (count > 100) {
        return {
          type: 'RAPID_SPAWN',
          newProcesses: count,
          severity: 'high',
          timestamp: new Date().toISOString()
        };
      }
    } catch (e) {}
    
    return null;
  }

  /**
   * Cleanup old history entries
   */
  cleanupHistory() {
    const now = Date.now();
    const maxAge = 5 * 60 * 1000; // 5 minutes
    
    for (const [pid, history] of this.processHistory) {
      const filtered = history.filter(h => now - h.timestamp < maxAge);
      if (filtered.length === 0) {
        this.processHistory.delete(pid);
      } else {
        this.processHistory.set(pid, filtered);
      }
    }
  }

  /**
   * Analyze specific process
   */
  async analyzeProcess(pid) {
    const result = {
      pid,
      timestamp: new Date().toISOString(),
      findings: [],
      risk: 'low'
    };
    
    try {
      // Get process info
      const cmdline = await this.getProcessCmdline(pid);
      const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
      
      result.cmdline = cmdline;
      
      // Check suspicious behaviors
      for (const behavior of this.suspiciousBehaviors) {
        if (behavior.pattern.test(cmdline)) {
          result.findings.push({
            type: behavior.name,
            severity: behavior.severity
          });
          if (behavior.severity === 'critical') result.risk = 'critical';
          else if (behavior.severity === 'high' && result.risk !== 'critical') result.risk = 'high';
        }
      }
      
      // Check network connections
      try {
        const netstat = execSync(`ss -tnp 2>/dev/null | grep "pid=${pid}"`, { encoding: 'utf8' });
        if (netstat) {
          result.connections = netstat.trim().split('\n');
        }
      } catch (e) {}
      
      // Check open files
      try {
        const openFiles = execSync(`ls -la /proc/${pid}/fd 2>/dev/null | head -20`, { encoding: 'utf8' });
        result.openFiles = openFiles.trim().split('\n').length;
      } catch (e) {}
      
    } catch (e) {
      result.error = e.message;
    }
    
    return result;
  }

  /**
   * Get alerts
   */
  getAlerts(limit = 50) {
    return this.alerts.slice(-limit);
  }

  /**
   * Get status
   */
  getStatus() {
    return {
      monitoring: this.monitoring,
      baselineSize: this.processBaseline.size,
      alertCount: this.alerts.length,
      recentAlerts: this.alerts.slice(-5),
      timestamp: new Date().toISOString()
    };
  }

  /**
   * Clear alerts
   */
  clearAlerts() {
    this.alerts = [];
    console.log('[BehavioralAnalysis] Alerts cleared');
  }
}

module.exports = BehavioralAnalysis;
