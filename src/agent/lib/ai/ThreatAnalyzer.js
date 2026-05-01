/**
 * AI Threat Analyzer
 * Real-time threat detection and analysis engine
 * 
 * Features:
 * - Pattern-based detection
 * - Behavioral analysis
 * - Anomaly detection
 * - Threat scoring
 * - Auto-response recommendations
 */

const fs = require('fs');
const path = require('path');

class ThreatAnalyzer {
  constructor() {
    // Threat Intelligence Database
    this.threatDB = {
      // Known malicious IPs (would be updated from central server)
      maliciousIPs: new Set([
        '45.155.205.',  // Known botnet
        '185.220.101.', // Tor exit nodes often used for attacks
        '193.46.255.',  // Cryptominer C2
      ]),
      
      // Known miner signatures
      minerSignatures: [
        { pattern: /xmrig/i, threat: 'XMRig Cryptominer', severity: 'critical' },
        { pattern: /kdevtmpfsi/i, threat: 'Kdevtmpfsi Miner', severity: 'critical' },
        { pattern: /kinsing/i, threat: 'Kinsing Malware', severity: 'critical' },
        { pattern: /cryptonight/i, threat: 'CryptoNight Miner', severity: 'critical' },
        { pattern: /stratum\+tcp/i, threat: 'Mining Pool Connection', severity: 'critical' },
        { pattern: /minerd/i, threat: 'CPUMiner', severity: 'critical' },
        { pattern: /\/tmp\/[a-z]{8,}$/i, threat: 'Suspicious /tmp executable', severity: 'high' },
        { pattern: /\.\/[a-z0-9]{32}/i, threat: 'Hash-named executable', severity: 'high' },
      ],
      
      // Suspicious behaviors
      suspiciousBehaviors: [
        { type: 'high_cpu_tmp', desc: 'High CPU from /tmp', severity: 'critical' },
        { type: 'mass_ssh_fail', desc: 'Mass SSH failures', severity: 'high' },
        { type: 'new_root_user', desc: 'New user with UID 0', severity: 'critical' },
        { type: 'cron_modification', desc: 'Crontab modified', severity: 'high' },
        { type: 'ssh_key_added', desc: 'SSH key added', severity: 'medium' },
        { type: 'outbound_crypto_port', desc: 'Outbound to mining port', severity: 'critical' },
        { type: 'reverse_shell', desc: 'Reverse shell detected', severity: 'critical' },
      ],
      
      // Mining pool ports
      miningPorts: [3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 45700],
      
      // Suspicious outbound ports
      suspiciousPorts: [4444, 5555, 6666, 31337, 12345],
    };
    
    // Behavioral baseline (learned over time)
    this.baseline = {
      avgCpu: 20,
      avgMemory: 40,
      avgConnections: 50,
      normalProcesses: new Set(),
      normalPorts: new Set([22, 80, 443, 3000, 5432]),
      lastUpdated: null,
    };
    
    // Threat history for pattern analysis
    this.threatHistory = [];
    
    // Response actions taken
    this.responseLog = [];
    
    // Load saved state
    this.loadState();
  }

  /**
   * Main analysis entry point
   * Analyzes all signals and returns threat assessment
   */
  async analyze(signals) {
    const analysis = {
      timestamp: new Date().toISOString(),
      threatLevel: 'low', // low, medium, high, critical
      score: 0,
      threats: [],
      anomalies: [],
      recommendations: [],
      autoActions: [],
    };

    // 1. Process Analysis
    if (signals.process) {
      const processThreats = this.analyzeProcesses(signals.process);
      analysis.threats.push(...processThreats);
    }

    // 2. Auth Log Analysis
    if (signals.auth) {
      const authThreats = this.analyzeAuth(signals.auth);
      analysis.threats.push(...authThreats);
    }

    // 3. Network Analysis
    if (signals.ports) {
      const networkThreats = this.analyzeNetwork(signals.ports);
      analysis.threats.push(...networkThreats);
    }

    // 4. File Integrity Analysis
    if (signals.files) {
      const fileThreats = this.analyzeFiles(signals.files);
      analysis.threats.push(...fileThreats);
    }

    // 5. Calculate overall threat score
    analysis.score = this.calculateThreatScore(analysis.threats);
    analysis.threatLevel = this.getThreatLevel(analysis.score);

    // 6. Generate recommendations
    analysis.recommendations = this.generateRecommendations(analysis.threats);

    // 7. Determine auto-actions
    analysis.autoActions = this.determineAutoActions(analysis.threats);

    // 8. Store in history
    this.threatHistory.unshift(analysis);
    if (this.threatHistory.length > 1000) this.threatHistory.pop();

    // 9. Save state
    this.saveState();

    return analysis;
  }

  /**
   * Analyze running processes for threats
   */
  analyzeProcesses(processData) {
    const threats = [];
    const { topCpu = [], killed = [] } = processData;

    for (const row of topCpu) {
      // Check against miner signatures
      for (const sig of this.threatDB.minerSignatures) {
        if (sig.pattern.test(row)) {
          threats.push({
            type: 'malware',
            subtype: 'cryptominer',
            severity: sig.severity,
            threat: sig.threat,
            evidence: row.substring(0, 200),
            action: 'kill_process',
          });
        }
      }

      // Detect processes from suspicious locations
      if (/\/(tmp|dev\/shm|var\/tmp)\//.test(row)) {
        const parts = row.split(/\s+/);
        const cpu = parseFloat(parts[2]);
        if (cpu > 50) {
          threats.push({
            type: 'suspicious_process',
            subtype: 'temp_executable',
            severity: 'high',
            threat: 'High CPU process running from temp directory',
            evidence: row.substring(0, 200),
            cpu,
            action: 'investigate',
          });
        }
      }
    }

    // Add killed processes as resolved threats
    for (const k of killed) {
      threats.push({
        type: 'malware',
        subtype: 'cryptominer',
        severity: 'critical',
        threat: 'Cryptominer killed',
        evidence: k.command,
        status: 'resolved',
        action: 'none',
      });
    }

    return threats;
  }

  /**
   * Analyze authentication logs
   */
  analyzeAuth(authData) {
    const threats = [];
    const { counts = {}, sample = {} } = authData;

    // Brute force detection
    if (counts.failed >= 50) {
      const severity = counts.failed >= 200 ? 'critical' : 
                       counts.failed >= 100 ? 'high' : 'medium';
      
      // Extract attacking IPs
      const attackerIPs = this.extractIPs(sample.failed || []);
      
      threats.push({
        type: 'attack',
        subtype: 'brute_force',
        severity,
        threat: `SSH Brute Force Attack (${counts.failed} attempts)`,
        evidence: sample.failed?.slice(-3),
        attackerIPs: [...attackerIPs].slice(0, 10),
        action: 'block_ips',
      });
    }

    // Check for successful logins from suspicious IPs
    if (sample.accepted) {
      for (const line of sample.accepted) {
        const ip = this.extractIP(line);
        if (ip && this.isKnownMaliciousIP(ip)) {
          threats.push({
            type: 'compromise',
            subtype: 'malicious_login',
            severity: 'critical',
            threat: `Login from known malicious IP: ${ip}`,
            evidence: line,
            action: 'investigate_immediately',
          });
        }
      }
    }

    return threats;
  }

  /**
   * Analyze network connections
   */
  analyzeNetwork(portsData) {
    const threats = [];
    const { listening = [], connections = [] } = portsData;

    // Check for suspicious listening ports
    for (const port of listening) {
      if (this.threatDB.miningPorts.includes(port.port)) {
        threats.push({
          type: 'suspicious_network',
          subtype: 'mining_port',
          severity: 'high',
          threat: `Suspicious port open: ${port.port} (common mining port)`,
          evidence: port,
          action: 'investigate',
        });
      }
    }

    // Check outbound connections
    for (const conn of connections) {
      // Mining pool connections
      if (this.threatDB.miningPorts.includes(conn.remotePort)) {
        threats.push({
          type: 'malware',
          subtype: 'mining_connection',
          severity: 'critical',
          threat: `Outbound connection to mining pool: ${conn.remoteIP}:${conn.remotePort}`,
          evidence: conn,
          action: 'block_and_kill',
        });
      }

      // Known malicious IPs
      if (this.isKnownMaliciousIP(conn.remoteIP)) {
        threats.push({
          type: 'compromise',
          subtype: 'c2_connection',
          severity: 'critical',
          threat: `Connection to known malicious IP: ${conn.remoteIP}`,
          evidence: conn,
          action: 'block_and_investigate',
        });
      }
    }

    return threats;
  }

  /**
   * Analyze file integrity
   */
  analyzeFiles(filesData) {
    const threats = [];
    const { modified = [], created = [] } = filesData;

    // Critical file modifications
    const criticalPaths = [
      '/etc/passwd', '/etc/shadow', '/etc/sudoers',
      '/root/.ssh/authorized_keys', '/etc/crontab',
    ];

    for (const file of modified) {
      if (criticalPaths.some(p => file.path.includes(p))) {
        threats.push({
          type: 'file_integrity',
          subtype: 'critical_file_modified',
          severity: 'critical',
          threat: `Critical system file modified: ${file.path}`,
          evidence: file,
          action: 'investigate_immediately',
        });
      }
    }

    // Suspicious new files in /tmp
    for (const file of created) {
      if (file.path.startsWith('/tmp/') && file.executable) {
        threats.push({
          type: 'suspicious_file',
          subtype: 'new_tmp_executable',
          severity: 'high',
          threat: `New executable in /tmp: ${file.path}`,
          evidence: file,
          action: 'quarantine',
        });
      }
    }

    return threats;
  }

  /**
   * Calculate overall threat score (0-100)
   */
  calculateThreatScore(threats) {
    const weights = {
      critical: 30,
      high: 15,
      medium: 5,
      low: 1,
    };

    let score = 0;
    for (const threat of threats) {
      if (threat.status !== 'resolved') {
        score += weights[threat.severity] || 0;
      }
    }

    return Math.min(100, score);
  }

  /**
   * Get threat level from score
   */
  getThreatLevel(score) {
    if (score >= 50) return 'critical';
    if (score >= 30) return 'high';
    if (score >= 10) return 'medium';
    return 'low';
  }

  /**
   * Generate human-readable recommendations
   */
  generateRecommendations(threats) {
    const recommendations = [];
    const seen = new Set();

    for (const threat of threats) {
      let rec = null;

      switch (threat.action) {
        case 'kill_process':
          rec = '🔪 ฆ่า process ที่เป็นอันตราย';
          break;
        case 'block_ips':
          rec = `🚫 บล็อก IP ที่โจมตี: ${threat.attackerIPs?.slice(0, 3).join(', ')}`;
          break;
        case 'investigate_immediately':
          rec = '🚨 ตรวจสอบด่วน! อาจมีการบุกรุก';
          break;
        case 'block_and_kill':
          rec = '🔥 บล็อก connection และฆ่า process';
          break;
        case 'quarantine':
          rec = '📦 กักกันไฟล์ที่น่าสงสัย';
          break;
        case 'investigate':
          rec = '🔍 ตรวจสอบเพิ่มเติม';
          break;
      }

      if (rec && !seen.has(rec)) {
        seen.add(rec);
        recommendations.push(rec);
      }
    }

    return recommendations;
  }

  /**
   * Determine automatic response actions
   */
  determineAutoActions(threats) {
    const actions = [];

    for (const threat of threats) {
      if (threat.status === 'resolved') continue;

      // Auto-kill miners
      if (threat.subtype === 'cryptominer' && threat.evidence) {
        actions.push({
          action: 'kill',
          target: threat.evidence,
          reason: threat.threat,
        });
      }

      // Auto-block attacking IPs (if many attempts)
      if (threat.subtype === 'brute_force' && threat.attackerIPs) {
        for (const ip of threat.attackerIPs.slice(0, 5)) {
          actions.push({
            action: 'block_ip',
            target: ip,
            reason: 'Brute force attack',
          });
        }
      }

      // Block C2 connections
      if (threat.subtype === 'c2_connection' || threat.subtype === 'mining_connection') {
        actions.push({
          action: 'block_ip',
          target: threat.evidence?.remoteIP,
          reason: threat.threat,
        });
      }
    }

    return actions;
  }

  /**
   * Execute auto-response actions
   */
  async executeActions(actions) {
    const results = [];
    const { execSync } = require('child_process');

    for (const action of actions) {
      try {
        switch (action.action) {
          case 'kill':
            // Extract PID and kill (skip protected apps)
            const pidMatch = action.target.match(/^\s*\S+\s+(\d+)/);
            if (pidMatch) {
              try {
                const pInfo = execSync(`ps -p ${pidMatch[1]} -o args= 2>/dev/null`, { encoding: 'utf-8' }).trim();
                const PROTECTED_RE = [/AI-Document/i, /AI-Chat-Demo/i, /ai-addproduct/i, /ocp/i, /openshift/i, /crio/i, /kubelet/i, /kube-apiserver/i, /kube-controller/i, /kube-scheduler/i, /etcd/i];
                if (PROTECTED_RE.some(re => re.test(pInfo))) {
                  results.push({ ...action, success: false, reason: 'protected app' });
                  break;
                }
              } catch (e3) {}
              execSync(`kill -9 ${pidMatch[1]}`, { stdio: 'ignore' });
              results.push({ ...action, success: true });
            }
            break;

          case 'block_ip':
            if (action.target && /^\d+\.\d+\.\d+\.\d+$/.test(action.target)) {
              execSync(`ufw deny from ${action.target}`, { stdio: 'ignore' });
              results.push({ ...action, success: true });
            }
            break;

          case 'quarantine':
            if (action.target && fs.existsSync(action.target)) {
              const quarantinePath = '/var/lib/anti-hacker/quarantine';
              if (!fs.existsSync(quarantinePath)) {
                fs.mkdirSync(quarantinePath, { recursive: true });
              }
              const dest = path.join(quarantinePath, `${Date.now()}_${path.basename(action.target)}`);
              fs.renameSync(action.target, dest);
              results.push({ ...action, success: true, quarantinedTo: dest });
            }
            break;
        }
      } catch (e) {
        results.push({ ...action, success: false, error: e.message });
      }

      // Log action
      this.responseLog.push({
        timestamp: new Date().toISOString(),
        ...action,
        result: results[results.length - 1],
      });
    }

    return results;
  }

  // Helper methods
  extractIP(line) {
    const match = line.match(/(\d+\.\d+\.\d+\.\d+)/);
    return match ? match[1] : null;
  }

  extractIPs(lines) {
    const ips = new Set();
    for (const line of lines) {
      const ip = this.extractIP(line);
      if (ip) ips.add(ip);
    }
    return ips;
  }

  isKnownMaliciousIP(ip) {
    if (!ip) return false;
    for (const prefix of this.threatDB.maliciousIPs) {
      if (ip.startsWith(prefix)) return true;
    }
    return false;
  }

  // State persistence
  loadState() {
    try {
      const statePath = '/var/lib/anti-hacker/ai-state.json';
      if (fs.existsSync(statePath)) {
        const data = JSON.parse(fs.readFileSync(statePath, 'utf-8'));
        if (data.baseline) this.baseline = { ...this.baseline, ...data.baseline };
        if (data.threatHistory) this.threatHistory = data.threatHistory.slice(0, 100);
      }
    } catch (e) {}
  }

  saveState() {
    try {
      const statePath = '/var/lib/anti-hacker/ai-state.json';
      const dir = path.dirname(statePath);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      
      fs.writeFileSync(statePath, JSON.stringify({
        baseline: this.baseline,
        threatHistory: this.threatHistory.slice(0, 100),
        savedAt: new Date().toISOString(),
      }, null, 2));
    } catch (e) {}
  }

  /**
   * Get threat summary for notifications
   */
  getSummary(analysis) {
    const emoji = {
      critical: '🚨',
      high: '⚠️',
      medium: '⚡',
      low: '✅',
    };

    let summary = `${emoji[analysis.threatLevel]} Threat Level: ${analysis.threatLevel.toUpperCase()}\n`;
    summary += `📊 Score: ${analysis.score}/100\n\n`;

    if (analysis.threats.length > 0) {
      summary += `🎯 Threats Found: ${analysis.threats.length}\n`;
      for (const t of analysis.threats.slice(0, 5)) {
        summary += `  • ${t.threat}\n`;
      }
    }

    if (analysis.recommendations.length > 0) {
      summary += `\n💡 Recommendations:\n`;
      for (const r of analysis.recommendations.slice(0, 3)) {
        summary += `  ${r}\n`;
      }
    }

    return summary;
  }
}

module.exports = { ThreatAnalyzer };
