const { execSync } = require('child_process');
const EventEmitter = require('events');

class ThreatEngine extends EventEmitter {
  constructor(config = {}) {
    super();
    this.config = { autoResponse: config.autoResponse !== false };
    this.stats = { scansCompleted: 0, threatsDetected: 0, lastScan: null };
    this.signatures = {
      miners: ['xmrig', 'xmr-stak', 'minerd', 'cpuminer', 'cgminer', 'bfgminer', 'ethminer', 'stratum', 'cryptonight', 'randomx', 'kdevtmpfsi', 'kinsing', 'lrt'],
      backdoors: ['nc -e', 'bash -i', '/dev/tcp', 'python -c.*socket', 'perl.*socket', 'php.*fsockopen']
    };
  }

  exec(cmd) {
    try { return execSync(cmd, { encoding: 'utf-8', stdio: ['pipe', 'pipe', 'pipe'] }).trim(); }
    catch (e) { return ''; }
  }

  getBlockedIPs() {
    try {
      const output = this.exec('sudo -n fail2ban-client status sshd 2>/dev/null');
      const match = output.match(/Banned IP list:\s*(.*)$/m);
      return match ? match[1].trim().split(/\s+/).filter(Boolean) : [];
    } catch (e) { return []; }
  }

  async runFullScan() {
    const startTime = Date.now();
    const results = { timestamp: new Date().toISOString(), duration: 0, threats: [], riskScore: 0, summary: {} };

    try {
      const [processThreats, authThreats] = await Promise.all([
        this.scanProcesses(),
        this.scanAuthLogs()
      ]);

      let allThreats = [...processThreats, ...authThreats];
      
      // Filter out threats for IPs that are already blocked
      const blockedIPs = this.getBlockedIPs();
      results.threats = allThreats.filter(t => !t.ip || !blockedIPs.includes(t.ip));
      
      results.riskScore = this.calculateRiskScore(results.threats);
      results.duration = Date.now() - startTime;
      results.summary = this.generateSummary(results.threats);
      this.stats.scansCompleted++;
      this.stats.lastScan = results.timestamp;

      this.emit('scan:complete', results);
    } catch (error) {
      this.emit('error', error);
      results.error = error.message;
    }

    return results;
  }

  async scanProcesses() {
    const threats = [];
    try {
      const psOutput = this.exec('ps auxww --no-headers 2>/dev/null');
      const lines = psOutput.split('\n').filter(Boolean);
      
      for (const line of lines) {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 11) continue;
        
        const [user, pid, cpu, mem, ...rest] = parts;
        const command = rest.slice(6).join(' ');
        const cpuVal = parseFloat(cpu) || 0;
        
        // Check for miners
        const lowerCmd = command.toLowerCase();
        for (const miner of this.signatures.miners) {
          if (lowerCmd.includes(miner)) {
            threats.push({
              type: 'CRYPTO_MINER', severity: 'critical',
              pid: parseInt(pid), user, command, cpu: cpuVal,
              details: 'Detected crypto miner: ' + miner,
              autoAction: 'kill'
            });
            break;
          }
        }
        
        // High CPU (potential mining)
        if (cpuVal > 80 && !command.includes('ps ') && !command.includes('node ') && !command.includes('npm')) {
          threats.push({
            type: 'HIGH_CPU_USAGE', severity: 'medium',
            pid: parseInt(pid), user, command, cpu: cpuVal,
            details: 'High CPU usage: ' + cpuVal + '%'
          });
        }
      }
    } catch (error) { this.emit('error', { module: 'processScanner', error }); }
    return threats;
  }

  async scanAuthLogs() {
    const threats = [];
    try {
      const authLog = this.exec('tail -1000 /var/log/auth.log 2>/dev/null || tail -1000 /var/log/secure 2>/dev/null');
      const failedAttempts = new Map();
      
      for (const line of authLog.split('\n')) {
        if (line.includes('Failed password') || line.includes('Invalid user')) {
          const ipMatch = line.match(/from\s+(\d+\.\d+\.\d+\.\d+)/);
          if (ipMatch) {
            const ip = ipMatch[1];
            failedAttempts.set(ip, (failedAttempts.get(ip) || 0) + 1);
          }
        }
      }

      for (const [ip, count] of failedAttempts) {
        if (count >= 5) {
          threats.push({
            type: 'BRUTE_FORCE_ATTEMPT',
            severity: count >= 20 ? 'critical' : count >= 10 ? 'high' : 'medium',
            ip, attempts: count,
            details: count + ' failed login attempts from ' + ip,
            autoAction: count >= 10 ? 'block_ip' : null
          });
        }
      }
    } catch (error) { this.emit('error', { module: 'authScanner', error }); }
    return threats;
  }

  calculateRiskScore(threats) {
    let score = 0;
    for (const t of threats) {
      switch (t.severity) {
        case 'critical': score += 25; break;
        case 'high': score += 15; break;
        case 'medium': score += 8; break;
        case 'low': score += 3; break;
      }
    }
    return Math.min(100, score);
  }

  generateSummary(threats) {
    const summary = { total: threats.length, critical: 0, high: 0, medium: 0, low: 0 };
    for (const t of threats) {
      summary[t.severity] = (summary[t.severity] || 0) + 1;
    }
    return summary;
  }
}

module.exports = ThreatEngine;

// Add missing methods to ThreatEngine prototype
ThreatEngine.prototype.getNetworkConnections = function() {
  try {
    const output = this.exec('ss -tupn 2>/dev/null | grep -v "^Netid"');
    const connections = [];
    for (const line of output.split('\n').filter(Boolean)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 5) {
        const [proto, recv, send, local, remote] = parts;
        const pidMatch = parts.join(' ').match(/pid=(\d+)/);
        connections.push({
          protocol: proto,
          localAddr: local,
          remoteAddr: remote,
          pid: pidMatch ? parseInt(pidMatch[1]) : null,
          state: parts[1] || 'UNKNOWN'
        });
      }
    }
    return connections;
  } catch (e) { return []; }
};

ThreatEngine.prototype.getListeningPorts = function() {
  try {
    const output = this.exec('ss -tlnp 2>/dev/null | grep LISTEN');
    const ports = [];
    for (const line of output.split('\n').filter(Boolean)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 4) {
        const localMatch = parts[3].match(/:(\d+)$/);
        const pidMatch = parts.join(' ').match(/pid=(\d+)/);
        if (localMatch) {
          ports.push({
            port: parseInt(localMatch[1]),
            pid: pidMatch ? parseInt(pidMatch[1]) : null,
            address: parts[3]
          });
        }
      }
    }
    return ports;
  } catch (e) { return []; }
};

ThreatEngine.prototype.parseProcessList = function(psOutput) {
  const processes = [];
  for (const line of (psOutput || '').split('\n').filter(Boolean)) {
    const parts = line.trim().split(/\s+/);
    if (parts.length >= 11) {
      const [user, pid, cpu, mem, vsz, rss, tty, stat, start, time, ...cmdParts] = parts;
      processes.push({
        user, pid: parseInt(pid), cpu: parseFloat(cpu), memory: parseFloat(mem),
        command: cmdParts.join(' '), name: cmdParts[0] || ''
      });
    }
  }
  return processes;
};

// Add missing methods before module.exports
ThreatEngine.prototype.getNetworkConnections = function() {
  try {
    const output = this.exec('ss -tunap 2>/dev/null || netstat -tunap 2>/dev/null');
    const connections = [];
    for (const line of output.split('\n').slice(1)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 5) {
        const local = parts[3] || '';
        const remote = parts[4] || '';
        const [localAddr, localPort] = local.split(':').slice(-2);
        const [remoteAddr, remotePort] = remote.split(':').slice(-2);
        connections.push({
          protocol: parts[0],
          localAddr, localPort: parseInt(localPort) || 0,
          remoteAddr, remotePort: parseInt(remotePort) || 0,
          state: parts[0].startsWith('tcp') ? (parts[5] || 'UNKNOWN') : 'UDP',
          pid: (line.match(/pid=(\d+)/) || [])[1] || null
        });
      }
    }
    return connections;
  } catch (e) { return []; }
};

ThreatEngine.prototype.getProcessList = function() {
  try {
    const output = this.exec('ps auxww --no-headers 2>/dev/null');
    const processes = [];
    for (const line of output.split('\n').filter(Boolean)) {
      const parts = line.trim().split(/\s+/);
      if (parts.length >= 11) {
        processes.push({
          user: parts[0],
          pid: parseInt(parts[1]),
          cpu: parseFloat(parts[2]) || 0,
          mem: parseFloat(parts[3]) || 0,
          command: parts.slice(10).join(' ')
        });
      }
    }
    return processes.sort((a, b) => b.cpu - a.cpu);
  } catch (e) { return []; }
};

module.exports = ThreatEngine;

ThreatEngine.prototype.getStats = function() {
  return this.stats;
};
