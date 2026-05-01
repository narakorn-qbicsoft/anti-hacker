const { run } = require('./run');
const { execSync } = require('child_process');
const fs = require('fs');

// Configuration
const CONFIG = {
  autoKill: {
    enabled: true,
    // Kill processes running from these suspicious paths
    suspiciousPaths: ['/tmp/', '/dev/shm/', '/var/tmp/'],
    // Known miner process names
    minerPatterns: /(xmrig|randomx|stratum\+tcp|kdevtmpfsi|kinsing|cryptonight|minerd|cpuminer)/i,
    // CPU threshold for suspicious /tmp processes
    cpuThreshold: 80,
    // Log kills to this file
    killLog: '/var/log/anti-hacker-kills.log',
    // Whitelisted process patterns — never kill these
    whitelistPatterns: [
      /\btesseract\b/i,
      /\bpython3?\b/i,
      /\bcurl\b/i,
      /\bwget\b/i,
      /\bgunicorn\b/i,
      /\buvicorn\b/i,
      /\bnginx\b/i,
      /\bflask\b/i,
      /\bnode\b/i,
      /\bnpm\b/i,
      /\bpm2\b/i,
      /AI-Document/i,
        /AI-Chat-Demo/i,
      /server\.py/i,
      /\bocp\b/i,
      /\bopenshift\b/i,
      /\bcrio\b/i,
      /\bkubelet\b/i,
      /\bkube-apiserver\b/i,
      /\bkube-controller\b/i,
      /\bkube-scheduler\b/i,
      /\betcd\b/i,
    ],
  }
};

function parseTopCpu(output) {
  const lines = output.split('\n').filter(Boolean);
  const rows = lines.map((l) => l.trim()).filter(Boolean);
  return rows.slice(1, 15);  // Skip header row
}

function isSelfNoise(psRow) {
  const patterns = [
    /anti-hacker/i,
    /\bps\s+aux\b/i,
    /\bsudo\b\s+/i,
    /\b(systemctl|journalctl|tail|cat|grep|less|more)\b\s+/i,
    /unattended-upgrade/i,
    /\.vscode-server\//i,
    // Whitelisted applications — never flag these
    /\btesseract\b/i,
    /\bpython3?(\.\d+)?\b/i,
    /\bcurl\b/i,
    /\bwget\b/i,
    /\bgunicorn\b/i,
    /\buvicorn\b/i,
    /AI-Document/i,
      /AI-Chat-Demo/i,
  ];
  return patterns.some((re) => re.test(psRow));
}

function parsePsAuxRow(row) {
  // ps aux columns: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
  const parts = row.split(/\s+/);
  if (parts.length < 11) return null;
  
  return {
    user: parts[0],
    pid: parseInt(parts[1], 10),
    cpu: parseFloat(parts[2]),
    mem: parseFloat(parts[3]),
    command: parts.slice(10).join(' '),
  };
}

function isSuspiciousMiner(proc) {
  if (!proc) return false;
  
  // Check whitelist first — never flag these processes
  const whitelisted = CONFIG.autoKill.whitelistPatterns || [];
  if (whitelisted.some(re => re.test(proc.command))) {
    return false;
  }
  
  const cmd = proc.command.toLowerCase();
  
  // Check miner patterns
  if (CONFIG.autoKill.minerPatterns.test(cmd)) {
    return { reason: 'miner_pattern', match: cmd.match(CONFIG.autoKill.minerPatterns)?.[0] };
  }
  
  // Check suspicious paths with high CPU
  for (const path of CONFIG.autoKill.suspiciousPaths) {
    if (cmd.includes(path) && proc.cpu >= CONFIG.autoKill.cpuThreshold) {
      return { reason: 'suspicious_path_high_cpu', path, cpu: proc.cpu };
    }
  }
  
  // Check for hidden/disguised processes in /tmp
  if (cmd.startsWith('/tmp/') && proc.cpu >= 50) {
    const filename = cmd.split('/').pop().split(' ')[0];
    // Common disguises: mysql, java, apache, nginx (but running from /tmp)
    if (/^(mysql|java|apache|nginx|python|php|ruby|perl|node|sh|bash)$/i.test(filename)) {
      return { reason: 'disguised_miner', filename, cpu: proc.cpu };
    }
  }
  
  return false;
}

function killProcess(pid, reason) {
  try {
    execSync(`kill -9 ${pid}`, { stdio: 'ignore' });
    return true;
  } catch (e) {
    return false;
  }
}

function removeFile(filepath) {
  try {
    if (fs.existsSync(filepath)) {
      fs.unlinkSync(filepath);
      return true;
    }
  } catch (e) {}
  return false;
}

function logKill(proc, reason, success) {
  const logEntry = {
    timestamp: new Date().toISOString(),
    pid: proc.pid,
    user: proc.user,
    cpu: proc.cpu,
    command: proc.command,
    reason,
    killed: success,
  };
  
  try {
    fs.appendFileSync(
      CONFIG.autoKill.killLog,
      JSON.stringify(logEntry) + '\n'
    );
  } catch (e) {}
}

async function collectProcessSignals() {
  const alerts = [];
  const killed = [];

  // Get process list
  const top = run('ps aux --sort=-%cpu | head -n 20');
  const topRows = parseTopCpu(top);
  const rowsForDetection = topRows.filter((r) => !isSelfNoise(r));

  // Parse and analyze each process
  for (const row of rowsForDetection) {
    const proc = parsePsAuxRow(row);
    if (!proc || !Number.isFinite(proc.cpu)) continue;

    const suspicious = isSuspiciousMiner(proc);
    
    if (suspicious) {
      // AUTO-KILL if enabled
      if (CONFIG.autoKill.enabled) {
        const success = killProcess(proc.pid, suspicious.reason);
        logKill(proc, suspicious, success);
        
        // Try to remove the malicious file
        const filepath = proc.command.split(' ')[0];
        if (filepath.startsWith('/tmp/') || filepath.startsWith('/dev/shm/')) {
          removeFile(filepath);
        }
        
        killed.push({
          pid: proc.pid,
          command: proc.command,
          reason: suspicious.reason,
          success,
        });
        
        alerts.push({
          type: 'MINER_KILLED',
          severity: 'critical',
          message: `🔪 ฆ่า miner สำเร็จ! PID: ${proc.pid}`,
          details: {
            pid: proc.pid,
            command: proc.command.substring(0, 100),
            cpu: proc.cpu,
            reason: suspicious.reason,
          },
        });
      } else {
        // Just alert, don't kill
        alerts.push({
          type: 'MINER_DETECTED',
          severity: 'critical',
          message: `🚨 พบ miner! PID: ${proc.pid} (Auto-kill ปิดอยู่)`,
          details: {
            pid: proc.pid,
            command: proc.command.substring(0, 100),
            cpu: proc.cpu,
            reason: suspicious.reason,
          },
        });
      }
    }
  }

  // High CPU alert (for non-miners)
  const highCpu = rowsForDetection.filter((r) => {
    const proc = parsePsAuxRow(r);
    if (!proc || proc.cpu < 80 || isSuspiciousMiner(proc)) return false;
    
    // Filter out monitoring/short-lived commands (false positives)
    const cmd = proc.command.toLowerCase();
    if (cmd.includes('ps aux') || cmd.includes('top') || 
        cmd.includes('htop') || cmd.includes('--sort=-%cpu') ||
        cmd.includes('grep') || cmd.includes('awk') ||
        cmd.length < 5) {
      return false;
    }
    return true;
  });

  if (highCpu.length > 0) {
    alerts.push({
      type: 'HIGH_CPU_USAGE',
      severity: 'high',
      message: `พบ process ใช้ CPU สูงผิดปกติ (${highCpu.length} รายการ)`,
      sample: highCpu.slice(0, 5),
    });
  }

  // Load average
  const load = run('cat /proc/loadavg 2>/dev/null');
  const loadParts = load.split(' ').slice(0, 3);

  return {
    topCpu: topRows.slice(0, 10),
    loadavg: loadParts.length === 3 ? loadParts : null,
    killed,
    alerts,
  };
}

module.exports = { collectProcessSignals };
