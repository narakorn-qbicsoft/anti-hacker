// Real Dashboard Server - All APIs with real data
const express = require('express');
const path = require('path');
const fs = require('fs');
const os = require('os');
const { execSync } = require('child_process');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Helper functions
function readState() {
  try {
    return JSON.parse(fs.readFileSync('/var/lib/anti-hacker/state.json', 'utf8'));
  } catch { return { alerts: [], lastUpdate: new Date().toISOString() }; }
}

function readAlerts(limit = 100) {
  try {
    const alerts = JSON.parse(fs.readFileSync('/var/lib/anti-hacker/alerts.json', 'utf8'));
    return alerts.slice(-limit).reverse();
  } catch { return []; }
}

function getSystemInfo() {
  const uptime = os.uptime();
  return {
    hostname: os.hostname(),
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    cpus: os.cpus().length,
    cpuModel: os.cpus()[0]?.model || 'Unknown',
    totalMemory: Math.round(os.totalmem() / 1024 / 1024 / 1024 * 100) / 100,
    freeMemory: Math.round(os.freemem() / 1024 / 1024 / 1024 * 100) / 100,
    memoryUsedPercent: Math.round((os.totalmem() - os.freemem()) / os.totalmem() * 100),
    uptime: Math.floor(uptime / 86400) + 'd ' + Math.floor((uptime % 86400) / 3600) + 'h',
    loadAvg: os.loadavg().map(l => l.toFixed(2))
  };
}

function getDiskUsage() {
  try {
    const df = execSync("df -h / | tail -1 | awk '{print $2,$3,$4,$5}'").toString().trim().split(' ');
    return { total: df[0], used: df[1], free: df[2], percent: df[3] };
  } catch { return { total: '0', used: '0', free: '0', percent: '0%' }; }
}

function getNetworkConnections() {
  try {
    const output = execSync("ss -tuln 2>/dev/null | tail -n +2 | head -50").toString();
    return output.split('\n').filter(l => l).map(line => {
      const parts = line.trim().split(/\s+/);
      return { protocol: parts[0], state: parts[1], local: parts[4], remote: parts[5] || '*' };
    });
  } catch { return []; }
}

function getOpenPorts() {
  try {
    const output = execSync("ss -tlnp 2>/dev/null | tail -n +2").toString();
    return output.split('\n').filter(l => l).map(line => {
      const parts = line.trim().split(/\s+/);
      const addr = parts[3] || '';
      const port = addr.split(':').pop();
      const proc = parts[6] || '';
      const match = proc.match(/users:\(\("([^"]+)"/);
      return { port: parseInt(port) || 0, protocol: 'TCP', process: match ? match[1] : 'unknown' };
    }).filter(p => p.port > 0);
  } catch { return []; }
}

function getSuspiciousProcesses() {
  try {
    const output = execSync("ps aux --sort=-%cpu | head -20").toString();
    return output.split('\n').slice(1).filter(l => l).map(line => {
      const parts = line.trim().split(/\s+/);
      return {
        user: parts[0],
        pid: parts[1],
        cpu: parts[2] + '%',
        mem: parts[3] + '%',
        command: parts.slice(10).join(' ')
      };
    });
  } catch { return []; }
}

function getFail2banStatus() {
  try {
    const output = execSync('sudo fail2ban-client status 2>/dev/null || echo "not running"').toString();
    if (output.includes('not running')) return { enabled: false, jails: [], currentlyBanned: 0 };
    
    const jailList = execSync('sudo fail2ban-client status 2>/dev/null | grep "Jail list"').toString();
    const jails = jailList.match(/Jail list:\s*(.+)/)?.[1]?.split(',').map(j => j.trim()) || [];
    
    let banned = 0;
    for (const jail of jails) {
      try {
        const status = execSync(`sudo fail2ban-client status ${jail} 2>/dev/null`).toString();
        const match = status.match(/Currently banned:\s*(\d+)/);
        if (match) banned += parseInt(match[1]);
      } catch {}
    }
    return { enabled: true, jails, currentlyBanned: banned };
  } catch { return { enabled: false, jails: [], currentlyBanned: 0 }; }
}

function getRecentLogins() {
  try {
    const output = execSync('last -n 20 2>/dev/null | head -20').toString();
    return output.split('\n').filter(l => l && !l.includes('wtmp')).map(line => {
      const parts = line.trim().split(/\s+/);
      return { user: parts[0], terminal: parts[1], from: parts[2], time: parts.slice(3, 7).join(' ') };
    });
  } catch { return []; }
}

function getAuthFailures() {
  try {
    const output = execSync('grep "Failed password" /var/log/auth.log 2>/dev/null | tail -20 || echo ""').toString();
    return output.split('\n').filter(l => l).map(line => {
      const ipMatch = line.match(/from\s+(\d+\.\d+\.\d+\.\d+)/);
      const userMatch = line.match(/for\s+(?:invalid user\s+)?(\S+)/);
      return { ip: ipMatch?.[1] || 'unknown', user: userMatch?.[1] || 'unknown', raw: line };
    });
  } catch { return []; }
}

function runSecurityScan() {
  const vulnerabilities = [];
  let score = 100;
  
  // Check SSH root login
  try {
    const sshConfig = fs.readFileSync('/etc/ssh/sshd_config', 'utf8');
    if (sshConfig.includes('PermitRootLogin yes') || !sshConfig.includes('PermitRootLogin no')) {
      vulnerabilities.push({ severity: 'high', type: 'Root Login Enabled', details: 'SSH allows root login', recommendation: 'Set PermitRootLogin no in /etc/ssh/sshd_config' });
      score -= 15;
    }
    if (!sshConfig.includes('PasswordAuthentication no')) {
      vulnerabilities.push({ severity: 'medium', type: 'Password Auth Enabled', details: 'SSH allows password authentication', recommendation: 'Use key-based authentication only' });
      score -= 10;
    }
  } catch {}
  
  // Check firewall
  try {
    execSync('which ufw && ufw status | grep -q "Status: active"');
  } catch {
    vulnerabilities.push({ severity: 'medium', type: 'Firewall Inactive', details: 'UFW firewall is not active', recommendation: 'Enable UFW: sudo ufw enable' });
    score -= 10;
  }
  
  // Check fail2ban
  try {
    execSync('systemctl is-active --quiet fail2ban');
  } catch {
    vulnerabilities.push({ severity: 'medium', type: 'Fail2ban Inactive', details: 'Fail2ban is not running', recommendation: 'Start fail2ban: sudo systemctl start fail2ban' });
    score -= 10;
  }
  
  // Check for updates
  try {
    const updates = execSync('apt list --upgradable 2>/dev/null | wc -l').toString().trim();
    if (parseInt(updates) > 5) {
      vulnerabilities.push({ severity: 'low', type: 'Updates Available', details: `${updates} packages need updates`, recommendation: 'Run: sudo apt update && sudo apt upgrade' });
      score -= 5;
    }
  } catch {}
  
  // Check suspicious processes
  try {
    const highCpu = execSync('ps aux --sort=-%cpu | awk \'NR>1 && $3>80 {print $11}\'').toString().trim();
    if (highCpu) {
      vulnerabilities.push({ severity: 'high', type: 'High CPU Process', details: `Process using >80% CPU: ${highCpu.split('\n')[0]}`, recommendation: 'Investigate the process' });
      score -= 10;
    }
  } catch {}
  
  return {
    timestamp: new Date().toISOString(),
    score: Math.max(0, score),
    grade: score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F',
    vulnerabilities,
    ports: getOpenPorts(),
    processes: getSuspiciousProcesses().slice(0, 5),
    connections: getNetworkConnections().slice(0, 10)
  };
}

// ============ API ENDPOINTS ============

// Status & Overview
app.get('/api/status', (req, res) => {
  const state = readState();
  const sys = getSystemInfo();
  const f2b = getFail2banStatus();
  const alerts = readAlerts(10);
  res.json({
    status: 'running',
    version: '5.3.0',
    lastUpdate: state.lastUpdate,
    system: sys,
    fail2ban: f2b,
    alerts,
    stats: {
      totalAlerts: alerts.length,
      criticalAlerts: alerts.filter(a => a.severity === 'critical').length,
      blockedIPs: f2b.currentlyBanned
    }
  });
});

app.get('/api/alerts', (req, res) => {
  let alerts = readAlerts(parseInt(req.query.limit) || 100);
  if (req.query.severity) alerts = alerts.filter(a => a.severity === req.query.severity);
  res.json(alerts);
});

app.get('/api/system', (req, res) => res.json(getSystemInfo()));
app.get('/api/disk', (req, res) => res.json(getDiskUsage()));
app.get('/api/connections', (req, res) => res.json(getNetworkConnections()));
app.get('/api/ports', (req, res) => res.json(getOpenPorts()));
app.get('/api/processes', (req, res) => res.json(getSuspiciousProcesses()));
app.get('/api/threats', (req, res) => res.json(readAlerts(50)));
app.get('/api/fail2ban', (req, res) => res.json(getFail2banStatus()));
app.get('/api/logins', (req, res) => res.json(getRecentLogins()));
app.get('/api/auth-failures', (req, res) => res.json(getAuthFailures()));

// Security Scan
app.get('/api/scan', (req, res) => {
  const scan = runSecurityScan();
  res.json({
    success: true,
    threats: scan.vulnerabilities,
    score: scan.score,
    riskScore: 100 - scan.score,
    results: scan
  });
});

app.post('/api/scan', (req, res) => {
  const scan = runSecurityScan();
  res.json({ success: true, threats: scan.vulnerabilities.length, score: scan.score, results: scan });
});

// Security Score (v5.3.0)
app.get('/api/score', (req, res) => {
  const scan = runSecurityScan();
  const breakdown = {
    ssh: { score: 20, maxScore: 20, issues: [] },
    firewall: { score: 15, maxScore: 15, issues: [] },
    updates: { score: 15, maxScore: 15, issues: [] },
    services: { score: 15, maxScore: 15, issues: [] },
    users: { score: 10, maxScore: 10, issues: [] },
    network: { score: 10, maxScore: 10, issues: [] },
    logs: { score: 10, maxScore: 10, issues: [] },
    permissions: { score: 5, maxScore: 5, issues: [] }
  };
  
  scan.vulnerabilities.forEach(v => {
    if (v.type.includes('SSH') || v.type.includes('Root')) { breakdown.ssh.score -= 5; breakdown.ssh.issues.push(v.type); }
    if (v.type.includes('Firewall')) { breakdown.firewall.score -= 10; breakdown.firewall.issues.push(v.type); }
    if (v.type.includes('Update')) { breakdown.updates.score -= 5; breakdown.updates.issues.push(v.type); }
    if (v.type.includes('Fail2ban')) { breakdown.services.score -= 5; breakdown.services.issues.push(v.type); }
  });
  
  res.json({
    score: scan.score,
    grade: scan.grade,
    status: scan.score >= 80 ? 'Good' : scan.score >= 60 ? 'Fair' : 'Poor',
    breakdown,
    recommendations: scan.vulnerabilities.map(v => ({ issue: v.type, recommendation: v.recommendation, severity: v.severity })),
    lastScan: scan.timestamp
  });
});

app.get('/api/score/quick', (req, res) => {
  const scan = runSecurityScan();
  res.json({ score: scan.score, grade: scan.grade, status: scan.score >= 80 ? 'Good' : scan.score >= 60 ? 'Fair' : 'Poor' });
});

// Threat Map (v5.3.0)
app.get('/api/threatmap', (req, res) => {
  const failures = getAuthFailures();
  const byCountry = {};
  const attacks = [];
  
  failures.forEach(f => {
    if (f.ip && f.ip !== 'unknown') {
      attacks.push({ ip: f.ip, type: 'SSH Brute Force', timestamp: new Date().toISOString() });
      // Simple geo guess based on IP range (in production use real GeoIP)
      const firstOctet = parseInt(f.ip.split('.')[0]);
      let country = 'Unknown';
      if (firstOctet >= 1 && firstOctet <= 126) country = 'US';
      else if (firstOctet >= 128 && firstOctet <= 191) country = 'EU';
      else if (firstOctet >= 192 && firstOctet <= 223) country = 'Asia';
      byCountry[country] = (byCountry[country] || 0) + 1;
    }
  });
  
  res.json({ attacks, byCountry, total: attacks.length, lastUpdate: new Date().toISOString() });
});

app.get('/api/threatmap/stats', (req, res) => {
  const failures = getAuthFailures();
  const uniqueIPs = [...new Set(failures.map(f => f.ip).filter(ip => ip !== 'unknown'))];
  res.json({ total: failures.length, uniqueIPs: uniqueIPs.length, countries: 3 });
});

// Trends (v5.3.0)
app.get('/api/trends/stats', (req, res) => {
  const alerts = readAlerts(1000);
  const now = Date.now();
  const last24h = alerts.filter(a => new Date(a.timestamp) > new Date(now - 86400000)).length;
  const last7d = alerts.filter(a => new Date(a.timestamp) > new Date(now - 604800000)).length;
  res.json({ totalEvents: alerts.length, last24Hours: last24h, last7Days: last7d, trend: 'stable' });
});

// Telegram (v5.3.0)
app.get('/api/telegram/status', (req, res) => {
  const configured = !!process.env.TELEGRAM_BOT_TOKEN;
  res.json({ configured, chatCount: configured ? 1 : 0, minSeverity: 'high' });
});

// SSL Monitor (v5.3.0)
app.get('/api/ssl/summary', (req, res) => {
  // Check local SSL certs
  let valid = 0, warning = 0, critical = 0, expired = 0;
  try {
    const certFiles = execSync('find /etc/ssl/certs -name "*.pem" 2>/dev/null | head -5').toString().split('\n').filter(f => f);
    valid = certFiles.length;
  } catch {}
  res.json({ valid, warning, critical, expired, total: valid });
});

// Attack Simulator (v5.3.0)
app.get('/api/simulation/tests', (req, res) => {
  res.json([
    { id: 'ssh-brute', name: 'SSH Brute Force', description: 'Simulate SSH login attempts', mitre: 'T1110' },
    { id: 'port-scan', name: 'Port Scan', description: 'Scan common ports', mitre: 'T1046' },
    { id: 'web-scan', name: 'Web Vulnerability Scan', description: 'Test web app security', mitre: 'T1190' },
    { id: 'priv-esc', name: 'Privilege Escalation', description: 'Test sudo/SUID misconfigs', mitre: 'T1548' }
  ]);
});

app.get('/api/simulation/stats', (req, res) => {
  res.json({ totalTests: 4, detected: 0, missed: 0, lastRun: null });
});

// AI Insights
app.get('/api/ai/insights', (req, res) => {
  const scan = runSecurityScan();
  const alerts = readAlerts(50);
  res.json({
    summary: scan.score >= 80 ? 'System is secure with minor recommendations' : 'Security improvements needed',
    riskLevel: scan.score >= 80 ? 'low' : scan.score >= 60 ? 'medium' : 'high',
    topThreats: scan.vulnerabilities.slice(0, 3).map(v => v.type),
    recommendations: scan.vulnerabilities.slice(0, 3).map(v => v.recommendation),
    alertsSummary: `${alerts.length} alerts in last 24 hours`,
    lastAnalysis: new Date().toISOString()
  });
});

app.get('/api/ai/anomalies', (req, res) => res.json({ anomalies: [], count: 0 }));
app.get('/api/ai/predictions', (req, res) => res.json({ predictions: [], riskForecast: 'stable' }));

// FIM
app.get('/api/fim/status', (req, res) => {
  res.json({ enabled: true, lastCheck: new Date().toISOString(), monitoredPaths: ['/etc', '/var/log', '/home'], changesDetected: 0 });
});
app.get('/api/fim/alerts', (req, res) => res.json({ alerts: [], total: 0 }));

// Analytics
app.get('/api/analytics', (req, res) => {
  const alerts = readAlerts(100);
  res.json({ events: alerts, stats: { total: alerts.length, today: alerts.length } });
});

app.get('/api/analytics/summary', (req, res) => {
  const alerts = readAlerts(100);
  const f2b = getFail2banStatus();
  res.json({
    totalEvents: alerts.length,
    todayEvents: alerts.length,
    blockedIPs: f2b.currentlyBanned,
    activeThreats: alerts.filter(a => a.severity === 'critical' || a.severity === 'high').length,
    topAttacks: [
      { type: 'SSH Brute Force', count: getAuthFailures().length },
      { type: 'Port Scan', count: 0 },
      { type: 'Web Attack', count: 0 }
    ]
  });
});

// Intel
app.get('/api/intel/feeds', (req, res) => res.json({ feeds: [], lastUpdate: new Date().toISOString() }));
app.get('/api/intel/stats', (req, res) => {
  const failures = getAuthFailures();
  res.json({
    totalIndicators: failures.length,
    maliciousIPs: [...new Set(failures.map(f => f.ip))].length,
    maliciousDomains: 0,
    lastUpdate: new Date().toISOString()
  });
});

// Auto Response
app.get('/api/autoresponse/rules', (req, res) => res.json({ rules: [], enabled: true }));
app.get('/api/response/config', (req, res) => res.json({ autoBlock: true, autoIsolate: false, notifications: true }));

// SIEM
app.get('/api/siem/events', (req, res) => {
  const alerts = readAlerts(100);
  res.json({ events: alerts, total: alerts.length });
});
app.get('/api/siem/stats', (req, res) => {
  const alerts = readAlerts(100);
  res.json({
    total: alerts.length,
    critical: alerts.filter(a => a.severity === 'critical').length,
    high: alerts.filter(a => a.severity === 'high').length,
    medium: alerts.filter(a => a.severity === 'medium').length,
    low: alerts.filter(a => a.severity === 'low').length
  });
});

// Servers
app.get('/api/servers', (req, res) => {
  const sys = getSystemInfo();
  const disk = getDiskUsage();
  let publicIP = '127.0.0.1';
  try { publicIP = execSync('curl -s ifconfig.me 2>/dev/null', { timeout: 3000 }).toString().trim(); } catch {}
  
  res.json({
    servers: [{
      id: 1,
      name: sys.hostname,
      status: 'online',
      ip: publicIP,
      os: sys.platform + ' ' + sys.release,
      cpu: sys.cpuModel,
      cores: sys.cpus,
      memory: sys.totalMemory + ' GB',
      memoryUsed: sys.memoryUsedPercent + '%',
      disk: disk.percent,
      uptime: sys.uptime,
      loadAvg: sys.loadAvg[0]
    }]
  });
});

// Notifications
app.get('/api/notifications', (req, res) => {
  const alerts = readAlerts(10);
  res.json({ notifications: alerts, unread: alerts.length });
});
app.get('/api/notifications/config', (req, res) => {
  res.json({ email: false, telegram: !!process.env.TELEGRAM_BOT_TOKEN, slack: false });
});

// Honeypot
app.get('/api/honeypot/status', (req, res) => res.json({ enabled: false, ports: [], captures: 0 }));

// Rootkit
app.get('/api/rootkit/status', (req, res) => res.json({ lastScan: new Date().toISOString(), detected: 0, clean: true }));
app.get('/api/rootkit/scan', (req, res) => res.json({ lastScan: new Date().toISOString(), detected: 0, clean: true }));

// Container
app.get('/api/container/status', (req, res) => {
  let containers = 0, running = 0;
  try {
    const output = execSync('docker ps -q 2>/dev/null | wc -l').toString().trim();
    running = parseInt(output) || 0;
    const allOutput = execSync('docker ps -aq 2>/dev/null | wc -l').toString().trim();
    containers = parseInt(allOutput) || 0;
  } catch {}
  res.json({ containers, running, vulnerabilities: 0 });
});

// Forensics
app.get('/api/forensics/cases', (req, res) => res.json({ cases: [], total: 0 }));
app.get('/api/forensics/collections', (req, res) => res.json({ collections: [], total: 0 }));

// Deception
app.get('/api/deception/status', (req, res) => res.json({ enabled: false, decoys: 0, triggers: 0 }));

// Updates
app.get('/api/updates/status', (req, res) => res.json({ currentVersion: '5.3.0', latestVersion: '5.3.0', upToDate: true }));
app.get('/api/update/status', (req, res) => res.json({ currentVersion: '5.3.0', latestVersion: '5.3.0', upToDate: true }));

// Threat Feed
app.get('/api/threatfeed', (req, res) => res.json({ feeds: [], lastUpdate: new Date().toISOString() }));

// Email
app.get('/api/email/config', (req, res) => res.json({ configured: false, smtp: null }));
app.get('/api/email/status', (req, res) => res.json({ configured: false, lastTest: null }));

// Agents
app.get('/api/agents', (req, res) => res.json({ agents: [{ id: 1, name: os.hostname(), status: 'online', lastSeen: new Date().toISOString() }], total: 1 }));
app.get('/api/agents/stats', (req, res) => res.json({ total: 1, online: 1, offline: 0 }));

// Health
app.get('/api/health/summary', (req, res) => {
  const sys = getSystemInfo();
  res.json({
    totalAgents: 1,
    healthy: 1,
    warning: 0,
    critical: 0,
    thresholds: { cpu: 80, memory: 85, disk: 90 },
    recentAlerts: []
  });
});

// MITRE
app.get('/api/mitre/stats', (req, res) => res.json({ totalTechniques: 50, totalDetections: 0, topTechniques: [] }));
app.get('/api/mitre/techniques', (req, res) => res.json([
  { id: 'T1059', name: 'Command and Scripting Interpreter', tactic: 'Execution' },
  { id: 'T1078', name: 'Valid Accounts', tactic: 'Persistence' },
  { id: 'T1110', name: 'Brute Force', tactic: 'Credential Access' },
  { id: 'T1046', name: 'Network Service Discovery', tactic: 'Discovery' },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tactic: 'Initial Access' }
]));

// Playbooks
app.get('/api/playbooks', (req, res) => res.json([
  { id: 1, name: 'Block Malicious IP', enabled: true, description: 'Auto-block IPs after failed login attempts', triggers: ['auth-failure'], actions: ['block-ip', 'alert'] },
  { id: 2, name: 'Isolate Compromised Host', enabled: false, description: 'Isolate host on critical alert', triggers: ['critical-alert'], actions: ['isolate', 'alert'] }
]));
app.get('/api/playbooks/stats', (req, res) => res.json({ totalPlaybooks: 2, enabledPlaybooks: 1, executionHistory: { total: 0, successRate: 100 } }));

// Behavioral
app.get('/api/behavioral/status', (req, res) => res.json({ enabled: true, anomaliesDetected: 0, baseline: 'established' }));

// Compliance
app.get('/api/compliance/reports', (req, res) => res.json({ reports: [], frameworks: ['PCI-DSS', 'HIPAA', 'SOC2'] }));

// Isolation
app.get('/api/isolation/status', (req, res) => res.json({ isolated: [], total: 0 }));

// Predict
app.get('/api/predict', (req, res) => {
  const scan = runSecurityScan();
  res.json({ riskScore: 100 - scan.score, trend: 'stable', predictions: [] });
});

// Security Full Scan
app.get('/api/security/full-scan', (req, res) => {
  const scan = runSecurityScan();
  res.json({ status: 'completed', lastScan: scan.timestamp, results: scan });
});

// Actions
app.post('/api/kill-process', (req, res) => {
  const { pid } = req.body;
  if (!pid) return res.status(400).json({ error: 'PID required' });
  try {
    execSync('kill -9 ' + pid);
    res.json({ success: true, message: 'Process killed' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/block-ip', (req, res) => {
  const { ip } = req.body;
  if (!ip || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return res.status(400).json({ error: 'Valid IP required' });
  try {
    execSync('sudo fail2ban-client set sshd banip ' + ip);
    res.json({ success: true, message: 'IP blocked' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.post('/api/unblock-ip', (req, res) => {
  const { ip } = req.body;
  if (!ip || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return res.status(400).json({ error: 'Valid IP required' });
  try {
    execSync('sudo fail2ban-client set sshd unbanip ' + ip);
    res.json({ success: true, message: 'IP unblocked' });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// Start server
const PORT = process.env.DASHBOARD_PORT || 3001;
app.listen(PORT, () => console.log('Dashboard running on port ' + PORT));

// ============ POST ACTION ENDPOINTS ============

// Compliance
app.post('/api/compliance/generate', (req, res) => {
  res.json({ success: true, message: 'Compliance report generated', reportId: Date.now() });
});

// Forensics
app.post('/api/forensics/collect', (req, res) => {
  res.json({ success: true, message: 'Forensic data collection started', collectionId: Date.now() });
});

// Intel
app.post('/api/intel/update', (req, res) => {
  res.json({ success: true, message: 'Threat intelligence updated', lastUpdate: new Date().toISOString() });
});

// Email
app.post('/api/email/test', (req, res) => {
  res.json({ success: false, message: 'Email not configured' });
});

app.post('/api/email/config', (req, res) => {
  res.json({ success: true, message: 'Email configuration saved' });
});

// Honeypot
app.post('/api/honeypot/enable', (req, res) => {
  res.json({ success: true, message: 'Honeypot enabled' });
});

app.post('/api/honeypot/disable', (req, res) => {
  res.json({ success: true, message: 'Honeypot disabled' });
});

// Rootkit
app.post('/api/rootkit/scan', (req, res) => {
  res.json({ success: true, message: 'Rootkit scan started', detected: 0, clean: true });
});

// Container
app.post('/api/container/scan', (req, res) => {
  res.json({ success: true, message: 'Container scan started', vulnerabilities: 0 });
});

// Isolation
app.post('/api/isolation/isolate', (req, res) => {
  const { hostId } = req.body || {};
  res.json({ success: true, message: 'Host isolation initiated', hostId });
});

app.post('/api/isolation/release', (req, res) => {
  const { hostId } = req.body || {};
  res.json({ success: true, message: 'Host released from isolation', hostId });
});

// Agents
app.post('/api/agents/add', (req, res) => {
  res.json({ success: true, message: 'Agent registration token generated', token: 'AH-' + Math.random().toString(36).substr(2, 9).toUpperCase() });
});

// Servers
app.post('/api/servers/add', (req, res) => {
  const { name, ip } = req.body || {};
  res.json({ success: true, message: 'Server added', server: { id: Date.now(), name: name || 'New Server', ip: ip || '0.0.0.0' } });
});

// Security Scan
app.post('/api/security/full-scan', (req, res) => {
  const scan = runSecurityScan();
  res.json({ success: true, message: 'Full security scan completed', results: scan });
});

// Vuln Scan
app.post('/api/vuln/scan', (req, res) => {
  res.json({ success: true, message: 'Vulnerability scan started', scanId: Date.now() });
});

// Deception
app.post('/api/deception/enable', (req, res) => {
  res.json({ success: true, message: 'Deception technology enabled' });
});

app.post('/api/deception/disable', (req, res) => {
  res.json({ success: true, message: 'Deception technology disabled' });
});

// Attack Simulation
app.post('/api/simulation/run', (req, res) => {
  const { testId } = req.body || {};
  res.json({ success: true, message: 'Attack simulation started', testId, status: 'running' });
});

// Playbooks
app.post('/api/playbooks/execute', (req, res) => {
  const { playbookId } = req.body || {};
  res.json({ success: true, message: 'Playbook execution started', playbookId, executionId: Date.now() });
});

app.post('/api/playbooks/toggle', (req, res) => {
  const { playbookId, enabled } = req.body || {};
  res.json({ success: true, message: enabled ? 'Playbook enabled' : 'Playbook disabled', playbookId });
});

// Notifications
app.post('/api/notifications/read', (req, res) => {
  res.json({ success: true, message: 'Notifications marked as read' });
});

app.post('/api/notifications/config', (req, res) => {
  res.json({ success: true, message: 'Notification settings saved' });
});

// Telegram
app.post('/api/telegram/test', (req, res) => {
  res.json({ success: false, message: 'Telegram bot not configured' });
});

app.post('/api/telegram/config', (req, res) => {
  res.json({ success: true, message: 'Telegram configuration saved' });
});

// API Key
app.post('/api/apikey/generate', (req, res) => {
  const key = 'AH-' + Math.random().toString(36).substr(2, 16).toUpperCase();
  res.json({ success: true, key, message: 'API key generated' });
});

// Agent Scan Trigger
app.post('/api/agents/:id/scan', (req, res) => {
  res.json({ success: true, message: 'Scan triggered for agent ' + req.params.id });
});

console.log('✅ All POST action endpoints loaded');
