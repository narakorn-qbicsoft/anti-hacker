const express = require('express');
const path = require('path');
const fs = require('fs');
const { execSync } = require('child_process');
const os = require('os');

const app = express();
const PORT = process.env.PORT || 3001;

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const STATE_FILE = '/var/lib/anti-hacker/state.json';
const ALERTS_FILE = '/var/lib/anti-hacker/alerts.jsonl';

function readState() { try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')); } catch { return { alerts: [], lastUpdate: null }; } }
function readAlerts(limit = 100) { try { return fs.readFileSync(ALERTS_FILE, 'utf8').trim().split('\n').filter(Boolean).map(l => JSON.parse(l)).reverse().slice(0, limit); } catch { return []; } }
function execCommand(cmd) { try { return execSync(cmd, { encoding: 'utf8', timeout: 10000 }).trim(); } catch (e) { return e.stdout || ''; } }

function getSystemInfo() {
  const uptime = os.uptime(), totalMem = os.totalmem(), freeMem = os.freemem(), usedMem = totalMem - freeMem, cpus = os.cpus();
  const cpuLoad = os.loadavg(), cpuCount = cpus.length, cpuPercent = Math.min(100, Math.round((cpuLoad[0] / cpuCount) * 100));
  const memPercent = Math.round((usedMem / totalMem) * 100);
  let diskInfo = { total: 0, used: 0, percent: 0 };
  try { const df = execCommand('df -B1 / | tail -1').split(/\s+/); diskInfo = { total: parseInt(df[1]) || 0, used: parseInt(df[2]) || 0, percent: parseInt(df[4]) || 0 }; } catch {}
  const formatUptime = (s) => { const d = Math.floor(s/86400), h = Math.floor((s%86400)/3600), m = Math.floor((s%3600)/60); return d > 0 ? d+'d '+h+'h' : h > 0 ? h+'h '+m+'m' : m+'m'; };
  const formatBytes = (b) => { if (b === 0) return '0 B'; const k = 1024, s = ['B','KB','MB','GB','TB'], i = Math.floor(Math.log(b)/Math.log(k)); return parseFloat((b/Math.pow(k,i)).toFixed(2))+' '+s[i]; };
  return { hostname: os.hostname(), platform: os.platform(), arch: os.arch(), kernel: os.release(), uptime, uptimeFormatted: formatUptime(uptime), cpu: cpuPercent, cpuModel: cpus[0]?.model || 'Unknown', cpuCores: cpuCount, loadAvg: cpuLoad, memory: memPercent, memoryTotal: formatBytes(totalMem), memoryUsed: formatBytes(usedMem), memoryFree: formatBytes(freeMem), disk: diskInfo };
}

function getFail2banStatus() {
  try { const s = execCommand('sudo -n fail2ban-client status sshd 2>/dev/null'); return { enabled: true, currentlyBanned: parseInt(s.match(/Currently banned:\s*(\d+)/)?.[1] || 0), totalBanned: parseInt(s.match(/Total banned:\s*(\d+)/)?.[1] || 0), bannedIPs: (s.match(/Banned IP list:\s*(.*)$/m)?.[1]?.trim().split(/\s+/).filter(Boolean) || []) }; }
  catch { return { enabled: false, currentlyBanned: 0, totalBanned: 0, bannedIPs: [] }; }
}

function getNetworkConnections() {
  const c = []; try { execCommand('ss -tunap 2>/dev/null | grep ESTAB | head -50').split('\n').filter(Boolean).forEach(l => { const p = l.split(/\s+/), r = p[5] || ''; if (r && !r.startsWith('127.')) c.push({ protocol: p[0], local: p[4] || '', remote: r, ip: r.split(':')[0], process: (p[6] || '').replace(/.*"([^"]+)".*/, '$1'), blocked: false }); }); } catch {} return c;
}

function getOpenPorts() {
  const ports = []; try { execCommand('ss -tulnp 2>/dev/null').split('\n').slice(1).filter(Boolean).forEach(l => { const p = l.split(/\s+/), m = (p[4] || '').match(/:(\d+)$/); if (m) ports.push({ port: parseInt(m[1]), protocol: p[0].replace('tcp','TCP').replace('udp','UDP'), process: (p[6] || '').replace(/.*"([^"]+)".*/, '$1') || 'unknown' }); }); } catch {} return ports.sort((a,b) => a.port - b.port);
}

function getSuspiciousProcesses() {
  const s = []; try { execCommand('ps aux --sort=-%cpu 2>/dev/null | head -20').split('\n').slice(1).filter(Boolean).forEach(l => { const p = l.split(/\s+/), cpu = parseFloat(p[2]) || 0, cmd = p.slice(10).join(' '); if (cpu > 80 || /crypto|miner|xmr|stratum/i.test(cmd) || /\/dev\/shm|\/tmp\/\./i.test(cmd)) s.push({ user: p[0], pid: p[1], cpu, mem: parseFloat(p[3]) || 0, command: cmd.substring(0, 100), reason: cpu > 80 ? 'High CPU' : 'Suspicious' }); }); } catch {} return s;
}

function getRecentLogins() {
  const l = []; try { execCommand('last -n 20 -i 2>/dev/null').split('\n').filter(Boolean).forEach(line => { if (line.includes('still logged in') || line.match(/pts\/|tty/)) { const p = line.split(/\s+/); l.push({ user: p[0], terminal: p[1], ip: p[2], time: p.slice(3, 7).join(' '), status: line.includes('still logged in') ? 'active' : 'ended' }); } }); } catch {} return l;
}

function getAuthFailures() {
  const f = []; try { execCommand('grep "Failed password" /var/log/auth.log 2>/dev/null | tail -50').split('\n').filter(Boolean).forEach(l => { const ip = l.match(/from (\d+\.\d+\.\d+\.\d+)/), u = l.match(/for (?:invalid user )?(\w+)/), t = l.match(/^(\w+\s+\d+\s+[\d:]+)/); if (ip) f.push({ ip: ip[1], user: u?.[1] || 'unknown', time: t?.[1] || 'unknown' }); }); } catch {} return f;
}

function runSecurityScan() {
  const r = { timestamp: new Date().toISOString(), ports: getOpenPorts(), processes: getSuspiciousProcesses(), connections: getNetworkConnections(), vulnerabilities: [], score: 100 };
  [23, 21, 25, 135, 139, 445, 3389].forEach(dp => { const p = r.ports.find(x => x.port === dp); if (p) { r.vulnerabilities.push({ severity: 'high', type: 'Dangerous Port', details: 'Port '+dp+' open ('+p.process+')', recommendation: 'Close port '+dp }); r.score -= 10; } });
  r.processes.forEach(p => { r.vulnerabilities.push({ severity: 'critical', type: 'Suspicious Process', details: p.command+' (PID: '+p.pid+', CPU: '+p.cpu+'%)', recommendation: 'Investigate and terminate' }); r.score -= 15; });
  if (!getFail2banStatus().enabled) { r.vulnerabilities.push({ severity: 'medium', type: 'Fail2ban Inactive', details: 'Not running', recommendation: 'Enable fail2ban' }); r.score -= 10; }
  try { const ssh = fs.readFileSync('/etc/ssh/sshd_config', 'utf8'); if (ssh.includes('PermitRootLogin yes')) { r.vulnerabilities.push({ severity: 'high', type: 'Root Login Enabled', details: 'SSH allows root', recommendation: 'Disable root login' }); r.score -= 10; } } catch {}
  r.score = Math.max(0, r.score); return r;
}

// API
app.get('/api/status', (req, res) => { const s = readState(), sys = getSystemInfo(), f2b = getFail2banStatus(), alerts = readAlerts(10); res.json({ status: 'running', lastUpdate: s.lastUpdate, system: sys, fail2ban: f2b, alerts, stats: { totalAlerts: alerts.length, criticalAlerts: alerts.filter(a => a.severity === 'critical').length, blockedIPs: f2b.currentlyBanned } }); });
app.get('/api/alerts', (req, res) => { let a = readAlerts(parseInt(req.query.limit) || 100); if (req.query.severity) a = a.filter(x => x.severity === req.query.severity); res.json(a); });
app.get('/api/system', (req, res) => res.json(getSystemInfo()));
app.get('/api/connections', (req, res) => res.json(getNetworkConnections()));
app.get('/api/ports', (req, res) => res.json(getOpenPorts()));
app.get('/api/processes', (req, res) => res.json(getSuspiciousProcesses()));
app.get('/api/threats', (req, res) => res.json(readState().alerts || []));
app.get('/api/fail2ban', (req, res) => res.json(getFail2banStatus()));
app.get('/api/logins', (req, res) => res.json(getRecentLogins()));
app.get('/api/auth-failures', (req, res) => res.json(getAuthFailures()));
app.post('/api/scan', (req, res) => { const r = runSecurityScan(); res.json({ success: true, threats: r.vulnerabilities.length, score: r.score, results: r }); });
app.post('/api/kill-process', (req, res) => { const { pid } = req.body; if (!pid) return res.status(400).json({ error: 'PID required' }); try { execSync('kill -9 '+pid); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); } });
app.post('/api/block-ip', (req, res) => { const { ip } = req.body; if (!ip || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return res.status(400).json({ error: 'Valid IP required' }); try { execSync('sudo -n fail2ban-client set sshd banip '+ip); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); } });
app.post('/api/unblock-ip', (req, res) => { const { ip } = req.body; if (!ip || !/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return res.status(400).json({ error: 'Valid IP required' }); try { execSync('sudo -n fail2ban-client set sshd unbanip '+ip); res.json({ success: true }); } catch (e) { res.status(500).json({ error: e.message }); } });


// Start server
app.listen(PORT, "0.0.0.0", () => {
  console.log("🛡️ Anti-Hacker Dashboard running on http://0.0.0.0:" + PORT);
});
