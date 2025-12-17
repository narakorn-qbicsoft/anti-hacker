const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const cors = require('cors');
const path = require('path');
const { execSync } = require('child_process');

const ThreatEngine = require('../core/ThreatEngine');

const app = express();
const server = http.createServer(app);
const wss = new WebSocket.Server({ server, path: '/ws' });

const PORT = process.env.PORT || 3001;
const DATA_PATH = '/var/lib/anti-hacker';

const engine = new ThreatEngine({ dataPath: DATA_PATH, autoResponse: true });

let lastScanResult = null;
let scanHistory = [];

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '../dashboard/public')));

const wsClients = new Set();

wss.on('connection', (ws) => {
  wsClients.add(ws);
  ws.send(JSON.stringify({ type: 'init', data: { status: getSystemStatus(), lastScan: lastScanResult }}));
  ws.on('close', () => wsClients.delete(ws));
});

function broadcast(type, data) {
  const msg = JSON.stringify({ type, data, timestamp: new Date().toISOString() });
  for (const client of wsClients) {
    if (client.readyState === WebSocket.OPEN) client.send(msg);
  }
}

engine.on('scan:complete', (result) => {
  lastScanResult = result;
  scanHistory.unshift(result);
  if (scanHistory.length > 100) scanHistory.pop();
  broadcast('scan:complete', result);
});

engine.on('threats:detected', (threats) => broadcast('threats:detected', threats));
engine.on('alert:critical', (result) => broadcast('alert:critical', result));
engine.on('response:executed', (actions) => broadcast('response:executed', actions));

function getSystemStatus() {
  try {
    const hostname = execSync('hostname', { encoding: 'utf-8' }).trim();
    const uptime = parseFloat(execSync('cat /proc/uptime', { encoding: 'utf-8' }).split(' ')[0]);
    const loadavg = execSync('cat /proc/loadavg', { encoding: 'utf-8' }).split(' ').slice(0, 3);
    const memInfo = execSync('free -b', { encoding: 'utf-8' }).split('\n')[1].split(/\s+/);
    const diskInfo = execSync("df -B1 / | tail -1", { encoding: 'utf-8' }).split(/\s+/);
    
    let fail2ban = { enabled: false };
    try {
      const f2b = execSync('sudo -n fail2ban-client status sshd 2>/dev/null', { encoding: 'utf-8' });
      const banned = f2b.match(/Currently banned:\s*(\d+)/);
      const total = f2b.match(/Total banned:\s*(\d+)/);
      fail2ban = { enabled: true, currentlyBanned: banned ? parseInt(banned[1]) : 0, totalBanned: total ? parseInt(total[1]) : 0 };
    } catch (e) {}
    
    const days = Math.floor(uptime / 86400);
    const hours = Math.floor((uptime % 86400) / 3600);
    
    return {
      hostname, platform: process.platform, arch: process.arch,
      uptime: { seconds: uptime, formatted: days + 'd ' + hours + 'h' },
      cpu: { cores: parseInt(execSync('nproc', { encoding: 'utf-8' })), loadAvg: loadavg.map(parseFloat) },
      memory: { total: parseInt(memInfo[1]), used: parseInt(memInfo[2]), percent: ((parseInt(memInfo[2]) / parseInt(memInfo[1])) * 100).toFixed(1) },
      disk: { total: parseInt(diskInfo[1]), used: parseInt(diskInfo[2]), percent: diskInfo[4] },
      fail2ban, engineStats: engine.getStats()
    };
  } catch (e) { return { error: e.message }; }
}

app.get('/api/status', (req, res) => res.json({ status: 'running', system: getSystemStatus(), lastScan: lastScanResult, scanCount: scanHistory.length }));
app.get('/api/threats', (req, res) => res.json({ threats: scanHistory.flatMap(s => s.threats || []).slice(0, 100) }));
app.get('/api/scan', async (req, res) => { const result = await engine.runFullScan(); res.json(result); });

app.post('/api/response', async (req, res) => {
  const { action, target } = req.body;
  if (!action || !target) return res.status(400).json({ error: 'action and target required' });
  try {
    if (action === 'kill') { execSync('kill -9 ' + target + ' 2>/dev/null'); res.json({ success: true, message: 'Process ' + target + ' killed' }); }
    else if (action === 'block') { execSync('sudo -n fail2ban-client set sshd banip ' + target + ' 2>/dev/null'); res.json({ success: true, message: 'IP ' + target + ' blocked' }); }
    else if (action === 'unblock') { execSync('sudo -n fail2ban-client set sshd unbanip ' + target + ' 2>/dev/null'); res.json({ success: true, message: 'IP ' + target + ' unblocked' }); }
    else res.status(400).json({ error: 'Unknown action: ' + action });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/network', (req, res) => res.json({ connections: engine.getNetworkConnections(), listeners: engine.getListeningPorts() }));
app.get('/api/processes', (req, res) => {
  const ps = execSync('ps aux --sort=-%cpu | head -50', { encoding: 'utf-8' });
  res.json({ processes: engine.parseProcessList(ps.split('\n').slice(1).join('\n')) });
});

app.get('/api/fail2ban', (req, res) => {
  try {
    const status = execSync('sudo -n fail2ban-client status sshd 2>/dev/null', { encoding: 'utf-8' });
    const banned = status.match(/Currently banned:\s*(\d+)/);
    const total = status.match(/Total banned:\s*(\d+)/);
    const ips = status.match(/Banned IP list:\s*(.*)/);
    res.json({ enabled: true, currentlyBanned: banned ? parseInt(banned[1]) : 0, totalBanned: total ? parseInt(total[1]) : 0, bannedIPs: ips ? ips[1].split(/\s+/).filter(Boolean) : [] });
  } catch (e) { res.json({ enabled: false }); }
});

// Serve index.html for root
app.get('/', (req, res) => res.sendFile(path.join(__dirname, '../dashboard/public/index.html')));

engine.runFullScan().then(r => console.log('Initial scan: ' + r.threats.length + ' threats, risk: ' + r.riskScore));
setInterval(() => engine.runFullScan().catch(console.error), 30000);

server.listen(PORT, '0.0.0.0', () => {
  console.log('\n╔══════════════════════════════════════════════════════════════╗');
  console.log('║   🛡️  Anti-Hacker Security Platform v2.0                     ║');
  console.log('║   Dashboard: http://0.0.0.0:' + PORT + '                            ║');
  console.log('║   WebSocket: ws://0.0.0.0:' + PORT + '/ws                           ║');
  console.log('╚══════════════════════════════════════════════════════════════╝\n');
});

module.exports = { app, server, engine };

// ============ Notification & Report APIs ============
const notificationService = require('../notifications/NotificationService');
const reportGenerator = require('../reports/ReportGenerator');

// Initialize report generator
reportGenerator.init();

// Notification endpoints
app.get('/api/notifications/config', (req, res) => {
  res.json(notificationService.getConfig());
});

app.post('/api/notifications/configure', (req, res) => {
  const { channel, settings } = req.body;
  const result = notificationService.configure(channel, settings);
  res.json({ success: result });
});

app.post('/api/notifications/test', async (req, res) => {
  const result = await notificationService.test();
  res.json(result);
});

app.get('/api/notifications/history', (req, res) => {
  const limit = parseInt(req.query.limit) || 50;
  res.json({ history: notificationService.getHistory(limit) });
});

// Report endpoints
app.get('/api/reports/summary', (req, res) => {
  const hours = parseInt(req.query.hours) || 24;
  res.json(reportGenerator.getSummary(hours));
});

app.get('/api/reports/timeseries', (req, res) => {
  const hours = parseInt(req.query.hours) || 24;
  const interval = req.query.interval || 'hour';
  res.json({ data: reportGenerator.getTimeSeries(hours, interval) });
});

app.get('/api/reports/threats', (req, res) => {
  const hours = parseInt(req.query.hours) || 24;
  res.json({ data: reportGenerator.getThreatBreakdown(hours) });
});

app.get('/api/reports/full', (req, res) => {
  const hours = parseInt(req.query.hours) || 24;
  res.json(reportGenerator.getReportData(hours));
});

// Logs endpoint
app.get('/api/logs', async (req, res) => {
  try {
    const { execSync } = require('child_process');
    const logs = execSync('journalctl -n 50 --no-pager -o short-iso 2>/dev/null || tail -50 /var/log/auth.log 2>/dev/null || echo "No logs"', { encoding: 'utf-8' });
    const lines = logs.trim().split('\n').filter(l => l).map(line => {
      const match = line.match(/^(\S+\s+\S+|\S+)\s+(.+)$/);
      return {
        timestamp: match ? match[1] : '',
        message: match ? match[2] : line,
        type: line.includes('error') ? 'ERROR' : line.includes('fail') ? 'WARN' : line.includes('session') ? 'AUTH' : 'INFO',
      };
    });
    res.json({ logs: lines });
  } catch (e) {
    res.json({ logs: [], error: e.message });
  }
});

// Hook into scan to record history and send notifications
const originalEmit = engine.emit?.bind(engine);
if (engine.on) {
  engine.on('scan:complete', async (scanResult) => {
    // Record scan
    await reportGenerator.recordScan(scanResult);
    
    // Send notifications based on severity
    if (scanResult.riskScore >= 80) {
      await notificationService.alertCritical(
        'Critical Security Alert',
        `Risk score: ${scanResult.riskScore}, Threats: ${scanResult.threats?.length || 0}`,
        { riskScore: scanResult.riskScore }
      );
    } else if (scanResult.riskScore >= 50) {
      await notificationService.alertHigh(
        'High Risk Alert', 
        `Risk score: ${scanResult.riskScore}`,
        { riskScore: scanResult.riskScore }
      );
    }
  });
}

console.log('[API] Notification & Report APIs loaded');

// ============ AI ANOMALY DETECTION APIs ============
const AnomalyDetector = require('../core/AnomalyDetector');
const FileIntegrityMonitor = require('../core/FileIntegrityMonitor');

const anomalyDetector = new AnomalyDetector();
const fim = new FileIntegrityMonitor();

// Initialize FIM baseline if not exists
if (!fim.getStatus().hasBaseline) {
  fim.createBaseline();
  console.log('[FIM] Initial baseline created');
}

// AI Insights endpoint
app.get('/api/ai/insights', (req, res) => {
  try {
    // Feed current metrics to AI
    const cpuLoad = parseFloat(execSync("cat /proc/loadavg | awk '{print $1}'", { encoding: 'utf-8' })) * 25 || 0;
    const memInfo = execSync("free | grep Mem | awk '{print $3/$2 * 100}'", { encoding: 'utf-8' });
    const connections = engine.getNetworkConnections().length;
    
    anomalyDetector.analyzeSystem({
      cpu: cpuLoad,
      memory: parseFloat(memInfo) || 0,
      connections: connections,
      processCount: engine.getProcessList().length
    });
    
    res.json(anomalyDetector.getInsights());
  } catch (e) {
    res.json({ error: e.message, learningStatus: anomalyDetector.getLearningStatus() });
  }
});

// AI Anomalies
app.get('/api/ai/anomalies', (req, res) => {
  const limit = parseInt(req.query.limit) || 20;
  res.json({ anomalies: anomalyDetector.getAnomalies(limit) });
});

// AI Predictions
app.get('/api/ai/predictions', (req, res) => {
  res.json({ predictions: anomalyDetector.predictThreats() });
});

// File Integrity Monitor endpoints
app.get('/api/fim/status', (req, res) => {
  res.json(fim.getStatus());
});

app.post('/api/fim/check', async (req, res) => {
  res.json(await fim.checkIntegrity());
});

app.get('/api/fim/alerts', (req, res) => {
  res.json(fim.getAlerts());
});

app.post('/api/fim/baseline', (req, res) => {
  res.json(fim.createBaseline());
});

app.post('/api/fim/acknowledge', (req, res) => {
  const { path } = req.body;
  if (!path) return res.status(400).json({ error: 'Path required' });
  res.json(fim.acknowledgeChange(path));
});

app.post('/api/fim/add', (req, res) => {
  const { path } = req.body;
  if (!path) return res.status(400).json({ error: 'Path required' });
  res.json(fim.addPath(path));
});

console.log('[API] AI Anomaly Detection & File Integrity Monitor APIs loaded');

// Historical Analytics
const HistoricalAnalytics = require('../core/HistoricalAnalytics');
const analytics = new HistoricalAnalytics();

// Analytics APIs
app.get('/api/analytics/summary', (req, res) => {
  res.json(analytics.getDashboardSummary());
});

app.get('/api/analytics/threats', (req, res) => {
  const hours = parseInt(req.query.hours) || 24;
  res.json(analytics.getThreatStats(hours));
});

app.get('/api/analytics/blocks', (req, res) => {
  const hours = parseInt(req.query.hours) || 24;
  res.json(analytics.getBlockStats(hours));
});

app.get('/api/analytics/chart/:type', (req, res) => {
  const { type } = req.params;
  const hours = parseInt(req.query.hours) || 24;
  const interval = req.query.interval || 'hour';
  res.json(analytics.getChartData(type, hours, interval));
});

app.get('/api/analytics/metrics', (req, res) => {
  const hours = parseInt(req.query.hours) || 24;
  res.json(analytics.getMetricHistory(hours));
});

// Record data endpoints
app.post('/api/analytics/record/threat', (req, res) => {
  analytics.recordThreat(req.body);
  res.json({ success: true });
});

app.post('/api/analytics/record/block', (req, res) => {
  const { ip, reason } = req.body;
  analytics.recordBlock(ip, reason);
  res.json({ success: true });
});

console.log('[API] Historical Analytics APIs loaded');

