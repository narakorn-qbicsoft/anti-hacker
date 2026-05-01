const http = require('http');
const https = require('https');
const { execSync, exec } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const pathModule = require('path');

// 🛡️ Protected Apps - ห้าม block port และห้าม kill process ของแอปเหล่านี้
const PROTECTED_APPS = [
    { name: 'ai-document', port: 8742, process: 'AI-Document' },
    { name: 'ai-chat-demo', port: 5000, process: 'AI-Chat-Demo' },
    { name: 'ai-addproduct', port: 3009, process: 'ai-addproduct' },
    { name: 'ocp', port: 6443, process: 'ocp' },
    { name: 'openshift', port: 8443, process: 'openshift' },
    { name: 'crio', port: 0, process: 'crio' },
    { name: 'kubelet', port: 10250, process: 'kubelet' },
];
const PROTECTED_PORTS = PROTECTED_APPS.map(a => a.port);
const PROTECTED_PROCESSES = PROTECTED_APPS.map(a => a.process);

// Load .env
const envPath = pathModule.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
    fs.readFileSync(envPath, 'utf-8').split('\n').forEach(line => {
        const [key, ...vals] = line.split('=');
        if (key && !key.startsWith('#')) process.env[key.trim()] = vals.join('=').trim();
    });
}

const PORT = process.env.PORT || 8888;
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'security123!';
const SESSION_COOKIE = 'ah_session';
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const sessions = new Map();
let actionLogs = [];

function addLog(action, status, detail) {
    actionLogs.unshift({ time: new Date().toLocaleString('th-TH'), action, status, detail });
    if (actionLogs.length > 50) actionLogs.pop();
}

// ==================== AUTH HELPERS ====================
function parseCookies(req) {
    const header = req.headers.cookie || '';
    const cookies = {};
    header.split(';').forEach(part => {
        const [k, v] = part.split('=');
        if (k) cookies[k.trim()] = decodeURIComponent((v || '').trim());
    });
    return cookies;
}

function setCookie(res, name, value, opts = {}) {
    const parts = [name + '=' + encodeURIComponent(value)];
    if (opts.path) parts.push('Path=' + opts.path);
    if (opts.httpOnly) parts.push('HttpOnly');
    if (opts.sameSite) parts.push('SameSite=' + opts.sameSite);
    if (opts.maxAge) parts.push('Max-Age=' + opts.maxAge);
    res.setHeader('Set-Cookie', parts.join('; '));
}

function createSession(username) {
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { user: username, createdAt: Date.now() });
    return token;
}

function getSession(req) {
    const cookies = parseCookies(req);
    const token = cookies[SESSION_COOKIE];
    if (!token) return null;
    const s = sessions.get(token);
    if (!s) return null;
    if (Date.now() - s.createdAt > SESSION_TTL_MS) {
        sessions.delete(token);
        return null;
    }
    return s;
}

function destroySession(req, res) {
    const cookies = parseCookies(req);
    const token = cookies[SESSION_COOKIE];
    if (token) sessions.delete(token);
    setCookie(res, SESSION_COOKIE, '', { path: '/', maxAge: 0 });
}

function readBody(req) {
    return new Promise(resolve => {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => resolve(body));
    });
}

function parseUrlEncoded(body) {
    const result = {};
    body.split('&').forEach(part => {
        const [k, v] = part.split('=');
        if (k) result[decodeURIComponent(k)] = decodeURIComponent((v || '').replace(/\+/g, ' '));
    });
    return result;
}

// ==================== SYSTEM INFO ====================
function getSystemInfo() {
    const info = {};
    try { info.hostname = execSync('hostname', { encoding: 'utf-8' }).trim(); } catch { info.hostname = 'unknown'; }
    try { info.os = execSync('lsb_release -d 2>/dev/null | cut -f2 || cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2 | tr -d \\"', { encoding: 'utf-8' }).trim(); } catch { info.os = 'Linux'; }
    try { info.kernel = execSync('uname -r', { encoding: 'utf-8' }).trim(); } catch {}
    try { info.uptime = execSync('uptime -p', { encoding: 'utf-8' }).trim(); } catch {}
    try { const mem = execSync('free -m | grep Mem', { encoding: 'utf-8' }); const parts = mem.split(/\s+/); info.memTotal = parts[1] + 'MB'; info.memUsed = parts[2] + 'MB'; info.memPercent = Math.round(parseInt(parts[2]) / parseInt(parts[1]) * 100) + '%'; } catch {}
    try { const disk = execSync('df -h / | tail -1', { encoding: 'utf-8' }); const parts = disk.split(/\s+/); info.diskTotal = parts[1]; info.diskUsed = parts[2]; info.diskPercent = parts[4]; } catch {}
    try { info.ip = execSync("hostname -I | awk '{print $1}'", { encoding: 'utf-8' }).trim(); } catch {}
    try { info.cpuCores = execSync('nproc', { encoding: 'utf-8' }).trim(); } catch {}
    try { info.loadAvg = execSync("cat /proc/loadavg | awk '{print $1}'", { encoding: 'utf-8' }).trim(); } catch {}
    return info;
}

function getSecurityStatus() {
    const s = { firewall: { on: false, detail: '' }, fail2ban: { on: false, installed: false, detail: '' }, updates: { count: 0 }, ports: { dangerous: [], safe: true }, processes: { suspicious: [], safe: true } };
    try { const u = execSync('ufw status 2>/dev/null', { encoding: 'utf-8' }); s.firewall.on = u.includes('Status: active'); s.firewall.detail = s.firewall.on ? 'ทำงานอยู่' : 'ไม่ได้เปิด'; } catch { s.firewall.detail = 'ไม่ได้ติดตั้ง'; }
    try { execSync('which fail2ban-client 2>/dev/null'); s.fail2ban.installed = true; const f = execSync('systemctl is-active fail2ban 2>/dev/null', { encoding: 'utf-8' }); s.fail2ban.on = f.trim() === 'active'; s.fail2ban.detail = s.fail2ban.on ? 'ทำงานอยู่' : 'หยุดอยู่'; } catch { s.fail2ban.detail = 'ไม่ได้ติดตั้ง'; }
    try { const u = execSync('apt list --upgradable 2>/dev/null | wc -l', { encoding: 'utf-8' }); s.updates.count = Math.max(0, parseInt(u.trim()) - 1); } catch {}
    const dp = [23, 135, 139, 445, 3389];
    try { const n = execSync('ss -tuln 2>/dev/null || netstat -tuln', { encoding: 'utf-8' }); dp.forEach(p => { if (!PROTECTED_PORTS.includes(p) && (n.includes(':' + p + ' ') || n.includes(':' + p + '\t'))) { s.ports.dangerous.push(p); s.ports.safe = false; } }); } catch {}
    const mal = ['xmrig', 'cryptominer', 'minerd', 'kinsing'];
    try { const ps = execSync('ps aux 2>/dev/null', { encoding: 'utf-8' }).toLowerCase(); mal.forEach(m => { if (ps.includes(m) && !PROTECTED_PROCESSES.some(pp => m.includes(pp))) { s.processes.suspicious.push(m); s.processes.safe = false; } }); } catch {}
    return s;
}

function getRecentLogs() {
    const logs = {};
    try { logs.authFailed = execSync('grep "Failed password" /var/log/auth.log 2>/dev/null | tail -20 || echo ""', { encoding: 'utf-8' }); } catch {}
    try { logs.sshConnections = execSync('who 2>/dev/null || echo ""', { encoding: 'utf-8' }); } catch {}
    return logs;
}

function getNetworkInfo() {
    const net = {};
    try { net.listeningPorts = execSync('ss -tuln 2>/dev/null | grep LISTEN || netstat -tuln | grep LISTEN', { encoding: 'utf-8' }); } catch {}
    try { net.established = execSync('ss -tun 2>/dev/null | grep ESTAB | head -10 || netstat -tun | grep ESTABLISHED | head -10', { encoding: 'utf-8' }); } catch {}
    return net;
}

// ==================== AI ENGINE ====================
class AIEngine {
    constructor() { this.mode = process.env.AI_MODE || 'auto'; this.activeProvider = null; }
    
    async init() {
        if (this.mode !== 'auto') { this.activeProvider = this.mode; return; }
        try { const res = await this.httpReq('http://localhost:11434/api/tags', 'GET'); if (res && res.models) { this.activeProvider = 'ollama'; return; } } catch {}
        if (process.env.ANTHROPIC_API_KEY) { this.activeProvider = 'claude'; return; }
        if (process.env.OPENAI_API_KEY) { this.activeProvider = 'openai'; return; }
        this.activeProvider = 'rules';
    }
    
    httpReq(url, method, data = null, headers = {}) {
        return new Promise((resolve, reject) => {
            const urlObj = new URL(url);
            const lib = urlObj.protocol === 'https:' ? https : http;
            const opts = { hostname: urlObj.hostname, port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80), path: urlObj.pathname + urlObj.search, method, headers: { 'Content-Type': 'application/json', ...headers } };
            const req = lib.request(opts, res => { let b = ''; res.on('data', c => b += c); res.on('end', () => { try { resolve(JSON.parse(b)); } catch { resolve(b); } }); });
            req.on('error', reject);
            req.setTimeout(60000, () => { req.destroy(); reject(new Error('Timeout')); });
            if (data) req.write(JSON.stringify(data));
            req.end();
        });
    }
    
    async chat(userMessage) {
        const sysInfo = getSystemInfo();
        const status = getSecurityStatus();
        const logs = getRecentLogs();
        const network = getNetworkInfo();
        
        const systemContext = `คุณเป็น Security AI สำหรับเครื่อง Linux นี้โดยเฉพาะ ตอบภาษาไทย สั้นกระชับ ใช้ emoji
📊 ข้อมูลเครื่องนี้:
- Hostname: ${sysInfo.hostname}
- OS: ${sysInfo.os}
- IP: ${sysInfo.ip}
- RAM: ${sysInfo.memUsed}/${sysInfo.memTotal}
- Disk: ${sysInfo.diskUsed}/${sysInfo.diskTotal} (${sysInfo.diskPercent})
- Uptime: ${sysInfo.uptime}
🛡️ สถานะความปลอดภัย:
- Firewall: ${status.firewall.on ? '✅ เปิด' : '❌ ปิด'}
- Fail2Ban: ${status.fail2ban.on ? '✅ เปิด' : status.fail2ban.installed ? '⚠️ ปิดอยู่' : '❌ ไม่ได้ติดตั้ง'}
- Updates รอ: ${status.updates.count} รายการ
- Port อันตราย: ${status.ports.safe ? '✅ ปลอดภัย' : '❌ เปิดอยู่: ' + status.ports.dangerous.join(',')}
- Malware: ${status.processes.safe ? '✅ ไม่พบ' : '❌ พบ: ' + status.processes.suspicious.join(',')}
ตอบจากข้อมูลจริงของระบบนี้ สั้นกระชับ`;
        
        try {
            if (this.activeProvider === 'ollama') {
                const res = await this.httpReq('http://localhost:11434/api/generate', 'POST', { model: process.env.OLLAMA_MODEL || 'llama3.2:3b', prompt: systemContext + '\n\nคำถาม: ' + userMessage, stream: false });
                return res.response || 'ไม่สามารถวิเคราะห์ได้';
            }
            if (this.activeProvider === 'claude') {
                const res = await this.httpReq('https://api.anthropic.com/v1/messages', 'POST', { model: 'claude-3-haiku-20240307', max_tokens: 1024, system: systemContext, messages: [{ role: 'user', content: userMessage }] }, { 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' });
                return res.content?.[0]?.text || 'ไม่สามารถวิเคราะห์ได้';
            }
            if (this.activeProvider === 'openai') {
                const res = await this.httpReq('https://api.openai.com/v1/chat/completions', 'POST', { model: 'gpt-4o-mini', messages: [{ role: 'system', content: systemContext }, { role: 'user', content: userMessage }], max_tokens: 1024 }, { 'Authorization': 'Bearer ' + process.env.OPENAI_API_KEY });
                return res.choices?.[0]?.message?.content || 'ไม่สามารถวิเคราะห์ได้';
            }
            return this.ruleResponse(userMessage, status, sysInfo);
        } catch (e) { console.error('AI Error:', e.message); return this.ruleResponse(userMessage, status, sysInfo); }
    }
    
    ruleResponse(q, status, sysInfo) {
        const lower = q.toLowerCase();
        if (lower.includes('ปลอดภัย') || lower.includes('สถานะ') || lower.includes('ระบบ')) {
            let score = 100;
            if (!status.firewall.on) score -= 25;
            if (!status.fail2ban.on) score -= 15;
            if (!status.ports.safe) score -= 20;
            if (!status.processes.safe) score -= 25;
            return score >= 80 ? '✅ ระบบ ' + sysInfo.hostname + ' ปลอดภัยดี! (' + score + '/100)' : '⚠️ ระบบมีความเสี่ยง (' + score + '/100) กดปุ่ม "แก้ไขทั้งหมด"';
        }
        if (lower.includes('ip') || lower.includes('เครื่อง')) return '📊 ' + sysInfo.hostname + ' | IP: ' + sysInfo.ip + ' | RAM: ' + sysInfo.memUsed + '/' + sysInfo.memTotal;
        return '🤖 ถามได้เลย เช่น "ระบบปลอดภัยไหม" หรือ "IP เครื่องคืออะไร"';
    }
    
    async analyzeAttacks() {
        const logs = getRecentLogs();
        if (!logs.authFailed || !logs.authFailed.trim()) return { safe: true, message: '✅ ไม่พบการโจมตี', attacks: [] };
        const ips = {}; const re = /from\s+(\d+\.\d+\.\d+\.\d+)/g; let m;
        while ((m = re.exec(logs.authFailed)) !== null) ips[m[1]] = (ips[m[1]] || 0) + 1;
        const attacks = Object.entries(ips).map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count).slice(0, 10);
        if (attacks.length === 0) return { safe: true, message: '✅ ไม่พบการโจมตี', attacks: [] };
        const msg = await this.chat('วิเคราะห์ IP ที่โจมตี: ' + attacks.map(a => a.ip + ':' + a.count).join(', '));
        return { safe: attacks[0]?.count < 10, message: msg, attacks };
    }
    
    getInfo() {
        const p = { ollama: { name: 'Ollama (Local)', icon: '🏠', color: '#10b981' }, claude: { name: 'Claude AI', icon: '🤖', color: '#8b5cf6' }, openai: { name: 'OpenAI GPT', icon: '🧠', color: '#10a37f' }, rules: { name: 'Smart Rules', icon: '📋', color: '#f59e0b' } };
        return p[this.activeProvider] || p.rules;
    }
}

const ai = new AIEngine();

// ==================== ACTIONS ====================
function runCmd(cmd) {
    return new Promise(resolve => {
        exec(cmd, { timeout: 120000 }, (err, stdout, stderr) => resolve(err ? { success: false, error: err.message, output: stderr || stdout } : { success: true, output: stdout || stderr }));
    });
}

const actions = {
    enableFirewall: async () => { addLog('เปิด Firewall', 'running', '...'); const r = await runCmd('echo "y" | sudo ufw enable'); addLog('เปิด Firewall', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ เปิด Firewall สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    disableFirewall: async () => { const r = await runCmd('sudo ufw disable'); addLog('ปิด Firewall', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ ปิด Firewall สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    installFail2ban: async () => { addLog('ติดตั้ง Fail2Ban', 'running', '...'); await runCmd('apt-get update'); const r = await runCmd('apt-get install -y fail2ban'); if (r.success) await runCmd('systemctl enable fail2ban && systemctl start fail2ban'); addLog('ติดตั้ง Fail2Ban', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ ติดตั้ง Fail2Ban สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    startFail2ban: async () => { const r = await runCmd('systemctl start fail2ban'); addLog('เปิด Fail2Ban', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ เปิด Fail2Ban สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    stopFail2ban: async () => { const r = await runCmd('systemctl stop fail2ban'); addLog('ปิด Fail2Ban', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ ปิด Fail2Ban สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    blockPorts: async () => { for (const p of [23, 135, 139, 445, 3389]) { if (PROTECTED_PORTS.includes(p)) continue; await runCmd('ufw deny ' + p); } addLog('บล็อก Port', 'success', '✅'); return { success: true, message: '✅ บล็อก Port อันตรายสำเร็จ!' }; },
    killSuspicious: async () => { for (const m of ['xmrig', 'cryptominer', 'minerd', 'kinsing']) { if (PROTECTED_PROCESSES.some(pp => m.includes(pp))) continue; await runCmd('pkill -9 -f ' + m); } addLog('หยุด Process', 'success', '✅'); return { success: true, message: '✅ หยุด Process น่าสงสัยสำเร็จ!' }; },
    updateSystem: async () => { addLog('อัปเดต', 'running', '...'); await runCmd('apt-get update'); await runCmd('apt-get upgrade -y'); addLog('อัปเดต', 'success', '✅'); return { success: true, message: '✅ อัปเดตระบบสำเร็จ!' }; },
    fixAll: async () => { const s = getSecurityStatus(); let f = 0; if (!s.firewall.on) { await actions.enableFirewall(); f++; } if (!s.fail2ban.installed) { await actions.installFail2ban(); f++; } else if (!s.fail2ban.on) { await actions.startFail2ban(); f++; } if (!s.ports.safe) { await actions.blockPorts(); f++; } if (!s.processes.safe) { await actions.killSuspicious(); f++; } return { success: true, message: '✅ แก้ไข ' + f + ' รายการสำเร็จ!' }; }
};

// ==================== UTILS ====================
function checkPw(pw) {
    let score = 0; const tips = [];
    if (pw.length >= 8) score += 20; else tips.push('❌ ควรมี 8+ ตัว');
    if (pw.length >= 12) score += 10;
    if (pw.length >= 16) score += 10;
    if (/[a-z]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวพิมพ์เล็ก');
    if (/[A-Z]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวพิมพ์ใหญ่');
    if (/[0-9]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวเลข');
    if (/[^a-zA-Z0-9]/.test(pw)) score += 15; else tips.push('❌ ใส่อักขระพิเศษ');
    score = Math.max(0, Math.min(100, score));
    const level = score >= 80 ? { text: '🟢 แข็งแกร่ง', color: '#10b981' } : score >= 60 ? { text: '🟡 พอใช้', color: '#f59e0b' } : { text: '🔴 อ่อนแอ', color: '#ef4444' };
    return { score, level, tips };
}

function genPw(len = 16) {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*';
    let pw = ''; const bytes = crypto.randomBytes(len);
    for (let i = 0; i < len; i++) pw += chars[bytes[i] % chars.length];
    return pw;
}

function calcScore(s) {
    let score = 100;
    if (!s.firewall.on) score -= 25;
    if (!s.fail2ban.on) score -= 15;
    if (s.updates.count > 20) score -= 15; else if (s.updates.count > 5) score -= 5;
    if (!s.ports.safe) score -= 20;
    if (!s.processes.safe) score -= 25;
    score = Math.max(0, score);
    const color = score >= 80 ? '#10b981' : score >= 50 ? '#f59e0b' : '#ef4444';
    const label = score >= 80 ? 'ปลอดภัยดี! ✅' : score >= 50 ? 'ควรปรับปรุง ⚠️' : 'อันตราย! 🚨';
    return { value: score, color, label };
}

// ==================== LOGIN PAGE HTML ====================
function getLoginHTML(errorMsg = '') {
    return `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🔐 เข้าสู่ระบบ - Security Dashboard Pro</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🛡️</text></svg>">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#0f172a 0%,#1e1b4b 50%,#0f172a 100%);min-height:100vh;display:flex;align-items:center;justify-content:center;color:#e2e8f0}
.login-container{width:100%;max-width:420px;padding:20px}
.login-card{background:rgba(15,23,42,.95);border-radius:24px;padding:40px;box-shadow:0 25px 50px -12px rgba(0,0,0,.5);border:1px solid rgba(99,102,241,.2)}
.logo{text-align:center;margin-bottom:30px}
.logo-icon{font-size:4em;margin-bottom:10px;display:block}
.logo h1{font-size:1.5em;font-weight:700;background:linear-gradient(135deg,#60a5fa,#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.logo p{color:#64748b;font-size:.9em;margin-top:5px}
.error-msg{background:rgba(239,68,68,.15);border:1px solid #ef4444;color:#fca5a5;padding:12px 16px;border-radius:12px;margin-bottom:20px;font-size:.9em;display:flex;align-items:center;gap:8px}
.form-group{margin-bottom:20px}
.form-group label{display:block;color:#94a3b8;font-size:.875em;margin-bottom:8px;font-weight:500}
.form-group input{width:100%;padding:14px 16px;border:2px solid #334155;border-radius:12px;background:#0f172a;color:#f1f5f9;font-size:1em;transition:all .2s}
.form-group input:focus{outline:none;border-color:#6366f1;box-shadow:0 0 0 3px rgba(99,102,241,.2)}
.form-group input::placeholder{color:#475569}
.btn-login{width:100%;padding:14px;border:none;border-radius:12px;background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff;font-size:1em;font-weight:600;cursor:pointer;transition:all .3s;margin-top:10px}
.btn-login:hover{transform:translateY(-2px);box-shadow:0 10px 20px rgba(99,102,241,.3)}
.btn-login:active{transform:translateY(0)}
.footer{text-align:center;margin-top:30px;color:#475569;font-size:.8em}
.features{display:flex;justify-content:center;gap:20px;margin-top:20px;flex-wrap:wrap}
.feature{display:flex;align-items:center;gap:6px;color:#64748b;font-size:.8em}
</style>
</head>
<body>
<div class="login-container">
<div class="login-card">
<div class="logo">
<span class="logo-icon">🛡️</span>
<h1>Security Dashboard Pro</h1>
<p>ระบบป้องกัน Hacker อัจฉริยะ</p>
</div>
${errorMsg ? '<div class="error-msg">⚠️ ' + errorMsg + '</div>' : ''}
<form method="POST" action="/login">
<div class="form-group">
<label>👤 ชื่อผู้ใช้</label>
<input type="text" name="username" placeholder="admin" autocomplete="username" required autofocus>
</div>
<div class="form-group">
<label>🔑 รหัสผ่าน</label>
<input type="password" name="password" placeholder="••••••••" autocomplete="current-password" required>
</div>
<button type="submit" class="btn-login">🔓 เข้าสู่ระบบ</button>
</form>
<div class="features">
<span class="feature">🔥 Firewall</span>
<span class="feature">🤖 AI Chat</span>
<span class="feature">📊 Monitor</span>
</div>
</div>
<div class="footer">
<p>Security Dashboard Pro v5.0</p>
<p style="margin-top:5px">ต้องรันด้วย sudo เพื่อให้ใช้งานได้เต็มที่</p>
</div>
</div>
</body>
</html>`;
}

// ==================== MAIN DASHBOARD HTML ====================
function getDashboardHTML(session) {
    const sysInfo = getSystemInfo();
    const status = getSecurityStatus();
    const score = calcScore(status);
    const aiInfo = ai.getInfo();
    const user = session.user || 'admin';

    return `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🛡️ Security Dashboard Pro - ${sysInfo.hostname}</title>
<link rel="icon" href="data:image/svg+xml,<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 100 100'><text y='.9em' font-size='90'>🛡️</text></svg>">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh}
.layout{display:flex;min-height:100vh}
.sidebar{width:240px;background:linear-gradient(180deg,#1e1b4b,#0f172a);padding:20px 0;position:fixed;height:100vh;border-right:1px solid #334155}
.sidebar-header{padding:20px;text-align:center;border-bottom:1px solid #334155}
.sidebar-header h2{font-size:1.1em;background:linear-gradient(135deg,#60a5fa,#a78bfa);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.sidebar-user{padding:15px 20px;border-bottom:1px solid #334155;display:flex;align-items:center;gap:10px}
.user-avatar{width:36px;height:36px;background:linear-gradient(135deg,#6366f1,#8b5cf6);border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:1.2em}
.user-info{flex:1}
.user-name{font-weight:600;font-size:.9em}
.user-role{color:#64748b;font-size:.75em}
.nav{padding:15px 10px}
.nav-item{display:flex;align-items:center;gap:12px;padding:12px 15px;border-radius:10px;color:#94a3b8;text-decoration:none;margin-bottom:4px;transition:all .2s;cursor:pointer}
.nav-item:hover,.nav-item.active{background:rgba(99,102,241,.15);color:#a5b4fc}
.nav-item.active{border-left:3px solid #6366f1}
.nav-icon{font-size:1.2em}
.main{margin-left:240px;flex:1;padding:20px}
.header{display:flex;justify-content:space-between;align-items:center;padding:15px 25px;background:rgba(30,27,75,.5);border-radius:16px;margin-bottom:25px;border:1px solid #334155}
.header-title{font-size:1.4em;font-weight:700}
.header-actions{display:flex;gap:10px;align-items:center}
.btn{padding:10px 18px;border:none;border-radius:10px;cursor:pointer;font-weight:600;font-size:.9em;transition:all .2s;display:inline-flex;align-items:center;gap:6px}
.btn-primary{background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff}
.btn-primary:hover{transform:translateY(-1px);box-shadow:0 5px 15px rgba(99,102,241,.3)}
.btn-success{background:linear-gradient(135deg,#10b981,#059669);color:#fff}
.btn-danger{background:linear-gradient(135deg,#ef4444,#dc2626);color:#fff}
.btn-ghost{background:rgba(255,255,255,.05);color:#94a3b8;border:1px solid #334155}
.btn-ghost:hover{background:rgba(255,255,255,.1);color:#e2e8f0}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:20px;margin-bottom:25px}
@media(max-width:1400px){.grid{grid-template-columns:repeat(2,1fr)}}
@media(max-width:768px){.sidebar{display:none}.main{margin-left:0}.grid{grid-template-columns:1fr}}
.stat-card{background:rgba(30,27,75,.5);border-radius:16px;padding:20px;border:1px solid #334155;transition:all .2s}
.stat-card:hover{border-color:#6366f1;transform:translateY(-2px)}
.stat-icon{font-size:2em;margin-bottom:10px}
.stat-value{font-size:1.8em;font-weight:700;margin-bottom:5px}
.stat-label{color:#64748b;font-size:.85em}
.card{background:rgba(30,27,75,.5);border-radius:16px;padding:25px;border:1px solid #334155;margin-bottom:20px}
.card-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:20px}
.card-title{font-size:1.1em;font-weight:600;display:flex;align-items:center;gap:10px}
.score-ring{width:180px;height:180px;margin:0 auto 20px;position:relative}
.score-ring svg{transform:rotate(-90deg)}
.score-value{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);font-size:3em;font-weight:700}
.score-label{text-align:center;font-size:1.2em;font-weight:600}
.status-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(250px,1fr));gap:15px}
.status-item{background:rgba(15,23,42,.5);border-radius:12px;padding:16px;display:flex;align-items:center;gap:12px;border:1px solid #334155}
.status-icon{font-size:1.5em}
.status-info{flex:1}
.status-name{font-weight:600;font-size:.9em}
.status-detail{color:#64748b;font-size:.8em;margin-top:2px}
.status-badge{padding:4px 10px;border-radius:6px;font-size:.75em;font-weight:600}
.badge-on{background:rgba(16,185,129,.2);color:#10b981}
.badge-off{background:rgba(239,68,68,.2);color:#ef4444}
.badge-warn{background:rgba(245,158,11,.2);color:#f59e0b}
.chat-container{background:rgba(15,23,42,.5);border-radius:12px;overflow:hidden}
.chat-header{padding:15px 20px;background:rgba(99,102,241,.1);border-bottom:1px solid #334155;display:flex;align-items:center;gap:12px}
.chat-messages{height:300px;overflow-y:auto;padding:20px}
.chat-msg{max-width:85%;margin-bottom:12px;padding:12px 16px;border-radius:12px;line-height:1.5;white-space:pre-wrap}
.msg-ai{background:rgba(99,102,241,.15);border:1px solid rgba(99,102,241,.3);margin-right:auto;border-bottom-left-radius:4px}
.msg-user{background:linear-gradient(135deg,#6366f1,#8b5cf6);margin-left:auto;border-bottom-right-radius:4px}
.chat-input-area{display:flex;gap:10px;padding:15px;border-top:1px solid #334155;background:rgba(15,23,42,.3)}
.chat-input{flex:1;padding:12px 16px;border:2px solid #334155;border-radius:10px;background:#0f172a;color:#e2e8f0;font-size:.95em}
.chat-input:focus{outline:none;border-color:#6366f1}
.quick-btns{display:flex;gap:8px;flex-wrap:wrap;margin-top:15px}
.quick-btn{padding:8px 14px;background:rgba(255,255,255,.05);border:1px solid #334155;border-radius:8px;color:#94a3b8;font-size:.8em;cursor:pointer;transition:all .2s}
.quick-btn:hover{background:rgba(99,102,241,.15);color:#a5b4fc;border-color:#6366f1}
table{width:100%;border-collapse:collapse}
th,td{padding:12px 15px;text-align:left;border-bottom:1px solid #334155}
th{color:#64748b;font-weight:600;font-size:.85em;text-transform:uppercase}
.toast{position:fixed;bottom:20px;right:20px;padding:15px 25px;border-radius:12px;font-weight:600;z-index:1000;animation:slideIn .3s}
@keyframes slideIn{from{transform:translateX(100%);opacity:0}to{transform:translateX(0);opacity:1}}
.toast-success{background:#10b981;color:#fff}
.toast-error{background:#ef4444;color:#fff}
.ai-badge{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;background:rgba(99,102,241,.15);border-radius:20px;font-size:.8em;color:#a5b4fc}
.page{display:none}
.page.active{display:block}
.tools-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:20px}
.tool-input{width:100%;padding:12px 16px;border:2px solid #334155;border-radius:10px;background:#0f172a;color:#e2e8f0;font-size:1em;margin:10px 0}
.tool-input:focus{outline:none;border-color:#6366f1}
.pw-meter{height:8px;border-radius:4px;background:#334155;margin:10px 0;overflow:hidden}
.pw-fill{height:100%;border-radius:4px;transition:all .3s}
.log-item{display:flex;gap:15px;padding:12px;background:rgba(15,23,42,.5);border-radius:8px;margin-bottom:8px;align-items:center}
.log-time{color:#64748b;font-size:.85em;min-width:160px}
.log-action{flex:1}
.log-status{font-size:.8em;padding:4px 10px;border-radius:6px}
</style>
</head>
<body>
<div class="layout">
<aside class="sidebar">
<div class="sidebar-header">
<div style="font-size:2em;margin-bottom:8px">🛡️</div>
<h2>Security Dashboard Pro</h2>
</div>
<div class="sidebar-user">
<div class="user-avatar">👤</div>
<div class="user-info">
<div class="user-name">${user}</div>
<div class="user-role">Administrator</div>
</div>
</div>
<nav class="nav">
<a href="javascript:void(0)" class="nav-item active" onclick="showPage('overview', this)"><span class="nav-icon">📊</span>ภาพรวม</a>
<a href="javascript:void(0)" class="nav-item" onclick="showPage('security', this)"><span class="nav-icon">🛡️</span>ความปลอดภัย</a>
<a href="javascript:void(0)" class="nav-item" onclick="showPage('ai', this)"><span class="nav-icon">🤖</span>AI Assistant</a>
<a href="javascript:void(0)" class="nav-item" onclick="showPage('tools', this)"><span class="nav-icon">🔧</span>เครื่องมือ</a>
<a href="javascript:void(0)" class="nav-item" onclick="showPage('logs', this)"><span class="nav-icon">📜</span>ประวัติ</a>
<a class="nav-item" href="/logout" style="margin-top:20px;color:#ef4444"><span class="nav-icon">🚪</span>ออกจากระบบ</a>
</nav>
</aside>
<main class="main">
<header class="header">
<div class="header-title">🛡️ Security Dashboard Pro</div>
<div class="header-actions">
<span class="ai-badge">${aiInfo.icon} ${aiInfo.name}</span>
<button class="btn btn-ghost" onclick="location.reload()">🔄 รีเฟรช</button>
<button class="btn btn-primary" onclick="fixAll()">🔧 แก้ไขทั้งหมด</button>
</div>
</header>

<!-- Overview Page -->
<div id="page-overview" class="page active">
<div class="grid">
<div class="stat-card"><div class="stat-icon">💻</div><div class="stat-value">${sysInfo.loadAvg || '0.0'}</div><div class="stat-label">CPU Load</div></div>
<div class="stat-card"><div class="stat-icon">🧠</div><div class="stat-value">${sysInfo.memPercent || 'N/A'}</div><div class="stat-label">RAM ใช้งาน</div></div>
<div class="stat-card"><div class="stat-icon">💾</div><div class="stat-value">${sysInfo.diskPercent || 'N/A'}</div><div class="stat-label">Disk ใช้งาน</div></div>
<div class="stat-card"><div class="stat-icon">⏰</div><div class="stat-value" style="font-size:1em">${sysInfo.uptime || 'N/A'}</div><div class="stat-label">Uptime</div></div>
</div>
<div style="display:grid;grid-template-columns:1fr 2fr;gap:20px">
<div class="card">
<div class="card-header"><span class="card-title">🎯 คะแนนความปลอดภัย</span></div>
<div class="score-ring">
<svg width="180" height="180"><circle cx="90" cy="90" r="80" fill="none" stroke="#334155" stroke-width="12"/><circle cx="90" cy="90" r="80" fill="none" stroke="${score.color}" stroke-width="12" stroke-dasharray="${score.value * 5.02} 502" stroke-linecap="round"/></svg>
<div class="score-value" style="color:${score.color}">${score.value}</div>
</div>
<div class="score-label" style="color:${score.color}">${score.label}</div>
</div>
<div class="card">
<div class="card-header"><span class="card-title">📊 ข้อมูลระบบ</span></div>
<table>
<tr><td style="color:#64748b">🖥️ Hostname</td><td><strong>${sysInfo.hostname}</strong></td></tr>
<tr><td style="color:#64748b">💻 OS</td><td>${sysInfo.os || 'N/A'}</td></tr>
<tr><td style="color:#64748b">🌐 IP Address</td><td><strong>${sysInfo.ip || 'N/A'}</strong></td></tr>
<tr><td style="color:#64748b">🧠 RAM</td><td>${sysInfo.memUsed || 'N/A'} / ${sysInfo.memTotal || 'N/A'}</td></tr>
<tr><td style="color:#64748b">💾 Disk</td><td>${sysInfo.diskUsed || 'N/A'} / ${sysInfo.diskTotal || 'N/A'}</td></tr>
<tr><td style="color:#64748b">⚙️ Kernel</td><td>${sysInfo.kernel || 'N/A'}</td></tr>
</table>
</div>
</div>
</div>

<!-- Security Page -->
<div id="page-security" class="page">
<div class="card">
<div class="card-header"><span class="card-title">🛡️ สถานะความปลอดภัย</span></div>
<div class="status-grid">
<div class="status-item">
<span class="status-icon">🔥</span>
<div class="status-info"><div class="status-name">Firewall (UFW)</div><div class="status-detail">${status.firewall.detail}</div></div>
<span class="status-badge ${status.firewall.on ? 'badge-on' : 'badge-off'}">${status.firewall.on ? 'เปิด' : 'ปิด'}</span>
<button class="btn btn-ghost" onclick="doAction('${status.firewall.on ? 'disableFirewall' : 'enableFirewall'}')">${status.firewall.on ? 'ปิด' : 'เปิด'}</button>
</div>
<div class="status-item">
<span class="status-icon">🚫</span>
<div class="status-info"><div class="status-name">Fail2Ban</div><div class="status-detail">${status.fail2ban.detail}</div></div>
<span class="status-badge ${status.fail2ban.on ? 'badge-on' : status.fail2ban.installed ? 'badge-warn' : 'badge-off'}">${status.fail2ban.on ? 'เปิด' : status.fail2ban.installed ? 'หยุด' : 'ไม่ได้ติดตั้ง'}</span>
<button class="btn btn-ghost" onclick="doAction('${status.fail2ban.installed ? (status.fail2ban.on ? 'stopFail2ban' : 'startFail2ban') : 'installFail2ban'}')">${status.fail2ban.installed ? (status.fail2ban.on ? 'หยุด' : 'เปิด') : 'ติดตั้ง'}</button>
</div>
<div class="status-item">
<span class="status-icon">📦</span>
<div class="status-info"><div class="status-name">ซอฟต์แวร์อัปเดต</div><div class="status-detail">${status.updates.count} รายการรอ</div></div>
<span class="status-badge ${status.updates.count <= 5 ? 'badge-on' : 'badge-warn'}">${status.updates.count <= 5 ? 'ล่าสุด' : status.updates.count + ' รอ'}</span>
<button class="btn btn-ghost" onclick="doAction('updateSystem')">อัปเดต</button>
</div>
<div class="status-item">
<span class="status-icon">🚪</span>
<div class="status-info"><div class="status-name">Port อันตราย</div><div class="status-detail">${status.ports.safe ? 'ไม่พบ' : 'พบ: ' + status.ports.dangerous.join(', ')}</div></div>
<span class="status-badge ${status.ports.safe ? 'badge-on' : 'badge-off'}">${status.ports.safe ? 'ปลอดภัย' : 'อันตราย'}</span>
${!status.ports.safe ? '<button class="btn btn-ghost" onclick="doAction(\'blockPorts\')">บล็อก</button>' : ''}
</div>
<div class="status-item">
<span class="status-icon">🦠</span>
<div class="status-info"><div class="status-name">Malware / Crypto Miner</div><div class="status-detail">${status.processes.safe ? 'ไม่พบ' : 'พบ: ' + status.processes.suspicious.join(', ')}</div></div>
<span class="status-badge ${status.processes.safe ? 'badge-on' : 'badge-off'}">${status.processes.safe ? 'ปลอดภัย' : 'พบ!'}</span>
${!status.processes.safe ? '<button class="btn btn-danger" onclick="doAction(\'killSuspicious\')">หยุด</button>' : ''}
</div>
</div>
</div>
</div>

<!-- AI Page -->
<div id="page-ai" class="page">
<div class="card">
<div class="card-header"><span class="card-title">🤖 AI Security Assistant</span><span class="ai-badge">${aiInfo.icon} ${aiInfo.name}</span></div>
<div class="chat-container">
<div class="chat-messages" id="chatBox">
<div class="chat-msg msg-ai">👋 สวัสดีครับ! ผมคือ AI Security Assistant\n\n🖥️ เครื่องนี้: ${sysInfo.hostname}\n🌐 IP: ${sysInfo.ip}\n\nถามผมได้เลยครับ เช่น:\n• "ระบบปลอดภัยไหม"\n• "มีใครโจมตีไหม"\n• "วิเคราะห์ความปลอดภัย"</div>
</div>
<div class="chat-input-area">
<input type="text" class="chat-input" id="chatInput" placeholder="พิมพ์คำถามเกี่ยวกับความปลอดภัย..." onkeypress="if(event.key==='Enter')sendChat()">
<button class="btn btn-primary" onclick="sendChat()">📤 ส่ง</button>
</div>
</div>
<div class="quick-btns">
<button class="quick-btn" onclick="askAI('ระบบปลอดภัยไหม')">🔒 เช็คความปลอดภัย</button>
<button class="quick-btn" onclick="askAI('มีใครโจมตีไหม')">🚨 ตรวจการโจมตี</button>
<button class="quick-btn" onclick="askAI('แนะนำวิธีป้องกัน')">💡 คำแนะนำ</button>
<button class="quick-btn" onclick="askAI('สรุปสถานะระบบ')">📊 สรุประบบ</button>
</div>
</div>
</div>

<!-- Tools Page -->
<div id="page-tools" class="page">
<div class="tools-grid">
<div class="card">
<div class="card-header"><span class="card-title">🔐 ตรวจสอบรหัสผ่าน</span></div>
<input type="text" class="tool-input" id="pwInput" placeholder="พิมพ์รหัสผ่านเพื่อตรวจสอบความแข็งแกร่ง..." oninput="checkPw()">
<div class="pw-meter"><div class="pw-fill" id="pwFill" style="width:0%"></div></div>
<div id="pwResult"></div>
</div>
<div class="card">
<div class="card-header"><span class="card-title">🎲 สร้างรหัสผ่าน</span></div>
<div style="display:flex;gap:10px;align-items:center">
<span style="color:#64748b">ความยาว:</span>
<input type="number" class="tool-input" id="pwLen" value="16" min="8" max="32" style="width:80px">
<button class="btn btn-success" onclick="genPw()">🎲 สร้าง</button>
</div>
<div id="genPwResult" style="margin-top:15px"></div>
</div>
</div>
</div>

<!-- Logs Page -->
<div id="page-logs" class="page">
<div class="card">
<div class="card-header"><span class="card-title">📜 ประวัติการทำงาน</span><button class="btn btn-ghost" onclick="loadLogs()">🔄 รีเฟรช</button></div>
<div id="logsContainer">
${actionLogs.length ? actionLogs.map(l => '<div class="log-item"><span class="log-time">' + l.time + '</span><span class="log-action">' + l.action + '</span><span class="log-status" style="background:' + (l.status === 'success' ? 'rgba(16,185,129,.2);color:#10b981' : l.status === 'failed' ? 'rgba(239,68,68,.2);color:#ef4444' : 'rgba(245,158,11,.2);color:#f59e0b') + '">' + l.status + '</span><span style="color:#64748b">' + l.detail + '</span></div>').join('') : '<p style="color:#64748b;text-align:center;padding:40px">ยังไม่มีประวัติการทำงาน</p>'}
</div>
</div>
</div>

</main>
</div>

<script>
function showPage(id, el) {
    document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
    document.getElementById('page-' + id).classList.add('active');
    if(el) el.classList.add('active');
}

function showToast(msg, type = 'success') {
    const t = document.createElement('div');
    t.className = 'toast toast-' + type;
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(() => t.remove(), 3500);
}

async function doAction(action) {
    showToast('⏳ กำลังดำเนินการ...');
    try {
        const r = await fetch('/api/action', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action }) });
        const d = await r.json();
        showToast(d.message, d.success ? 'success' : 'error');
        setTimeout(() => location.reload(), 1500);
    } catch (e) { showToast('❌ เกิดข้อผิดพลาด', 'error'); }
}

async function fixAll() {
    if (!confirm('ต้องการแก้ไขปัญหาทั้งหมดอัตโนมัติ?')) return;
    await doAction('fixAll');
}

async function sendChat() {
    const inp = document.getElementById('chatInput');
    const msg = inp.value.trim();
    if (!msg) return;
    const box = document.getElementById('chatBox');
    box.innerHTML += '<div class="chat-msg msg-user">' + msg + '</div>';
    inp.value = '';
    box.innerHTML += '<div class="chat-msg msg-ai" id="typing">🤔 กำลังคิด...</div>';
    box.scrollTop = box.scrollHeight;
    try {
        const r = await fetch('/api/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ message: msg }) });
        const d = await r.json();
        document.getElementById('typing').textContent = d.response || '❌ ไม่สามารถตอบได้';
        document.getElementById('typing').removeAttribute('id');
    } catch (e) { document.getElementById('typing').textContent = '❌ เกิดข้อผิดพลาด'; }
    box.scrollTop = box.scrollHeight;
}

function askAI(q) { document.getElementById('chatInput').value = q; sendChat(); }

function checkPw() {
    const pw = document.getElementById('pwInput').value;
    if (!pw) { document.getElementById('pwFill').style.width = '0%'; document.getElementById('pwResult').innerHTML = ''; return; }
    fetch('/api/checkpw', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: pw }) })
        .then(r => r.json()).then(d => {
            document.getElementById('pwFill').style.width = d.score + '%';
            document.getElementById('pwFill').style.background = d.level.color;
            document.getElementById('pwResult').innerHTML = '<p style="color:' + d.level.color + ';font-weight:600;font-size:1.1em">' + d.level.text + ' (' + d.score + '/100)</p>' + (d.tips.length ? '<p style="margin-top:10px;color:#94a3b8">' + d.tips.join('<br>') + '</p>' : '');
        });
}

function genPw() {
    const len = document.getElementById('pwLen').value || 16;
    fetch('/api/genpw?len=' + len).then(r => r.json()).then(d => {
        document.getElementById('genPwResult').innerHTML = '<div style="background:#0f172a;padding:15px;border-radius:10px;border:1px solid #334155"><code style="font-size:1.2em;color:#10b981;word-break:break-all">' + d.password + '</code></div><button class="btn btn-success" style="margin-top:10px" onclick="navigator.clipboard.writeText(\'' + d.password + '\').then(()=>showToast(\'📋 คัดลอกแล้ว!\'))">📋 คัดลอก</button>';
    });
}

async function loadLogs() {
    const r = await fetch('/api/logs');
    const logs = await r.json();
    document.getElementById('logsContainer').innerHTML = logs.length ? logs.map(l => '<div class="log-item"><span class="log-time">' + l.time + '</span><span class="log-action">' + l.action + '</span><span class="log-status" style="background:' + (l.status === 'success' ? 'rgba(16,185,129,.2);color:#10b981' : l.status === 'failed' ? 'rgba(239,68,68,.2);color:#ef4444' : 'rgba(245,158,11,.2);color:#f59e0b') + '">' + l.status + '</span><span style="color:#64748b">' + l.detail + '</span></div>').join('') : '<p style="color:#64748b;text-align:center;padding:40px">ยังไม่มีประวัติ</p>';
}
</script>
</body>
</html>`;
}

// ==================== HTTP SERVER ====================
const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://' + req.headers.host);
    const p = url.pathname;
    
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
    
    // ===== PUBLIC ROUTES (no auth required) =====
    
    // Login page GET
    if (p === '/login' && req.method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(getLoginHTML());
    }
    
    // Login POST
    if (p === '/login' && req.method === 'POST') {
        const body = await readBody(req);
        const data = parseUrlEncoded(body);
        const { username, password } = data;
        
        if (username === ADMIN_USER && password === ADMIN_PASS) {
            const token = createSession(username);
            setCookie(res, SESSION_COOKIE, token, { path: '/', httpOnly: true, sameSite: 'Lax', maxAge: SESSION_TTL_MS / 1000 });
            addLog('Login', 'success', 'ผู้ใช้ ' + username + ' เข้าสู่ระบบ');
            res.writeHead(302, { Location: '/' });
            return res.end();
        } else {
            addLog('Login', 'failed', 'พยายามล็อกอินด้วย ' + username);
            res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
            return res.end(getLoginHTML('ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง'));
        }
    }
    
    // Logout
    if (p === '/logout') {
        destroySession(req, res);
        addLog('Logout', 'success', 'ออกจากระบบ');
        res.writeHead(302, { Location: '/login' });
        return res.end();
    }
    
    // ===== AUTH CHECK =====
    const session = getSession(req);
    const isApi = p.startsWith('/api/');
    
    if (!session) {
        if (isApi) {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: 'Unauthorized', message: 'กรุณาเข้าสู่ระบบก่อน' }));
        }
        res.writeHead(302, { Location: '/login' });
        return res.end();
    }
    
    // ===== PROTECTED ROUTES (auth required) =====
    
    // Dashboard
    if (p === '/' || p === '/index.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(getDashboardHTML(session));
    }
    
    // API: Chat
    if (p === '/api/chat' && req.method === 'POST') {
        const body = await readBody(req);
        try {
            const { message } = JSON.parse(body);
            const response = await ai.chat(message || '');
            res.writeHead(200, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ response }));
        } catch (e) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: e.message }));
        }
    }
    
    // API: Action
    if (p === '/api/action' && req.method === 'POST') {
        const body = await readBody(req);
        try {
            const { action } = JSON.parse(body);
            if (actions[action]) {
                const result = await actions[action]();
                res.writeHead(200, { 'Content-Type': 'application/json' });
                return res.end(JSON.stringify(result));
            }
            res.writeHead(400, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ success: false, message: 'Unknown action' }));
        } catch (e) {
            res.writeHead(400, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: e.message }));
        }
    }
    
    // API: Status
    if (p === '/api/status') {
        const status = getSecurityStatus();
        const score = calcScore(status);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ status, score, ai: ai.getInfo() }));
    }
    
    // API: Logs
    if (p === '/api/logs') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(actionLogs));
    }
    
    // API: Attacks
    if (p === '/api/attacks') {
        const result = await ai.analyzeAttacks();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(result));
    }
    
    // API: Check password
    if (p === '/api/checkpw' && req.method === 'POST') {
        const body = await readBody(req);
        try {
            const { password } = JSON.parse(body);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify(checkPw(password || '')));
        } catch {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify(checkPw('')));
        }
    }
    
    // API: Generate password
    if (p === '/api/genpw') {
        const len = parseInt(url.searchParams.get('len')) || 16;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ password: genPw(len) }));
    }
    
    // 404
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
});

// ==================== START SERVER ====================
(async () => {
    await ai.init();
    const sysInfo = getSystemInfo();
    
    server.listen(PORT, () => {
        console.log('');
        console.log('╔═══════════════════════════════════════════════════════════════╗');
        console.log('║   🛡️  Security Dashboard Pro v5.0 - Enterprise Edition        ║');
        console.log('╠═══════════════════════════════════════════════════════════════╣');
        console.log('║   🖥️  Host: ' + (sysInfo.hostname || 'unknown').padEnd(48) + '║');
        console.log('║   🌐  IP: ' + (sysInfo.ip || 'N/A').padEnd(50) + '║');
        console.log('║   🔗  URL: http://localhost:' + PORT + '                            ║');
        console.log('╠═══════════════════════════════════════════════════════════════╣');
        console.log('║   🧠  AI Provider: ' + ai.getInfo().name.padEnd(40) + '║');
        console.log('║   🔐  Login Required: Yes                                     ║');
        console.log('║   👤  Default User: ' + ADMIN_USER.padEnd(39) + '║');
        console.log('╠═══════════════════════════════════════════════════════════════╣');
        console.log('║   ⚠️   Run with sudo for full functionality                   ║');
        console.log('║   📝  Change password in .env (ADMIN_PASS)                    ║');
        console.log('╚═══════════════════════════════════════════════════════════════╝');
        console.log('');
    });
})();
