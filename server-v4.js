const http = require('http');
const https = require('https');
const { execSync, exec } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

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
const envPath = path.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
    fs.readFileSync(envPath, 'utf-8').split('\n').forEach(line => {
        const [key, ...vals] = line.split('=');
        if (key && !key.startsWith('#')) process.env[key.trim()] = vals.join('=').trim();
    });
}

const PORT = process.env.PORT || 8888;
let actionLogs = [];

function addLog(action, status, detail) {
    actionLogs.unshift({ time: new Date().toLocaleString('th-TH'), action, status, detail });
    if (actionLogs.length > 50) actionLogs.pop();
}

// ==================== SYSTEM INFO ====================
function getSystemInfo() {
    const info = {};
    try { info.hostname = execSync('hostname', { encoding: 'utf-8' }).trim(); } catch { info.hostname = 'unknown'; }
    try { info.os = execSync('lsb_release -d 2>/dev/null | cut -f2 || cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2 | tr -d \'"\'', { encoding: 'utf-8' }).trim(); } catch { info.os = 'Linux'; }
    try { info.kernel = execSync('uname -r', { encoding: 'utf-8' }).trim(); } catch {}
    try { info.uptime = execSync('uptime -p', { encoding: 'utf-8' }).trim().replace('up ', ''); } catch {}
    try { const mem = execSync('free -m | grep Mem', { encoding: 'utf-8' }).split(/\s+/); info.memTotal = parseInt(mem[1]); info.memUsed = parseInt(mem[2]); info.memPercent = Math.round(info.memUsed / info.memTotal * 100); } catch {}
    try { const disk = execSync('df -h / | tail -1', { encoding: 'utf-8' }).split(/\s+/); info.diskTotal = disk[1]; info.diskUsed = disk[2]; info.diskPercent = parseInt(disk[4]); } catch {}
    try { info.ip = execSync("hostname -I | awk '{print $1}'", { encoding: 'utf-8' }).trim(); } catch {}
    try { info.cpuCores = parseInt(execSync('nproc', { encoding: 'utf-8' }).trim()); } catch {}
    try { const load = execSync('cat /proc/loadavg', { encoding: 'utf-8' }).split(' '); info.loadAvg = parseFloat(load[0]); } catch {}
    return info;
}

function getTopProcesses(sortBy = 'cpu', limit = 8) {
    try {
        const cmd = sortBy === 'mem' ? `ps aux --sort=-%mem | head -${limit + 1} | tail -${limit}` : `ps aux --sort=-%cpu | head -${limit + 1} | tail -${limit}`;
        return execSync(cmd, { encoding: 'utf-8' }).split('\n').filter(l => l.trim()).map(line => {
            const p = line.trim().split(/\s+/);
            return { user: p[0], pid: parseInt(p[1]), cpu: parseFloat(p[2]), mem: parseFloat(p[3]), cmd: p.slice(10).join(' ').substring(0, 40) };
        });
    } catch { return []; }
}

function getDiskUsage() {
    try {
        return execSync('df -h --output=target,size,used,avail,pcent 2>/dev/null | tail -n +2', { encoding: 'utf-8' })
            .split('\n').filter(l => l.trim() && !l.includes('tmpfs') && !l.includes('udev') && !l.includes('loop'))
            .map(line => { const p = line.trim().split(/\s+/); return { mount: p[0], size: p[1], used: p[2], avail: p[3], percent: parseInt(p[4]) || 0 }; });
    } catch { return []; }
}

function getNetworkConnections() {
    try {
        return execSync('ss -tunapl 2>/dev/null | tail -n +2 | head -20', { encoding: 'utf-8' })
            .split('\n').filter(l => l.trim()).map(line => {
                const p = line.trim().split(/\s+/);
                return { proto: p[0], state: p[1], local: p[4], peer: p[5] };
            });
    } catch { return []; }
}

function getNetworkStats() {
    try {
        const iface = execSync("ip route | grep default | awk '{print $5}'", { encoding: 'utf-8' }).trim();
        const rx = parseInt(fs.readFileSync(`/sys/class/net/${iface}/statistics/rx_bytes`, 'utf-8'));
        const tx = parseInt(fs.readFileSync(`/sys/class/net/${iface}/statistics/tx_bytes`, 'utf-8'));
        return { iface, rxMB: (rx / 1024 / 1024).toFixed(1), txMB: (tx / 1024 / 1024).toFixed(1) };
    } catch { return null; }
}

function getServicesStatus() {
    const services = ['nginx', 'apache2', 'mysql', 'postgresql', 'redis', 'docker', 'ssh', 'fail2ban'];
    return services.map(s => {
        try { return { name: s, running: execSync(`systemctl is-active ${s} 2>/dev/null`, { encoding: 'utf-8' }).trim() === 'active' }; }
        catch { return { name: s, running: false }; }
    });
}

function getSecurityStatus() {
    const s = { firewall: { on: false, detail: '' }, fail2ban: { on: false, installed: false, detail: '' }, updates: { count: 0 }, ports: { dangerous: [], safe: true }, processes: { suspicious: [], safe: true } };
    try { const u = execSync('ufw status 2>/dev/null', { encoding: 'utf-8' }); s.firewall.on = u.includes('Status: active'); s.firewall.detail = s.firewall.on ? 'ทำงานอยู่' : 'ไม่ได้เปิด'; } catch { s.firewall.detail = 'ไม่ได้ติดตั้ง'; }
    try { execSync('which fail2ban-client 2>/dev/null'); s.fail2ban.installed = true; s.fail2ban.on = execSync('systemctl is-active fail2ban 2>/dev/null', { encoding: 'utf-8' }).trim() === 'active'; s.fail2ban.detail = s.fail2ban.on ? 'ทำงานอยู่' : 'หยุดอยู่'; } catch { s.fail2ban.detail = 'ไม่ได้ติดตั้ง'; }
    try { s.updates.count = Math.max(0, parseInt(execSync('apt list --upgradable 2>/dev/null | wc -l', { encoding: 'utf-8' }).trim()) - 1); } catch {}
    const dangerPorts = [23, 135, 139, 445, 3389];
    try { const n = execSync('ss -tuln 2>/dev/null', { encoding: 'utf-8' }); dangerPorts.forEach(p => { if (!PROTECTED_PORTS.includes(p) && n.includes(':' + p + ' ')) { s.ports.dangerous.push(p); s.ports.safe = false; } }); } catch {}
    const malware = ['xmrig', 'cryptominer', 'minerd', 'kinsing'];
    try { const ps = execSync('ps aux 2>/dev/null', { encoding: 'utf-8' }).toLowerCase(); malware.forEach(m => { if (ps.includes(m)) { s.processes.suspicious.push(m); s.processes.safe = false; } }); } catch {}
    return s;
}

function getRecentLogs() {
    const logs = {};
    try { logs.authFailed = execSync('grep "Failed password" /var/log/auth.log 2>/dev/null | tail -20 || echo ""', { encoding: 'utf-8' }); } catch {}
    try { logs.sshConnections = execSync('who 2>/dev/null', { encoding: 'utf-8' }); } catch {}
    return logs;
}

// ==================== AI ENGINE ====================
class AIEngine {
    constructor() { this.mode = process.env.AI_MODE || 'auto'; this.provider = null; }
    
    async init() {
        if (this.mode !== 'auto') { this.provider = this.mode; return; }
        try { const r = await this.http('http://localhost:11434/api/tags', 'GET'); if (r?.models) { this.provider = 'ollama'; return; } } catch {}
        if (process.env.ANTHROPIC_API_KEY) { this.provider = 'claude'; return; }
        if (process.env.OPENAI_API_KEY) { this.provider = 'openai'; return; }
        this.provider = 'rules';
    }

    http(url, method, data = null, headers = {}) {
        return new Promise((resolve, reject) => {
            const u = new URL(url), lib = u.protocol === 'https:' ? https : http;
            const req = lib.request({ hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname, method, headers: { 'Content-Type': 'application/json', ...headers } }, res => {
                let b = ''; res.on('data', c => b += c); res.on('end', () => { try { resolve(JSON.parse(b)); } catch { resolve(b); } });
            });
            req.on('error', reject); req.setTimeout(60000, () => { req.destroy(); reject(new Error('Timeout')); });
            if (data) req.write(JSON.stringify(data)); req.end();
        });
    }

    async chat(msg) {
        const sys = getSystemInfo(), sec = getSecurityStatus(), logs = getRecentLogs();
        const topCpu = getTopProcesses('cpu', 5), topMem = getTopProcesses('mem', 5);
        
        const ctx = `คุณเป็น Security AI สำหรับเครื่อง Linux ตอบภาษาไทย สั้นกระชับ ใช้ emoji
📊 เครื่อง: ${sys.hostname} | ${sys.os} | IP: ${sys.ip}
💾 RAM: ${sys.memUsed}/${sys.memTotal}MB (${sys.memPercent}%) | Disk: ${sys.diskPercent}%
🛡️ Firewall: ${sec.firewall.on ? '✅' : '❌'} | Fail2Ban: ${sec.fail2ban.on ? '✅' : '❌'} | Updates: ${sec.updates.count}
🔥 Top CPU: ${topCpu.slice(0,3).map(p => p.cmd.split('/').pop() + ':' + p.cpu + '%').join(', ')}
📜 Failed logins: ${(logs.authFailed || '').split('\n').filter(l => l).length} รายการ`;

        try {
            if (this.provider === 'ollama') {
                const r = await this.http('http://localhost:11434/api/generate', 'POST', { model: process.env.OLLAMA_MODEL || 'llama3.2:3b', prompt: ctx + '\n\nคำถาม: ' + msg, stream: false });
                return r.response || 'ไม่สามารถวิเคราะห์ได้';
            }
            if (this.provider === 'claude') {
                const r = await this.http('https://api.anthropic.com/v1/messages', 'POST', { model: 'claude-3-haiku-20240307', max_tokens: 1024, system: ctx, messages: [{ role: 'user', content: msg }] }, { 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' });
                return r.content?.[0]?.text || 'ไม่สามารถวิเคราะห์ได้';
            }
            if (this.provider === 'openai') {
                const r = await this.http('https://api.openai.com/v1/chat/completions', 'POST', { model: 'gpt-4o-mini', messages: [{ role: 'system', content: ctx }, { role: 'user', content: msg }], max_tokens: 1024 }, { Authorization: 'Bearer ' + process.env.OPENAI_API_KEY });
                return r.choices?.[0]?.message?.content || 'ไม่สามารถวิเคราะห์ได้';
            }
        } catch (e) { console.error('AI Error:', e.message); }
        
        // Fallback rules
        const lower = msg.toLowerCase();
        if (lower.includes('ปลอดภัย') || lower.includes('สถานะ')) {
            let score = 100;
            if (!sec.firewall.on) score -= 25;
            if (!sec.fail2ban.on) score -= 15;
            if (!sec.ports.safe) score -= 20;
            return `${score >= 80 ? '✅' : '⚠️'} ระบบ ${sys.hostname}: ${score}/100\n🔥 Firewall: ${sec.firewall.on ? 'เปิด' : 'ปิด'}\n🚫 Fail2Ban: ${sec.fail2ban.on ? 'เปิด' : 'ปิด'}\n📦 Updates: ${sec.updates.count} รายการ`;
        }
        if (lower.includes('process') || lower.includes('cpu') || lower.includes('กิน')) {
            return '🔥 Top CPU:\n' + topCpu.map((p, i) => `${i + 1}. ${p.cmd} (${p.cpu}% CPU)`).join('\n');
        }
        if (lower.includes('disk') || lower.includes('พื้นที่')) {
            const disks = getDiskUsage();
            return '💿 Disk:\n' + disks.map(d => `${d.mount}: ${d.used}/${d.size} (${d.percent}%)`).join('\n');
        }
        return '🤖 ถามได้เลย เช่น: "ปลอดภัยไหม", "process กิน cpu", "disk เหลือเท่าไหร่"';
    }

    getInfo() {
        const p = { ollama: { name: 'Ollama (Local)', icon: '🏠', color: '#10b981' }, claude: { name: 'Claude AI', icon: '🤖', color: '#8b5cf6' }, openai: { name: 'OpenAI', icon: '🧠', color: '#10a37f' }, rules: { name: 'Smart Rules', icon: '📋', color: '#f59e0b' } };
        return p[this.provider] || p.rules;
    }
}
const ai = new AIEngine();

// ==================== ACTIONS ====================
const run = cmd => new Promise(r => exec(cmd, { timeout: 120000 }, (e, out, err) => r(e ? { ok: false, err: e.message } : { ok: true, out })));
const actions = {
    enableFirewall: async () => { const r = await run('echo "y" | ufw enable'); addLog('Firewall', r.ok ? 'success' : 'failed', r.ok ? 'เปิดแล้ว' : r.err); return { success: r.ok, message: r.ok ? '✅ เปิด Firewall สำเร็จ' : '❌ ไม่สำเร็จ' }; },
    disableFirewall: async () => { const r = await run('ufw disable'); addLog('Firewall', r.ok ? 'success' : 'failed', r.ok ? 'ปิดแล้ว' : r.err); return { success: r.ok, message: r.ok ? '✅ ปิด Firewall สำเร็จ' : '❌ ไม่สำเร็จ' }; },
    startFail2ban: async () => { const r = await run('systemctl start fail2ban'); return { success: r.ok, message: r.ok ? '✅ เปิด Fail2Ban สำเร็จ' : '❌ ไม่สำเร็จ' }; },
    stopFail2ban: async () => { const r = await run('systemctl stop fail2ban'); return { success: r.ok, message: r.ok ? '✅ ปิด Fail2Ban สำเร็จ' : '❌ ไม่สำเร็จ' }; },
    installFail2ban: async () => { await run('apt-get update'); const r = await run('apt-get install -y fail2ban'); if (r.ok) await run('systemctl enable fail2ban && systemctl start fail2ban'); return { success: r.ok, message: r.ok ? '✅ ติดตั้ง Fail2Ban สำเร็จ' : '❌ ไม่สำเร็จ' }; },
    blockPorts: async () => { for (const p of [23, 135, 139, 445, 3389]) { if (PROTECTED_PORTS.includes(p)) continue; await run('ufw deny ' + p); } return { success: true, message: '✅ บล็อก Port อันตรายสำเร็จ' }; },
    killProcess: async (pid) => { const r = await run(`kill -9 ${pid}`); return { success: r.ok, message: r.ok ? '✅ หยุด Process สำเร็จ' : '❌ ไม่สำเร็จ' }; },
    updateSystem: async () => { await run('apt-get update'); await run('apt-get upgrade -y'); return { success: true, message: '✅ อัปเดตระบบสำเร็จ' }; },
    fixAll: async () => { const s = getSecurityStatus(); let n = 0; if (!s.firewall.on) { await actions.enableFirewall(); n++; } if (!s.fail2ban.on && s.fail2ban.installed) { await actions.startFail2ban(); n++; } if (!s.ports.safe) { await actions.blockPorts(); n++; } return { success: true, message: `✅ แก้ไข ${n} รายการสำเร็จ` }; }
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
    const level = score >= 80 ? { text: '🟢 แข็งแกร่ง', color: '#10b981' } : score >= 60 ? { text: '🟡 พอใช้', color: '#f59e0b' } : { text: '🔴 อ่อนแอ', color: '#ef4444' };
    return { score: Math.min(100, score), level, tips };
}

function genPw(len = 16) {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*';
    return Array.from(crypto.randomBytes(len)).map(b => chars[b % chars.length]).join('');
}

function calcScore(s) {
    let score = 100;
    if (!s.firewall.on) score -= 25;
    if (!s.fail2ban.on) score -= 15;
    if (s.updates.count > 20) score -= 15; else if (s.updates.count > 5) score -= 5;
    if (!s.ports.safe) score -= 20;
    if (!s.processes.safe) score -= 25;
    return { value: Math.max(0, score), color: score >= 80 ? '#10b981' : score >= 50 ? '#f59e0b' : '#ef4444', label: score >= 80 ? 'ปลอดภัยดี ✅' : score >= 50 ? 'ควรปรับปรุง ⚠️' : 'อันตราย 🚨' };
}

// SVG Favicon (shield icon)
const FAVICON = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><defs><linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" style="stop-color:#3b82f6"/><stop offset="100%" style="stop-color:#10b981"/></linearGradient></defs><path fill="url(#g)" d="M50 5L10 20v30c0 25 17 45 40 50 23-5 40-25 40-50V20L50 5z"/><path fill="#fff" d="M45 60l-15-15 7-7 8 8 18-18 7 7-25 25z"/></svg>`;

// ==================== HTML TEMPLATE ====================
function getHTML(page = 'overview') {
const sys = getSystemInfo(), sec = getSecurityStatus(), score = calcScore(sec);
const aiInfo = ai.getInfo();
const topCpu = getTopProcesses('cpu'), topMem = getTopProcesses('mem');
const disks = getDiskUsage(), conns = getNetworkConnections(), services = getServicesStatus();
const net = getNetworkStats();

const menu = [
    { id: 'overview', icon: '📊', label: 'ภาพรวม' },
    { id: 'processes', icon: '⚙️', label: 'Process' },
    { id: 'disks', icon: '💿', label: 'Disk' },
    { id: 'network', icon: '🌐', label: 'Network' },
    { id: 'security', icon: '🛡️', label: 'ความปลอดภัย' },
    { id: 'services', icon: '🔧', label: 'Services' },
    { id: 'ai', icon: '🤖', label: 'AI Chat' },
    { id: 'tools', icon: '🔑', label: 'เครื่องมือ' },
    { id: 'logs', icon: '📋', label: 'Logs' }
];

let content = '';
if (page === 'overview') {
content = `
<div class="overview-grid">
    <div class="stat-card">
        <div class="stat-icon">🖥️</div>
        <div class="stat-value">${sys.cpuCores}</div>
        <div class="stat-label">CPU Cores</div>
    </div>
    <div class="stat-card">
        <div class="stat-icon">💾</div>
        <div class="stat-value">${sys.memPercent}%</div>
        <div class="stat-label">RAM Used</div>
        <div class="stat-detail">${sys.memUsed}/${sys.memTotal} MB</div>
    </div>
    <div class="stat-card">
        <div class="stat-icon">💿</div>
        <div class="stat-value">${sys.diskPercent}%</div>
        <div class="stat-label">Disk Used</div>
        <div class="stat-detail">${sys.diskUsed}/${sys.diskTotal}</div>
    </div>
    <div class="stat-card">
        <div class="stat-icon">⏱️</div>
        <div class="stat-value" style="font-size:1.2rem">${sys.uptime}</div>
        <div class="stat-label">Uptime</div>
    </div>
</div>

<div class="row">
    <div class="card">
        <h3>🛡️ Security Score</h3>
        <div class="score-circle" style="--score-color:${score.color}">
            <span class="score-value">${score.value}</span>
        </div>
        <div style="text-align:center;font-size:1.1rem;margin-top:10px">${score.label}</div>
    </div>
    <div class="card">
        <h3>🔥 Top CPU Process</h3>
        <table class="data-table">
            <tr><th>Process</th><th>CPU%</th><th>MEM%</th></tr>
            ${topCpu.slice(0,5).map(p => `<tr><td>${p.cmd}</td><td>${p.cpu}</td><td>${p.mem}</td></tr>`).join('')}
        </table>
    </div>
</div>
`;
} else if (page === 'processes') {
content = `
<div class="card full">
    <h3>⚙️ Top Process (CPU)</h3>
    <table class="data-table">
        <tr><th>PID</th><th>User</th><th>CPU%</th><th>MEM%</th><th>Command</th><th>Action</th></tr>
        ${topCpu.map(p => `<tr><td>${p.pid}</td><td>${p.user}</td><td>${p.cpu}</td><td>${p.mem}</td><td>${p.cmd}</td><td><button class="btn-sm btn-danger" onclick="doAction('killProcess','${p.pid}')">Kill</button></td></tr>`).join('')}
    </table>
</div>
<div class="card full" style="margin-top:20px">
    <h3>💾 Top Process (Memory)</h3>
    <table class="data-table">
        <tr><th>PID</th><th>User</th><th>CPU%</th><th>MEM%</th><th>Command</th><th>Action</th></tr>
        ${topMem.map(p => `<tr><td>${p.pid}</td><td>${p.user}</td><td>${p.cpu}</td><td>${p.mem}</td><td>${p.cmd}</td><td><button class="btn-sm btn-danger" onclick="doAction('killProcess','${p.pid}')">Kill</button></td></tr>`).join('')}
    </table>
</div>
`;
} else if (page === 'disks') {
content = `
<div class="card full">
    <h3>💿 Disk Usage</h3>
    <table class="data-table">
        <tr><th>Mount</th><th>Size</th><th>Used</th><th>Available</th><th>Usage</th></tr>
        ${disks.map(d => `<tr><td>${d.mount}</td><td>${d.size}</td><td>${d.used}</td><td>${d.avail}</td><td><div class="progress-bar"><div class="progress-fill" style="width:${d.percent}%;background:${d.percent>80?'#ef4444':d.percent>60?'#f59e0b':'#10b981'}"></div><span>${d.percent}%</span></div></td></tr>`).join('')}
    </table>
</div>
`;
} else if (page === 'network') {
content = `
<div class="overview-grid" style="margin-bottom:20px">
    ${net ? `
    <div class="stat-card"><div class="stat-icon">📥</div><div class="stat-value">${net.rxMB} MB</div><div class="stat-label">Total Received</div></div>
    <div class="stat-card"><div class="stat-icon">📤</div><div class="stat-value">${net.txMB} MB</div><div class="stat-label">Total Sent</div></div>
    <div class="stat-card"><div class="stat-icon">🔌</div><div class="stat-value">${net.iface}</div><div class="stat-label">Interface</div></div>
    ` : ''}
    <div class="stat-card"><div class="stat-icon">🌐</div><div class="stat-value">${sys.ip}</div><div class="stat-label">IP Address</div></div>
</div>
<div class="card full">
    <h3>🌐 Active Connections</h3>
    <table class="data-table">
        <tr><th>Protocol</th><th>State</th><th>Local</th><th>Remote</th></tr>
        ${conns.slice(0,15).map(c => `<tr><td>${c.proto}</td><td>${c.state}</td><td>${c.local}</td><td>${c.peer}</td></tr>`).join('')}
    </table>
</div>
`;
} else if (page === 'security') {
content = `
<div class="overview-grid">
    <div class="stat-card"><div class="stat-icon">🔥</div><div class="stat-value" style="color:${sec.firewall.on?'#10b981':'#ef4444'}">${sec.firewall.on?'เปิด':'ปิด'}</div><div class="stat-label">Firewall</div></div>
    <div class="stat-card"><div class="stat-icon">🚫</div><div class="stat-value" style="color:${sec.fail2ban.on?'#10b981':'#ef4444'}">${sec.fail2ban.on?'เปิด':'ปิด'}</div><div class="stat-label">Fail2Ban</div></div>
    <div class="stat-card"><div class="stat-icon">📦</div><div class="stat-value">${sec.updates.count}</div><div class="stat-label">Updates</div></div>
    <div class="stat-card"><div class="stat-icon">🎯</div><div class="stat-value">${score.value}</div><div class="stat-label">Score</div></div>
</div>
<div class="row">
    <div class="card">
        <h3>🔥 Firewall (UFW)</h3>
        <p>สถานะ: <strong style="color:${sec.firewall.on?'#10b981':'#ef4444'}">${sec.firewall.detail}</strong></p>
        <div class="btn-group">
            ${sec.firewall.on ? '<button class="btn btn-danger" onclick="doAction(\'disableFirewall\')">ปิด Firewall</button>' : '<button class="btn btn-success" onclick="doAction(\'enableFirewall\')">เปิด Firewall</button>'}
        </div>
    </div>
    <div class="card">
        <h3>🚫 Fail2Ban</h3>
        <p>สถานะ: <strong style="color:${sec.fail2ban.on?'#10b981':'#ef4444'}">${sec.fail2ban.detail}</strong></p>
        <div class="btn-group">
            ${!sec.fail2ban.installed ? '<button class="btn btn-primary" onclick="doAction(\'installFail2ban\')">ติดตั้ง</button>' : sec.fail2ban.on ? '<button class="btn btn-danger" onclick="doAction(\'stopFail2ban\')">หยุด</button>' : '<button class="btn btn-success" onclick="doAction(\'startFail2ban\')">เริ่ม</button>'}
        </div>
    </div>
</div>
<div class="card full" style="margin-top:20px">
    <h3>🚀 Quick Actions</h3>
    <div class="btn-group">
        <button class="btn btn-warning" onclick="doAction('blockPorts')">🚫 บล็อก Port อันตราย</button>
        <button class="btn btn-primary" onclick="doAction('updateSystem')">📦 อัปเดตระบบ</button>
        <button class="btn btn-success" onclick="doAction('fixAll')">🔧 แก้ไขทั้งหมด</button>
    </div>
</div>
`;
} else if (page === 'services') {
content = `
<div class="card full">
    <h3>🔧 Services Status</h3>
    <div class="services-grid">
        ${services.map(s => `<div class="service-item ${s.running?'running':'stopped'}"><span class="service-icon">${s.running?'✅':'❌'}</span><span class="service-name">${s.name}</span></div>`).join('')}
    </div>
</div>
`;
} else if (page === 'ai') {
content = `
<div class="card full ai-card">
    <h3>🤖 AI Security Assistant</h3>
    <div class="ai-badge" style="background:${aiInfo.color}">${aiInfo.icon} ${aiInfo.name}</div>
    <div id="chatbox" class="chatbox"></div>
    <div class="chat-input">
        <input type="text" id="chatInput" placeholder="ถามเกี่ยวกับความปลอดภัย..." onkeypress="if(event.key==='Enter')sendChat()">
        <button onclick="sendChat()">ส่ง</button>
    </div>
    <div class="quick-questions">
        <button onclick="askQ('ระบบปลอดภัยไหม?')">ปลอดภัยไหม?</button>
        <button onclick="askQ('process ไหนกิน cpu เยอะ?')">CPU สูง?</button>
        <button onclick="askQ('disk เหลือเท่าไหร่?')">Disk?</button>
        <button onclick="askQ('มีอะไรต้องแก้ไขบ้าง?')">ต้องแก้อะไร?</button>
    </div>
</div>
`;
} else if (page === 'tools') {
content = `
<div class="row">
    <div class="card">
        <h3>🔑 ตรวจสอบรหัสผ่าน</h3>
        <input type="text" id="pwCheck" placeholder="ใส่รหัสผ่าน..." class="input-field">
        <button class="btn btn-primary" onclick="checkPassword()">ตรวจสอบ</button>
        <div id="pwResult" style="margin-top:15px"></div>
    </div>
    <div class="card">
        <h3>🎲 สร้างรหัสผ่านแข็งแกร่ง</h3>
        <div class="btn-group">
            <button class="btn" onclick="generatePw(12)">12 ตัว</button>
            <button class="btn" onclick="generatePw(16)">16 ตัว</button>
            <button class="btn" onclick="generatePw(24)">24 ตัว</button>
        </div>
        <div id="genResult" style="margin-top:15px"></div>
    </div>
</div>
`;
} else if (page === 'logs') {
content = `
<div class="card full">
    <h3>📋 Action Logs</h3>
    <table class="data-table">
        <tr><th>เวลา</th><th>Action</th><th>สถานะ</th><th>รายละเอียด</th></tr>
        ${actionLogs.length ? actionLogs.map(l => `<tr><td>${l.time}</td><td>${l.action}</td><td><span class="status-badge ${l.status}">${l.status}</span></td><td>${l.detail}</td></tr>`).join('') : '<tr><td colspan="4" style="text-align:center">ไม่มี log</td></tr>'}
    </table>
</div>
`;
}

return `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🛡️ Security Dashboard - ${sys.hostname}</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
* { margin:0; padding:0; box-sizing:border-box; }
body { font-family:'Segoe UI',Tahoma,sans-serif; background:linear-gradient(135deg,#0f172a 0%,#1e293b 100%); color:#e2e8f0; min-height:100vh; }
.layout { display:flex; min-height:100vh; }
.sidebar { width:220px; background:#0f172a; border-right:1px solid #334155; padding:20px 0; position:fixed; height:100vh; overflow-y:auto; }
.logo { text-align:center; padding:15px; margin-bottom:20px; }
.logo h2 { font-size:1.3rem; background:linear-gradient(135deg,#3b82f6,#10b981); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }
.logo .hostname { font-size:0.85rem; color:#64748b; margin-top:5px; }
.logo .os-badge { display:inline-block; background:#1e40af; color:#93c5fd; padding:3px 8px; border-radius:4px; font-size:0.7rem; margin-top:8px; }
.logo .ai-badge { display:inline-block; background:${aiInfo.color}; color:#fff; padding:3px 8px; border-radius:4px; font-size:0.7rem; margin-top:5px; }
.nav-item { display:flex; align-items:center; padding:12px 20px; color:#94a3b8; cursor:pointer; transition:all 0.2s; border-left:3px solid transparent; }
.nav-item:hover { background:#1e293b; color:#fff; }
.nav-item.active { background:linear-gradient(90deg,rgba(59,130,246,0.2),transparent); color:#3b82f6; border-left-color:#3b82f6; }
.nav-item .icon { margin-right:10px; font-size:1.1rem; }
.main { flex:1; margin-left:220px; padding:25px; }
.header { display:flex; justify-content:space-between; align-items:center; margin-bottom:25px; }
.header h1 { font-size:1.5rem; }
.header .refresh-btn { background:#3b82f6; color:#fff; border:none; padding:8px 16px; border-radius:6px; cursor:pointer; }
.overview-grid { display:grid; grid-template-columns:repeat(4,1fr); gap:15px; margin-bottom:25px; }
@media(max-width:1200px) { .overview-grid { grid-template-columns:repeat(2,1fr); } }
@media(max-width:600px) { .overview-grid { grid-template-columns:1fr; } }
.stat-card { background:linear-gradient(145deg,#1e293b,#0f172a); padding:20px; border-radius:12px; text-align:center; border:1px solid #334155; }
.stat-icon { font-size:2rem; margin-bottom:10px; }
.stat-value { font-size:1.8rem; font-weight:bold; color:#fff; }
.stat-label { color:#94a3b8; font-size:0.9rem; margin-top:5px; }
.stat-detail { color:#64748b; font-size:0.8rem; margin-top:3px; }
.row { display:grid; grid-template-columns:repeat(2,1fr); gap:20px; }
@media(max-width:900px) { .row { grid-template-columns:1fr; } }
.card { background:#1e293b; border-radius:12px; padding:20px; border:1px solid #334155; }
.card.full { grid-column:1/-1; }
.card h3 { margin-bottom:15px; font-size:1.1rem; color:#fff; }
.data-table { width:100%; border-collapse:collapse; }
.data-table th,.data-table td { padding:10px; text-align:left; border-bottom:1px solid #334155; }
.data-table th { color:#94a3b8; font-weight:500; background:#0f172a; }
.data-table tr:hover { background:rgba(59,130,246,0.1); }
.score-circle { width:120px; height:120px; border-radius:50%; background:conic-gradient(var(--score-color) calc(var(--score-value,0)*3.6deg),#334155 0); display:flex; align-items:center; justify-content:center; margin:0 auto; position:relative; }
.score-circle::before { content:''; position:absolute; width:90px; height:90px; background:#1e293b; border-radius:50%; }
.score-value { position:relative; font-size:2rem; font-weight:bold; color:#fff; }
.score-circle { --score-value:${score.value}; }
.btn { padding:10px 20px; border:none; border-radius:8px; cursor:pointer; font-size:0.9rem; transition:all 0.2s; margin:5px; }
.btn-primary { background:#3b82f6; color:#fff; }
.btn-success { background:#10b981; color:#fff; }
.btn-danger { background:#ef4444; color:#fff; }
.btn-warning { background:#f59e0b; color:#000; }
.btn:hover { transform:translateY(-2px); opacity:0.9; }
.btn-sm { padding:5px 10px; font-size:0.8rem; }
.btn-group { display:flex; flex-wrap:wrap; gap:10px; }
.progress-bar { background:#334155; border-radius:10px; height:20px; position:relative; overflow:hidden; }
.progress-fill { height:100%; border-radius:10px; transition:width 0.3s; }
.progress-bar span { position:absolute; right:8px; top:50%; transform:translateY(-50%); font-size:0.75rem; color:#fff; }
.services-grid { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; }
@media(max-width:800px) { .services-grid { grid-template-columns:repeat(2,1fr); } }
.service-item { display:flex; align-items:center; padding:12px; background:#0f172a; border-radius:8px; border:1px solid #334155; }
.service-item.running { border-color:#10b981; }
.service-item.stopped { border-color:#ef4444; opacity:0.7; }
.service-icon { margin-right:10px; }
.ai-card { min-height:500px; display:flex; flex-direction:column; }
.ai-badge { display:inline-block; padding:5px 12px; border-radius:20px; color:#fff; font-size:0.85rem; margin-bottom:15px; width:fit-content; }
.chatbox { flex:1; background:#0f172a; border-radius:8px; padding:15px; overflow-y:auto; margin-bottom:15px; min-height:300px; max-height:400px; }
.chat-msg { margin-bottom:12px; padding:10px 15px; border-radius:12px; max-width:85%; }
.chat-msg.user { background:#3b82f6; margin-left:auto; }
.chat-msg.ai { background:#334155; }
.chat-input { display:flex; gap:10px; }
.chat-input input { flex:1; padding:12px; border:1px solid #334155; border-radius:8px; background:#0f172a; color:#fff; }
.chat-input button { padding:12px 24px; background:#3b82f6; color:#fff; border:none; border-radius:8px; cursor:pointer; }
.quick-questions { display:flex; flex-wrap:wrap; gap:8px; margin-top:15px; }
.quick-questions button { background:#334155; color:#e2e8f0; border:none; padding:8px 12px; border-radius:20px; cursor:pointer; font-size:0.85rem; }
.input-field { width:100%; padding:12px; border:1px solid #334155; border-radius:8px; background:#0f172a; color:#fff; margin-bottom:10px; }
.status-badge { padding:3px 8px; border-radius:4px; font-size:0.75rem; }
.status-badge.success { background:#10b981; color:#fff; }
.status-badge.failed { background:#ef4444; color:#fff; }
#toast { position:fixed; bottom:20px; right:20px; padding:15px 25px; border-radius:8px; color:#fff; display:none; z-index:9999; animation:slideIn 0.3s; }
@keyframes slideIn { from { transform:translateX(100%); } to { transform:translateX(0); } }
</style>
</head>
<body>
<div class="layout">
<aside class="sidebar">
    <div class="logo">
        <h2>��️ Security</h2>
        <div class="hostname">${sys.hostname}</div>
        <div class="os-badge">${sys.os}</div>
        <div class="ai-badge">${aiInfo.icon} ${aiInfo.name}</div>
    </div>
    <nav>
        ${menu.map(m => `<div class="nav-item ${page===m.id?'active':''}" onclick="location.href='/?page=${m.id}'"><span class="icon">${m.icon}</span>${m.label}</div>`).join('')}
    </nav>
</aside>
<main class="main">
    <div class="header">
        <h1>${menu.find(m=>m.id===page)?.icon || ''} ${menu.find(m=>m.id===page)?.label || 'Dashboard'}</h1>
        <button class="refresh-btn" onclick="location.reload()">🔄 รีเฟรช</button>
    </div>
    ${content}
</main>
</div>
<div id="toast"></div>
<script>
function showToast(msg,type='success'){const t=document.getElementById('toast');t.textContent=msg;t.style.background=type==='success'?'#10b981':'#ef4444';t.style.display='block';setTimeout(()=>t.style.display='none',3000);}
async function doAction(action,param=''){showToast('กำลังดำเนินการ...','info');const r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,param})});const d=await r.json();showToast(d.message,d.success?'success':'error');if(d.success)setTimeout(()=>location.reload(),1500);}
async function sendChat(){const input=document.getElementById('chatInput'),msg=input.value.trim();if(!msg)return;const box=document.getElementById('chatbox');box.innerHTML+='<div class="chat-msg user">'+msg+'</div>';input.value='';box.innerHTML+='<div class="chat-msg ai" id="typing">⏳ กำลังคิด...</div>';box.scrollTop=box.scrollHeight;const r=await fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:msg})});const d=await r.json();document.getElementById('typing').outerHTML='<div class="chat-msg ai">'+d.reply.replace(/\\n/g,'<br>')+'</div>';box.scrollTop=box.scrollHeight;}
function askQ(q){document.getElementById('chatInput').value=q;sendChat();}
async function checkPassword(){const pw=document.getElementById('pwCheck').value;const r=await fetch('/api/checkpw',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});const d=await r.json();document.getElementById('pwResult').innerHTML='<div style="background:#0f172a;padding:15px;border-radius:8px"><div style="font-size:1.5rem;color:'+d.level.color+'">'+d.level.text+' ('+d.score+'/100)</div>'+(d.tips.length?'<div style="margin-top:10px">'+d.tips.join('<br>')+'</div>':'')+'</div>';}
async function generatePw(len){const r=await fetch('/api/genpw?len='+len);const d=await r.json();document.getElementById('genResult').innerHTML='<div style="background:#0f172a;padding:15px;border-radius:8px;font-family:monospace;font-size:1.2rem;word-break:break-all">'+d.password+'</div><button class="btn btn-primary" style="margin-top:10px" onclick="navigator.clipboard.writeText(\\''+d.password+'\\');showToast(\\'คัดลอกแล้ว!\\')">📋 คัดลอก</button>';}
</script>
</body>
</html>`;
}

// ==================== SERVER ====================
const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    
    // Favicon
    if (url.pathname === '/favicon.svg' || url.pathname === '/favicon.ico') {
        res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
        return res.end(FAVICON);
    }
    
    // API Routes
    if (url.pathname === '/api/chat' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            const { message } = JSON.parse(body);
            const reply = await ai.chat(message);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ reply }));
        });
        return;
    }
    
    if (url.pathname === '/api/action' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            const { action, param } = JSON.parse(body);
            const fn = actions[action];
            const result = fn ? await fn(param) : { success: false, message: '❌ ไม่พบ action' };
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(result));
        });
        return;
    }
    
    if (url.pathname === '/api/checkpw' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            const { password } = JSON.parse(body);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(checkPw(password)));
        });
        return;
    }
    
    if (url.pathname === '/api/genpw') {
        const len = parseInt(url.searchParams.get('len')) || 16;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ password: genPw(len) }));
    }
    
    if (url.pathname === '/api/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ system: getSystemInfo(), security: getSecurityStatus(), ai: ai.getInfo() }));
    }
    
    // Main Page
    const page = url.searchParams.get('page') || 'overview';
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(getHTML(page));
});

// Start
(async () => {
    await ai.init();
    server.listen(PORT, () => {
        console.log('');
        console.log('╔════════════════════════════════════════════════════════════╗');
        console.log('║  🛡️  Security Dashboard v4.0 - Professional Edition       ║');
        console.log('╠════════════════════════════════════════════════════════════╣');
        console.log(`║  🌐 URL: http://localhost:${PORT}                          ║`);
        console.log(`║  🤖 AI: ${ai.getInfo().name.padEnd(42)}║`);
        console.log('║  📊 Features: Overview | Process | Disk | Network | AI    ║');
        console.log('╚════════════════════════════════════════════════════════════╝');
        console.log('');
    });
})();
