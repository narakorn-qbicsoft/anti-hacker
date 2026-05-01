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
const DATA_DIR = path.join(__dirname, 'data');
const LOGS_DIR = path.join(__dirname, 'logs');

// Ensure directories exist
[DATA_DIR, LOGS_DIR].forEach(d => { if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true }); });

// ==================== DATABASE (JSON-based) ====================
class Database {
    constructor(name) {
        this.file = path.join(DATA_DIR, name + '.json');
        this.data = this.load();
    }
    load() { try { return JSON.parse(fs.readFileSync(this.file, 'utf-8')); } catch { return {}; } }
    save() { fs.writeFileSync(this.file, JSON.stringify(this.data, null, 2)); }
    get(key, def = null) { return this.data[key] ?? def; }
    set(key, val) { this.data[key] = val; this.save(); return val; }
    all() { return this.data; }
}

// ==================== USER & SESSION MANAGEMENT ====================
const usersDB = new Database('users');
const sessionsDB = new Database('sessions');
const auditDB = new Database('audit');
const alertsDB = new Database('alerts');

// Initialize default admin user
if (!usersDB.get('admin')) {
    usersDB.set('admin', {
        username: 'admin',
        password: crypto.createHash('sha256').update('admin123').digest('hex'),
        role: 'admin',
        name: 'Administrator',
        email: '',
        created: new Date().toISOString(),
        lastLogin: null,
        mfa: false
    });
}

function createSession(username) {
    const token = crypto.randomBytes(32).toString('hex');
    const session = { username, created: Date.now(), expires: Date.now() + 8 * 3600000 };
    sessionsDB.set(token, session);
    return token;
}

function validateSession(token) {
    if (!token) return null;
    const session = sessionsDB.get(token);
    if (!session) return null;
    if (Date.now() > session.expires) {
        const sessions = sessionsDB.all();
        delete sessions[token];
        sessionsDB.save();
        return null;
    }
    return session;
}

function addAudit(user, action, details, ip = '') {
    const logs = auditDB.get('logs', []);
    logs.unshift({ time: new Date().toISOString(), user, action, details, ip });
    if (logs.length > 1000) logs.pop();
    auditDB.set('logs', logs);
}

// ==================== ACTION LOGS ====================
let actionLogs = [];
function addLog(action, status, detail) {
    actionLogs.unshift({ time: new Date().toLocaleString('th-TH'), action, status, detail });
    if (actionLogs.length > 100) actionLogs.pop();
}

// ==================== SYSTEM INFO ====================
function getSystemInfo() {
    const info = {};
    try { info.hostname = execSync('hostname', { encoding: 'utf-8' }).trim(); } catch { info.hostname = 'unknown'; }
    try { info.os = execSync('lsb_release -d 2>/dev/null | cut -f2 || cat /etc/os-release 2>/dev/null | grep PRETTY_NAME | cut -d= -f2 | tr -d \'\"\'', { encoding: 'utf-8' }).trim(); } catch { info.os = 'Linux'; }
    try { info.kernel = execSync('uname -r', { encoding: 'utf-8' }).trim(); } catch {}
    try { info.uptime = execSync('uptime -p', { encoding: 'utf-8' }).trim().replace('up ', ''); } catch {}
    try { const mem = execSync('free -m | grep Mem', { encoding: 'utf-8' }).split(/\s+/); info.memTotal = parseInt(mem[1]); info.memUsed = parseInt(mem[2]); info.memPercent = Math.round(info.memUsed / info.memTotal * 100); } catch {}
    try { const disk = execSync('df -h / | tail -1', { encoding: 'utf-8' }).split(/\s+/); info.diskTotal = disk[1]; info.diskUsed = disk[2]; info.diskPercent = parseInt(disk[4]); } catch {}
    try { info.ip = execSync("hostname -I | awk '{print $1}'", { encoding: 'utf-8' }).trim(); } catch {}
    try { info.cpuCores = parseInt(execSync('nproc', { encoding: 'utf-8' }).trim()); } catch {}
    try { const load = execSync('cat /proc/loadavg', { encoding: 'utf-8' }).split(' '); info.loadAvg = parseFloat(load[0]); info.cpuPercent = Math.round((info.loadAvg / info.cpuCores) * 100); } catch {}
    try { info.publicIP = execSync('curl -s ifconfig.me 2>/dev/null || echo "N/A"', { encoding: 'utf-8', timeout: 3000 }).trim(); } catch { info.publicIP = 'N/A'; }
    return info;
}

function getCPUHistory() {
    try {
        const stat1 = fs.readFileSync('/proc/stat', 'utf-8').split('\n')[0].split(/\s+/);
        return { user: parseInt(stat1[1]), system: parseInt(stat1[3]), idle: parseInt(stat1[4]) };
    } catch { return null; }
}

function getTopProcesses(sortBy = 'cpu', limit = 10) {
    try {
        const cmd = sortBy === 'mem' ? `ps aux --sort=-%mem | head -${limit + 1} | tail -${limit}` : `ps aux --sort=-%cpu | head -${limit + 1} | tail -${limit}`;
        return execSync(cmd, { encoding: 'utf-8' }).split('\n').filter(l => l.trim()).map(line => {
            const p = line.trim().split(/\s+/);
            return { user: p[0], pid: parseInt(p[1]), cpu: parseFloat(p[2]), mem: parseFloat(p[3]), cmd: p.slice(10).join(' ').substring(0, 50) };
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
        return execSync('ss -tunapl 2>/dev/null | tail -n +2 | head -30', { encoding: 'utf-8' })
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
        return { iface, rxMB: (rx / 1024 / 1024).toFixed(1), txMB: (tx / 1024 / 1024).toFixed(1), rxGB: (rx / 1024 / 1024 / 1024).toFixed(2), txGB: (tx / 1024 / 1024 / 1024).toFixed(2) };
    } catch { return null; }
}

function getServicesStatus() {
    const services = ['nginx', 'apache2', 'mysql', 'mariadb', 'postgresql', 'redis', 'docker', 'ssh', 'fail2ban', 'ufw'];
    return services.map(s => {
        try { return { name: s, running: execSync(`systemctl is-active ${s} 2>/dev/null`, { encoding: 'utf-8' }).trim() === 'active' }; }
        catch { return { name: s, running: false }; }
    });
}

function getSecurityStatus() {
    const s = { firewall: { on: false, detail: '', rules: 0 }, fail2ban: { on: false, installed: false, detail: '', banned: 0, jails: [] }, updates: { count: 0, security: 0 }, ports: { dangerous: [], safe: true, open: [] }, processes: { suspicious: [], safe: true }, ssh: { passwordAuth: true, rootLogin: true } };
    try { const u = execSync('sudo ufw status numbered 2>/dev/null', { encoding: 'utf-8' }); s.firewall.on = u.includes('Status: active'); s.firewall.detail = s.firewall.on ? 'ทำงานอยู่' : 'ไม่ได้เปิด'; s.firewall.rules = (u.match(/\[\s*\d+\]/g) || []).length; } catch { s.firewall.detail = 'ไม่ได้ติดตั้ง'; }
    try { execSync('which fail2ban-client 2>/dev/null'); s.fail2ban.installed = true; s.fail2ban.on = execSync('systemctl is-active fail2ban 2>/dev/null', { encoding: 'utf-8' }).trim() === 'active'; s.fail2ban.detail = s.fail2ban.on ? 'ทำงานอยู่' : 'หยุดอยู่'; try { s.fail2ban.banned = parseInt(execSync("fail2ban-client status 2>/dev/null | grep 'Total banned' | awk '{print $NF}'", { encoding: 'utf-8' }).trim()) || 0; } catch {} try { s.fail2ban.jails = execSync("fail2ban-client status 2>/dev/null | grep 'Jail list' | cut -d':' -f2 | tr ',' '\\n'", { encoding: 'utf-8' }).split('\n').map(j => j.trim()).filter(j => j); } catch {} } catch { s.fail2ban.detail = 'ไม่ได้ติดตั้ง'; }
    try { s.updates.count = Math.max(0, parseInt(execSync('apt list --upgradable 2>/dev/null | wc -l', { encoding: 'utf-8' }).trim()) - 1); } catch {}
    try { s.updates.security = parseInt(execSync('apt list --upgradable 2>/dev/null | grep -i security | wc -l', { encoding: 'utf-8' }).trim()) || 0; } catch {}
    const dangerPorts = [21, 23, 135, 139, 445, 3389, 5900];
    try { const n = execSync('ss -tuln 2>/dev/null', { encoding: 'utf-8' }); dangerPorts.forEach(p => { if (!PROTECTED_PORTS.includes(p) && (n.includes(':' + p + ' ') || n.includes(':' + p + '\t'))) { s.ports.dangerous.push(p); s.ports.safe = false; } }); s.ports.open = (n.match(/:(\d+)\s/g) || []).map(m => parseInt(m.slice(1))).filter((v, i, a) => a.indexOf(v) === i); } catch {}
    const malware = ['xmrig', 'cryptominer', 'minerd', 'kinsing', 'xmr-stak', 'ccminer'];
    try { const ps = execSync('ps aux 2>/dev/null', { encoding: 'utf-8' }).toLowerCase(); malware.forEach(m => { if (ps.includes(m) && !PROTECTED_PROCESSES.some(pp => m.includes(pp))) { s.processes.suspicious.push(m); s.processes.safe = false; } }); } catch {}
    try { const sshConf = fs.readFileSync('/etc/ssh/sshd_config', 'utf-8'); s.ssh.passwordAuth = !sshConf.match(/PasswordAuthentication\s+no/i); s.ssh.rootLogin = !sshConf.match(/PermitRootLogin\s+no/i); } catch {}
    return s;
}

function getFailedLogins() {
    try {
        const log = execSync('grep -E "Failed password|Invalid user|authentication failure|Connection closed.*preauth|Bad protocol|Unable to negotiate" /var/log/auth.log 2>/dev/null | tail -300 || echo ""', { encoding: 'utf-8' });
        const ips = {};
        const lines = log.split('\n');
        
        for (const line of lines) {
            const ipMatch = line.match(/from\s+(\d+\.\d+\.\d+\.\d+)/);
            if (!ipMatch) continue;
            const ip = ipMatch[1];
            
            const portMatch = line.match(/port\s+(\d+)/);
            const srcPort = portMatch ? portMatch[1] : 'N/A';
            
            let attackType = 'SSH Brute Force';
            if (line.includes('Invalid user')) attackType = 'Invalid Username';
            else if (line.includes('Failed password for root')) attackType = 'Root Login Attempt';
            else if (line.includes('Bad protocol')) attackType = 'Protocol Exploit';
            else if (line.includes('Unable to negotiate')) attackType = 'Cipher Scan';
            else if (line.includes('preauth')) attackType = 'Pre-Auth Attack';
            
            const userMatch = line.match(/for\s+(invalid user\s+)?(\w+)\s+from/);
            const username = userMatch ? userMatch[2] : 'unknown';
            
            const timeMatch = line.match(/^(\w+\s+\d+\s+[\d:]+)/);
            const timestamp = timeMatch ? timeMatch[1] : '';
            
            if (!ips[ip]) {
                ips[ip] = { count: 0, attacks: [], ports: new Set(), users: new Set(), firstSeen: timestamp, lastSeen: timestamp };
            }
            
            ips[ip].count++;
            ips[ip].lastSeen = timestamp;
            ips[ip].ports.add(srcPort);
            ips[ip].users.add(username);
            if (ips[ip].attacks.length < 5) {
                ips[ip].attacks.push({ type: attackType, user: username, port: srcPort, time: timestamp });
            }
        }
        
        return Object.entries(ips).map(([ip, data]) => ({ 
            ip, count: data.count,
            ports: Array.from(data.ports).slice(0, 5),
            users: Array.from(data.users).slice(0, 5),
            attacks: data.attacks,
            firstSeen: data.firstSeen,
            lastSeen: data.lastSeen
        })).sort((a, b) => b.count - a.count).slice(0, 20);
    } catch { return []; }
}
function getThreatAnalysis() {
    const threats = [];
    const sec = getSecurityStatus();
    const failed = getFailedLogins();
    
    if (!sec.firewall.on) threats.push({ level: 'critical', type: 'firewall', message: 'Firewall ปิดอยู่! ระบบเปิดรับการโจมตีทุกประเภท', action: 'enableFirewall' });
    if (!sec.fail2ban.on) threats.push({ level: 'high', type: 'fail2ban', message: 'Fail2Ban ปิดอยู่! ไม่มีการป้องกัน Brute Force', action: 'startFail2ban' });
    if (!sec.ports.safe) threats.push({ level: 'high', type: 'ports', message: `Port อันตรายเปิดอยู่: ${sec.ports.dangerous.join(', ')}`, action: 'blockPorts' });
    if (!sec.processes.safe) threats.push({ level: 'critical', type: 'malware', message: `พบ Malware/Cryptominer: ${sec.processes.suspicious.join(', ')}`, action: 'killMalware' });
    if (sec.updates.security > 0) threats.push({ level: 'high', type: 'updates', message: `มี Security Updates ${sec.updates.security} รายการรอติดตั้ง`, action: 'updateSystem' });
    if (sec.ssh.rootLogin) threats.push({ level: 'medium', type: 'ssh', message: 'SSH อนุญาต Root Login - ควรปิด', action: 'hardenSSH' });
    // Filter already blocked IPs
    let blockedIPs = []; try { const ufwOut = execSync("sudo ufw status 2>/dev/null", {encoding:"utf-8"}); blockedIPs = (ufwOut.match(/DENY\s+([\d.]+)/g) || []).map(m => m.replace("DENY","").trim()); } catch {}
    const unblockedFailed = failed.filter(f => !blockedIPs.includes(f.ip));
    if (unblockedFailed.length > 0 && unblockedFailed[0].count > 10) threats.push({ level: "high", type: "bruteforce", message: `พบการ Brute Force จาก ${unblockedFailed[0].ip} (${unblockedFailed[0].count} ครั้ง)`, action: "blockIP", param: unblockedFailed[0].ip });
    
    return threats;
}

// ==================== REAL-TIME DATA STORE ====================
const realtimeData = {
    cpu: [],
    mem: [],
    network: { rx: [], tx: [] },
    connections: 0
};

// Update every 5 seconds
setInterval(() => {
    const sys = getSystemInfo();
    const now = Date.now();
    
    realtimeData.cpu.push({ time: now, value: sys.cpuPercent || 0 });
    realtimeData.mem.push({ time: now, value: sys.memPercent || 0 });
    
    const net = getNetworkStats();
    if (net) {
        realtimeData.network.rx.push({ time: now, value: parseFloat(net.rxMB) });
        realtimeData.network.tx.push({ time: now, value: parseFloat(net.txMB) });
    }
    
    // Keep last 60 data points (5 minutes)
    ['cpu', 'mem'].forEach(k => { if (realtimeData[k].length > 60) realtimeData[k].shift(); });
    ['rx', 'tx'].forEach(k => { if (realtimeData.network[k].length > 60) realtimeData.network[k].shift(); });
    
    // Check alerts
    checkAlerts(sys);
}, 5000);

function checkAlerts(sys) {
    const alerts = alertsDB.get('config', { cpu: 90, mem: 90, disk: 90, enabled: true });
    if (!alerts.enabled) return;
    
    const notifications = alertsDB.get('notifications', []);
    const now = new Date().toISOString();
    
    if (sys.cpuPercent > alerts.cpu) {
        notifications.unshift({ time: now, type: 'cpu', message: `CPU สูง: ${sys.cpuPercent}%`, level: 'warning' });
    }
    if (sys.memPercent > alerts.mem) {
        notifications.unshift({ time: now, type: 'mem', message: `RAM สูง: ${sys.memPercent}%`, level: 'warning' });
    }
    if (sys.diskPercent > alerts.disk) {
        notifications.unshift({ time: now, type: 'disk', message: `Disk เต็ม: ${sys.diskPercent}%`, level: 'critical' });
    }
    
    if (notifications.length > 100) notifications.length = 100;
    alertsDB.set('notifications', notifications);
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
        const sys = getSystemInfo(), sec = getSecurityStatus();
        const topCpu = getTopProcesses('cpu', 5);
        const threats = getThreatAnalysis();
        const failed = getFailedLogins();
        
        const ctx = `คุณเป็น Security AI Expert ระดับองค์กร ตอบภาษาไทย ใช้ emoji

📊 เครื่อง: ${sys.hostname} | ${sys.os} | IP: ${sys.ip}
💾 RAM: ${sys.memUsed}/${sys.memTotal}MB (${sys.memPercent}%) | Disk: ${sys.diskPercent}%
🖥️ CPU: ${sys.cpuPercent}% (${sys.cpuCores} cores) | Load: ${sys.loadAvg}
��️ Firewall: ${sec.firewall.on ? '✅ เปิด' : '❌ ปิด'} (${sec.firewall.rules} rules) | Fail2Ban: ${sec.fail2ban.on ? '✅ เปิด' : '❌ ปิด'} (${sec.fail2ban.banned} banned)
🚨 Threats: ${threats.length} รายการ | Failed Logins: ${failed.reduce((a, b) => a + b.count, 0)} ครั้ง
🔥 Top CPU: ${topCpu.slice(0,3).map(p => p.cmd.split('/').pop() + ':' + p.cpu + '%').join(', ')}`;
        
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
        return this.rulesResponse(msg, sys, sec, threats);
    }
    
    rulesResponse(msg, sys, sec, threats) {
        const lower = msg.toLowerCase();
        if (lower.includes('ปลอดภัย') || lower.includes('สถานะ') || lower.includes('status')) {
            const score = calcScore(sec);
            return `🛡️ Security Score: ${score.value}/100 ${score.label}\n\n🔥 Firewall: ${sec.firewall.on ? 'เปิด' : 'ปิด'}\n🚫 Fail2Ban: ${sec.fail2ban.on ? 'เปิด' : 'ปิด'} (${sec.fail2ban.banned} banned)\n📦 Updates: ${sec.updates.count} รายการ\n⚠️ Threats: ${threats.length} รายการ`;
        }
        if (lower.includes('threat') || lower.includes('ภัยคุกคาม') || lower.includes('อันตราย')) {
            if (threats.length === 0) return '✅ ไม่พบภัยคุกคาม ระบบปลอดภัย!';
            return '🚨 พบภัยคุกคาม:\n' + threats.map(t => `• [${t.level.toUpperCase()}] ${t.message}`).join('\n');
        }
        if (lower.includes('cpu') || lower.includes('process')) {
            const topCpu = getTopProcesses('cpu', 5);
            return '🔥 Top CPU:\n' + topCpu.map((p, i) => `${i+1}. ${p.cmd} (${p.cpu}% CPU)`).join('\n');
        }
        return '🤖 ถามได้เลย เช่น:\n• "ปลอดภัยไหม"\n• "มีภัยคุกคามอะไร"\n• "process กิน cpu"';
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
    enableFirewall: async () => { const r = await run('echo "y" | sudo ufw enable'); addLog('Firewall', r.ok ? 'success' : 'failed', r.ok ? 'เปิดแล้ว' : r.err); return { success: r.ok, message: r.ok ? '✅ เปิด Firewall สำเร็จ' : '❌ ' + r.err }; },
    disableFirewall: async () => { const r = await run('ufw disable'); addLog('Firewall', r.ok ? 'success' : 'failed', r.ok ? 'ปิดแล้ว' : r.err); return { success: r.ok, message: r.ok ? '✅ ปิด Firewall สำเร็จ' : '❌ ' + r.err }; },
    startFail2ban: async () => { const r = await run('systemctl start fail2ban'); addLog('Fail2Ban', r.ok ? 'success' : 'failed', r.ok ? 'เปิดแล้ว' : r.err); return { success: r.ok, message: r.ok ? '✅ เปิด Fail2Ban สำเร็จ' : '❌ ' + r.err }; },
    stopFail2ban: async () => { const r = await run('systemctl stop fail2ban'); addLog('Fail2Ban', r.ok ? 'success' : 'failed', r.ok ? 'หยุดแล้ว' : r.err); return { success: r.ok, message: r.ok ? '✅ หยุด Fail2Ban สำเร็จ' : '❌ ' + r.err }; },
    installFail2ban: async () => { await run('sudo apt-get update'); const r = await run('sudo apt-get install -y fail2ban'); if (r.ok) await run('systemctl enable fail2ban && systemctl start fail2ban'); addLog('Fail2Ban', r.ok ? 'success' : 'failed', r.ok ? 'ติดตั้งแล้ว' : r.err); return { success: r.ok, message: r.ok ? '✅ ติดตั้ง Fail2Ban สำเร็จ' : '❌ ' + r.err }; },
    blockPorts: async () => { for (const p of [21, 23, 135, 139, 445, 3389, 5900]) { if (PROTECTED_PORTS.includes(p)) continue; await run('ufw deny ' + p); } addLog('Block Ports', 'success', 'บล็อก ports อันตราย'); return { success: true, message: '✅ บล็อก Port อันตรายสำเร็จ' }; },
    killProcess: async (pid) => { const r = await run(`kill -9 ${pid}`); addLog('Kill Process', r.ok ? 'success' : 'failed', 'PID: ' + pid); return { success: r.ok, message: r.ok ? '✅ หยุด Process ' + pid : '❌ ' + r.err }; },
    killMalware: async () => { for (const m of ['xmrig', 'cryptominer', 'minerd', 'kinsing']) { if (PROTECTED_PROCESSES.some(pp => m.includes(pp))) continue; await run('pkill -9 -f ' + m); } addLog('Kill Malware', 'success', 'หยุด malware'); return { success: true, message: '✅ หยุด Malware สำเร็จ' }; },
    updateSystem: async () => { await run('sudo apt-get update'); await run('sudo apt-get upgrade -y'); addLog('Update', 'success', 'อัปเดตระบบ'); return { success: true, message: '✅ อัปเดตระบบสำเร็จ' }; },
    blockIP: async (ip) => { const r = await run(`ufw deny from ${ip}`); addLog('Block IP', r.ok ? 'success' : 'failed', ip); return { success: r.ok, message: r.ok ? '✅ บล็อก ' + ip : '❌ ' + r.err }; },
    hardenSSH: async () => { await run('sed -i "s/#PermitRootLogin.*/PermitRootLogin no/" /etc/ssh/sshd_config'); await run('sed -i "s/PermitRootLogin yes/PermitRootLogin no/" /etc/ssh/sshd_config'); await run('systemctl restart sshd'); addLog('Harden SSH', 'success', 'ปิด root login'); return { success: true, message: '✅ Harden SSH สำเร็จ' }; },
    fixAll: async () => { const s = getSecurityStatus(); let n = 0; if (!s.firewall.on) { await actions.enableFirewall(); n++; } if (!s.fail2ban.on && s.fail2ban.installed) { await actions.startFail2ban(); n++; } else if (!s.fail2ban.installed) { await actions.installFail2ban(); n++; } if (!s.ports.safe) { await actions.blockPorts(); n++; } if (!s.processes.safe) { await actions.killMalware(); n++; } return { success: true, message: `✅ แก้ไข ${n} รายการสำเร็จ` }; },
    restartService: async (name) => { const r = await run(`systemctl restart ${name}`); return { success: r.ok, message: r.ok ? `✅ Restart ${name} สำเร็จ` : '❌ ' + r.err }; },
    stopService: async (name) => { const r = await run(`systemctl stop ${name}`); return { success: r.ok, message: r.ok ? `✅ Stop ${name} สำเร็จ` : '❌ ' + r.err }; },
    startService: async (name) => { const r = await run(`systemctl start ${name}`); return { success: r.ok, message: r.ok ? `✅ Start ${name} สำเร็จ` : '❌ ' + r.err }; }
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
    const common = ['password', '123456', 'admin', 'qwerty', 'letmein'];
    if (common.some(c => pw.toLowerCase().includes(c))) { score -= 30; tips.push('❌ อย่าใช้รหัสที่คาดเดาง่าย'); }
    const level = score >= 80 ? { text: '🟢 แข็งแกร่งมาก', color: '#10b981' } : score >= 60 ? { text: '🟡 พอใช้', color: '#f59e0b' } : { text: '🔴 อ่อนแอ', color: '#ef4444' };
    return { score: Math.min(100, Math.max(0, score)), level, tips };
}

function genPw(len = 16) {
    const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+';
    return Array.from(crypto.randomBytes(len)).map(b => chars[b % chars.length]).join('');
}

function calcScore(s) {
    let score = 100;
    if (!s.firewall.on) score -= 25;
    if (!s.fail2ban.on) score -= 15;
    if (s.updates.security > 0) score -= 15;
    else if (s.updates.count > 20) score -= 10;
    else if (s.updates.count > 5) score -= 5;
    if (!s.ports.safe) score -= 20;
    if (!s.processes.safe) score -= 30;
    if (s.ssh.rootLogin) score -= 5;
    return { value: Math.max(0, score), color: score >= 80 ? '#10b981' : score >= 50 ? '#f59e0b' : '#ef4444', label: score >= 80 ? 'ปลอดภัยดี ✅' : score >= 50 ? 'ควรปรับปรุง ⚠️' : 'อันตราย 🚨' };
}

const FAVICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><defs><linearGradient id="g" x1="0%" y1="0%" x2="100%" y2="100%"><stop offset="0%" style="stop-color:#3b82f6"/><stop offset="100%" style="stop-color:#10b981"/></linearGradient></defs><path fill="url(#g)" d="M50 5L10 20v30c0 25 17 45 40 50 23-5 40-25 40-50V20L50 5z"/><path fill="#fff" d="M45 60l-15-15 7-7 8 8 18-18 7 7-25 25z"/></svg>';

// ==================== SSE CLIENTS ====================
const sseClients = new Set();

// ==================== HTML TEMPLATE ====================
function getLoginHTML() {
    return `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🔐 Login - Enterprise Security Dashboard</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#0f172a,#1e293b);min-height:100vh;display:flex;align-items:center;justify-content:center}
.login-container{background:#1e293b;border-radius:20px;padding:40px;width:400px;border:1px solid #334155;box-shadow:0 25px 50px -12px rgba(0,0,0,0.5)}
.logo{text-align:center;margin-bottom:30px}
.logo h1{font-size:2rem;background:linear-gradient(135deg,#3b82f6,#10b981);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.logo p{color:#64748b;margin-top:8px}
.form-group{margin-bottom:20px}
.form-group label{display:block;color:#94a3b8;margin-bottom:8px;font-size:0.9rem}
.form-group input{width:100%;padding:14px;border:2px solid #334155;border-radius:10px;background:#0f172a;color:#fff;font-size:1rem;transition:border-color 0.3s}
.form-group input:focus{outline:none;border-color:#3b82f6}
.btn-login{width:100%;padding:14px;background:linear-gradient(135deg,#3b82f6,#2563eb);color:#fff;border:none;border-radius:10px;font-size:1rem;font-weight:600;cursor:pointer;transition:transform 0.2s}
.btn-login:hover{transform:translateY(-2px)}
.error{background:#ef444420;border:1px solid #ef4444;color:#ef4444;padding:12px;border-radius:8px;margin-bottom:20px;display:none}
.footer{text-align:center;margin-top:20px;color:#64748b;font-size:0.85rem}
</style>
</head>
<body>
<div class="login-container">
<div class="logo">
<h1>🛡️ Enterprise Security</h1>
<p>เข้าสู่ระบบเพื่อจัดการความปลอดภัย</p>
</div>
<div class="error" id="error"></div>
<form onsubmit="login(event)">
<div class="form-group">
<label>👤 Username</label>
<input type="text" id="username" placeholder="ใส่ username" required autofocus>
</div>
<div class="form-group">
<label>🔑 Password</label>
<input type="password" id="password" placeholder="ใส่รหัสผ่าน" required>
</div>
<button type="submit" class="btn-login">🔓 เข้าสู่ระบบ</button>
</form>
<div class="footer">
<p>🔒 Default: admin / admin123</p>
<p style="margin-top:5px">Enterprise Security Dashboard v5.0</p>
</div>
</div>
<script>
async function login(e){
e.preventDefault();
const username=document.getElementById('username').value;
const password=document.getElementById('password').value;
const err=document.getElementById('error');
err.style.display='none';
try{
const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password})});
const d=await r.json();
if(d.success){location.href='/';}else{err.textContent=d.message;err.style.display='block';}
}catch(ex){err.textContent='เกิดข้อผิดพลาด';err.style.display='block';}
}
</script>
</body>
</html>`;
}

function getDashboardHTML(page, user) {
const sys = getSystemInfo();
const sec = getSecurityStatus();
const score = calcScore(sec);
const aiInfo = ai.getInfo();
const threats = getThreatAnalysis();
const failedLogins = getFailedLogins();
const topCpu = getTopProcesses('cpu', 10);
const topMem = getTopProcesses('mem', 10);
const disks = getDiskUsage();
const conns = getNetworkConnections();
const services = getServicesStatus();
const net = getNetworkStats();
const users = usersDB.all();
const auditLogs = auditDB.get('logs', []).slice(0, 50);
const notifications = alertsDB.get('notifications', []).slice(0, 20);

const menu = [
{id:'overview',icon:'📊',label:'ภาพรวม'},
{id:'threats',icon:'🚨',label:'ภัยคุกคาม'},
{id:'processes',icon:'⚙️',label:'Process'},
{id:'disks',icon:'💿',label:'Disk'},
{id:'network',icon:'🌐',label:'Network'},
{id:'security',icon:'🛡️',label:'Security'},
{id:'services',icon:'🔧',label:'Services'},
{id:'attacks',icon:'⚔️',label:'การโจมตี'},
{id:'ai',icon:'🤖',label:'AI Chat'},
{id:'tools',icon:'��',label:'เครื่องมือ'},
{id:'alerts',icon:'🔔',label:'Alerts'},
{id:'audit',icon:'📜',label:'Audit Log'},
{id:'users',icon:'👥',label:'ผู้ใช้'},
{id:'settings',icon:'⚙️',label:'ตั้งค่า'}
];

let content = '';

// Overview page
if(page === 'overview'){
content = `
<div class="stats-grid">
<div class="stat-card score-card">
<div class="score-ring" style="--score:${score.value};--color:${score.color}">
<svg viewBox="0 0 100 100"><circle cx="50" cy="50" r="45" fill="none" stroke="#334155" stroke-width="8"/><circle cx="50" cy="50" r="45" fill="none" stroke="${score.color}" stroke-width="8" stroke-dasharray="${score.value * 2.83} 283" stroke-linecap="round" transform="rotate(-90 50 50)"/></svg>
<div class="score-text">${score.value}</div>
</div>
<div class="score-label">${score.label}</div>
</div>
<div class="stat-card"><div class="stat-icon">��️</div><div class="stat-value">${sys.cpuPercent || 0}%</div><div class="stat-label">CPU</div><div class="mini-bar"><div style="width:${sys.cpuPercent || 0}%;background:${(sys.cpuPercent||0)>80?'#ef4444':'#10b981'}"></div></div></div>
<div class="stat-card"><div class="stat-icon">💾</div><div class="stat-value">${sys.memPercent || 0}%</div><div class="stat-label">RAM</div><div class="mini-bar"><div style="width:${sys.memPercent || 0}%;background:${(sys.memPercent||0)>80?'#ef4444':'#10b981'}"></div></div></div>
<div class="stat-card"><div class="stat-icon">💿</div><div class="stat-value">${sys.diskPercent || 0}%</div><div class="stat-label">Disk</div><div class="mini-bar"><div style="width:${sys.diskPercent || 0}%;background:${(sys.diskPercent||0)>80?'#ef4444':'#10b981'}"></div></div></div>
<div class="stat-card"><div class="stat-icon">⏱️</div><div class="stat-value" style="font-size:1rem">${sys.uptime || 'N/A'}</div><div class="stat-label">Uptime</div></div>
<div class="stat-card"><div class="stat-icon">🚨</div><div class="stat-value" style="color:${threats.length>0?'#ef4444':'#10b981'}">${threats.length}</div><div class="stat-label">ภัยคุกคาม</div></div>
</div>

<div class="grid-2">
<div class="card">
<h3>🛡️ Security Status</h3>
<div class="sec-items">
<div class="sec-item"><span>🔥 Firewall</span><span class="badge ${sec.firewall.on?'badge-green':'badge-red'}">${sec.firewall.on?'ON':'OFF'}</span></div>
<div class="sec-item"><span>🚫 Fail2Ban</span><span class="badge ${sec.fail2ban.on?'badge-green':'badge-red'}">${sec.fail2ban.on?'ON':'OFF'}</span></div>
<div class="sec-item"><span>📦 Updates</span><span class="badge ${sec.updates.count<5?'badge-green':'badge-yellow'}">${sec.updates.count}</span></div>
<div class="sec-item"><span>🚪 Ports</span><span class="badge ${sec.ports.safe?'badge-green':'badge-red'}">${sec.ports.safe?'Safe':'Unsafe'}</span></div>
</div>
<button class="btn btn-success full-width" onclick="doAction('fixAll')">🔧 แก้ไขทั้งหมด</button>
</div>
<div class="card">
<h3>🔥 Top CPU Process</h3>
<table class="mini-table">
<tr><th>Process</th><th>CPU</th><th>MEM</th></tr>
${topCpu.slice(0,5).map(p=>`<tr><td>${p.cmd.substring(0,25)}</td><td>${p.cpu}%</td><td>${p.mem}%</td></tr>`).join('')}
</table>
</div>
</div>

${threats.length > 0 ? `
<div class="card alert-card">
<h3>🚨 ภัยคุกคามที่พบ</h3>
<div class="threat-list">
${threats.slice(0,3).map(t=>`<div class="threat-item threat-${t.level}"><span class="threat-level">${t.level.toUpperCase()}</span><span>${t.message}</span><button class="btn btn-sm" onclick="doAction('${t.action}','${t.param||""}')">แก้ไข</button></div>`).join('')}
</div>
</div>` : ''}

<div class="card">
<h3>📊 Server Info</h3>
<div class="info-grid">
<div><strong>Hostname:</strong> ${sys.hostname}</div>
<div><strong>OS:</strong> ${sys.os}</div>
<div><strong>Kernel:</strong> ${sys.kernel || 'N/A'}</div>
<div><strong>IP:</strong> ${sys.ip}</div>
<div><strong>Public IP:</strong> ${sys.publicIP || 'N/A'}</div>
<div><strong>CPU Cores:</strong> ${sys.cpuCores}</div>
</div>
</div>
`;
}

// Threats page
else if(page === 'threats'){
content = `
<div class="card">
<h3>🚨 Threat Analysis</h3>
<p style="color:#94a3b8;margin-bottom:20px">วิเคราะห์ภัยคุกคามแบบ Real-time</p>
${threats.length === 0 ? '<div class="success-box">✅ ไม่พบภัยคุกคาม ระบบปลอดภัย!</div>' : `
<div class="threat-list">
${threats.map(t=>`
<div class="threat-item threat-${t.level}">
<div class="threat-header">
<span class="threat-level">${t.level.toUpperCase()}</span>
<span class="threat-type">${t.type}</span>
</div>
<div class="threat-msg">${t.message}</div>
<button class="btn btn-warning" onclick="doAction('${t.action}'${t.type==='bruteforce'?`,'${failedLogins[0]?.ip}'`:''})">🔧 แก้ไข</button>
</div>
`).join('')}
</div>
`}
<button class="btn btn-primary" onclick="location.reload()">🔄 Scan Again</button>
</div>

<div class="card">
<h3>📊 Threat Summary</h3>
<div class="threat-summary">
<div class="summary-item"><span>Critical</span><span class="badge badge-red">${threats.filter(t=>t.level==='critical').length}</span></div>
<div class="summary-item"><span>High</span><span class="badge badge-orange">${threats.filter(t=>t.level==='high').length}</span></div>
<div class="summary-item"><span>Medium</span><span class="badge badge-yellow">${threats.filter(t=>t.level==='medium').length}</span></div>
</div>
</div>
`;
}

// Processes page
else if(page === 'processes'){
content = `
<div class="card">
<h3>⚙️ Top CPU Processes</h3>
<table class="data-table">
<tr><th>PID</th><th>User</th><th>CPU%</th><th>MEM%</th><th>Command</th><th>Action</th></tr>
${topCpu.map(p=>`<tr><td>${p.pid}</td><td>${p.user}</td><td><span class="badge ${p.cpu>50?'badge-red':p.cpu>20?'badge-yellow':'badge-green'}">${p.cpu}%</span></td><td>${p.mem}%</td><td>${p.cmd}</td><td><button class="btn btn-sm btn-danger" onclick="doAction('killProcess','${p.pid}')">Kill</button></td></tr>`).join('')}
</table>
</div>
<div class="card">
<h3>💾 Top Memory Processes</h3>
<table class="data-table">
<tr><th>PID</th><th>User</th><th>CPU%</th><th>MEM%</th><th>Command</th><th>Action</th></tr>
${topMem.map(p=>`<tr><td>${p.pid}</td><td>${p.user}</td><td>${p.cpu}%</td><td><span class="badge ${p.mem>50?'badge-red':p.mem>20?'badge-yellow':'badge-green'}">${p.mem}%</span></td><td>${p.cmd}</td><td><button class="btn btn-sm btn-danger" onclick="doAction('killProcess','${p.pid}')">Kill</button></td></tr>`).join('')}
</table>
</div>
`;
}

// Disks page
else if(page === 'disks'){
content = `
<div class="card">
<h3>💿 Disk Usage</h3>
<table class="data-table">
<tr><th>Mount</th><th>Size</th><th>Used</th><th>Available</th><th>Usage</th></tr>
${disks.map(d=>`<tr><td>${d.mount}</td><td>${d.size}</td><td>${d.used}</td><td>${d.avail}</td><td><div class="progress-bar"><div class="progress-fill" style="width:${d.percent}%;background:${d.percent>80?'#ef4444':d.percent>60?'#f59e0b':'#10b981'}"></div><span>${d.percent}%</span></div></td></tr>`).join('')}
</table>
</div>
`;
}

// Network page
else if(page === 'network'){
content = `
<div class="stats-grid" style="grid-template-columns:repeat(4,1fr)">
${net ? `
<div class="stat-card"><div class="stat-icon">📥</div><div class="stat-value">${net.rxGB} GB</div><div class="stat-label">Total Received</div></div>
<div class="stat-card"><div class="stat-icon">📤</div><div class="stat-value">${net.txGB} GB</div><div class="stat-label">Total Sent</div></div>
<div class="stat-card"><div class="stat-icon">🔌</div><div class="stat-value">${net.iface}</div><div class="stat-label">Interface</div></div>
` : ''}
<div class="stat-card"><div class="stat-icon">🌐</div><div class="stat-value" style="font-size:1rem">${sys.ip}</div><div class="stat-label">Local IP</div></div>
</div>
<div class="card">
<h3>�� Active Connections</h3>
<table class="data-table">
<tr><th>Protocol</th><th>State</th><th>Local</th><th>Remote</th></tr>
${conns.slice(0,20).map(c=>`<tr><td>${c.proto}</td><td><span class="badge ${c.state==='ESTAB'?'badge-green':'badge-yellow'}">${c.state}</span></td><td>${c.local}</td><td>${c.peer}</td></tr>`).join('')}
</table>
</div>
<div class="card">
<h3>🚪 Open Ports</h3>
<div class="port-grid">
${sec.ports.open.slice(0,20).map(p=>`<span class="port-badge ${sec.ports.dangerous.includes(p)?'danger':''}">${p}</span>`).join('')}
</div>
</div>
`;
}

// Security page
else if(page === 'security'){
content = `
<div class="stats-grid" style="grid-template-columns:repeat(4,1fr)">
<div class="stat-card"><div class="stat-icon">🔥</div><div class="stat-value" style="color:${sec.firewall.on?'#10b981':'#ef4444'}">${sec.firewall.on?'ON':'OFF'}</div><div class="stat-label">Firewall</div></div>
<div class="stat-card"><div class="stat-icon">🚫</div><div class="stat-value" style="color:${sec.fail2ban.on?'#10b981':'#ef4444'}">${sec.fail2ban.on?'ON':'OFF'}</div><div class="stat-label">Fail2Ban</div></div>
<div class="stat-card"><div class="stat-icon">🔒</div><div class="stat-value">${sec.fail2ban.banned}</div><div class="stat-label">IPs Banned</div></div>
<div class="stat-card"><div class="stat-icon">📋</div><div class="stat-value">${sec.firewall.rules}</div><div class="stat-label">Firewall Rules</div></div>
</div>

<div class="grid-2">
<div class="card">
<h3>🔥 Firewall (UFW)</h3>
<p style="color:#94a3b8;margin:10px 0">Status: <strong style="color:${sec.firewall.on?'#10b981':'#ef4444'}">${sec.firewall.detail}</strong></p>
<div class="btn-group">
${sec.firewall.on ? '<button class="btn btn-danger" onclick="doAction(\'disableFirewall\')">ปิด Firewall</button>' : '<button class="btn btn-success" onclick="doAction(\'enableFirewall\')">เปิด Firewall</button>'}
</div>
</div>
<div class="card">
<h3>🚫 Fail2Ban</h3>
<p style="color:#94a3b8;margin:10px 0">Status: <strong style="color:${sec.fail2ban.on?'#10b981':'#ef4444'}">${sec.fail2ban.detail}</strong></p>
<div class="btn-group">
${!sec.fail2ban.installed ? '<button class="btn btn-primary" onclick="doAction(\'installFail2ban\')">ติดตั้ง</button>' : sec.fail2ban.on ? '<button class="btn btn-danger" onclick="doAction(\'stopFail2ban\')">หยุด</button>' : '<button class="btn btn-success" onclick="doAction(\'startFail2ban\')">เริ่ม</button>'}
</div>
</div>
</div>

<div class="card">
<h3>🔐 SSH Security</h3>
<div class="sec-items">
<div class="sec-item"><span>Root Login</span><span class="badge ${sec.ssh.rootLogin?'badge-red':'badge-green'}">${sec.ssh.rootLogin?'Enabled (Unsafe)':'Disabled'}</span></div>
<div class="sec-item"><span>Password Auth</span><span class="badge ${sec.ssh.passwordAuth?'badge-yellow':'badge-green'}">${sec.ssh.passwordAuth?'Enabled':'Disabled'}</span></div>
</div>
${sec.ssh.rootLogin ? '<button class="btn btn-warning" onclick="doAction(\'hardenSSH\')">🔧 Harden SSH</button>' : ''}
</div>

<div class="card">
<h3>🚀 Quick Actions</h3>
<div class="btn-group">
<button class="btn btn-warning" onclick="doAction('blockPorts')">🚫 Block Dangerous Ports</button>
<button class="btn btn-primary" onclick="doAction('updateSystem')">📦 Update System</button>
<button class="btn btn-success" onclick="doAction('fixAll')">🔧 Fix All Issues</button>
</div>
</div>
`;
}

// Services page
else if(page === 'services'){
content = `
<div class="card">
<h3>🔧 System Services</h3>
<div class="services-grid">
${services.map(s=>`
<div class="service-card ${s.running?'running':'stopped'}">
<div class="service-status">${s.running?'✅':'❌'}</div>
<div class="service-name">${s.name}</div>
<div class="service-actions">
${s.running ? `<button class="btn btn-sm btn-warning" onclick="doAction('restartService','${s.name}')">Restart</button><button class="btn btn-sm btn-danger" onclick="doAction('stopService','${s.name}')">Stop</button>` : `<button class="btn btn-sm btn-success" onclick="doAction('startService','${s.name}')">Start</button>`}
</div>
</div>
`).join('')}
</div>
</div>
`;
}

// Attacks page
else if(page === 'attacks'){
content = `
<div class="card">
<h3>⚔️ Failed Login Attempts</h3>
<p style="color:#94a3b8;margin-bottom:15px">IP ที่พยายามเข้าถึงระบบโดยไม่ได้รับอนุญาต</p>
${failedLogins.length === 0 ? '<div class="success-box">✅ ไม่พบการพยายามโจมตี</div>' : `
<table class="data-table">
<tr><th>IP Address</th><th>Attempts</th><th>Risk Level</th><th>Action</th></tr>
${failedLogins.map(f=>`<tr><td class="ip-cell">${f.ip}</td><td><span class="badge ${f.count>50?'badge-red':f.count>10?'badge-orange':'badge-yellow'}">${f.count}</span></td><td>${f.count>50?'🔴 Critical':f.count>10?'🟠 High':'🟡 Medium'}</td><td><button class="btn btn-sm btn-danger" onclick="doAction('blockIP','${f.ip}')">🚫 Block</button></td></tr>`).join('')}
</table>
`}
</div>
<div class="card">
<h3>📊 Attack Statistics</h3>
<div class="attack-stats">
<div><strong>Total Attempts:</strong> ${failedLogins.reduce((a,b)=>a+b.count,0)}</div>
<div><strong>Unique IPs:</strong> ${failedLogins.length}</div>
<div><strong>Fail2Ban Banned:</strong> ${sec.fail2ban.banned}</div>
</div>
</div>
`;
}

// AI Chat page
else if(page === 'ai'){
content = `
<div style="display:grid;grid-template-columns:1fr 1fr;gap:20px;height:calc(100vh - 180px);">
<!-- AI Chat Panel -->
<div class="card ai-card" style="display:flex;flex-direction:column;height:100%;margin:0;">
<h3>🤖 AI Security Assistant</h3>
<div class="ai-badge" style="background:${aiInfo.color}">${aiInfo.icon} ${aiInfo.name}</div>
<div id="chatbox" class="chatbox">
<div class="chat-msg ai">👋 สวัสดี! ฉันเป็น AI Security Expert พร้อมช่วยวิเคราะห์ความปลอดภัย

ถามได้เลย เช่น:
• "ระบบปลอดภัยไหม"
• "มีภัยคุกคามอะไร"
• "process ไหนกิน CPU"</div>
</div>
<div class="chat-input">
<input type="text" id="chatInput" placeholder="ถามเกี่ยวกับความปลอดภัย..." onkeypress="if(event.key==='Enter')sendChat()">
<button onclick="sendChat()">📤 ส่ง</button>
</div>
<div class="quick-btns">
<button onclick="askQ('ระบบปลอดภัยไหม?')">🛡️ สถานะ</button>
<button onclick="askQ('มีภัยคุกคามอะไร?')">🚨 Threats</button>
<button onclick="askQ('process กิน cpu?')">🔥 CPU</button>
<button onclick="askQ('วิเคราะห์การโจมตี')">⚔️ Attacks</button>
</div>
</div>

<!-- Terminal Panel -->
<div class="card" style="display:flex;flex-direction:column;height:100%;margin:0;background:#0d1117;">
<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
<h3 style="color:#0f0;margin:0;">💻 Terminal</h3>
<button onclick="clearTerminal()" style="background:#333;color:#fff;border:none;padding:5px 10px;border-radius:5px;cursor:pointer;">🗑️ Clear</button>
</div>
<div id="terminalOutput" style="flex:1;background:#000;border-radius:8px;padding:15px;font-family:'Courier New',monospace;font-size:13px;color:#0f0;overflow-y:auto;white-space:pre-wrap;min-height:300px;">
<span style="color:#888;">Welcome to Guardian Terminal</span>
<span style="color:#888;">พิมพ์คำสั่งด้านล่าง หรือให้ AI รันให้</span>
<span style="color:#0f0;">$</span> </div>
<div style="display:flex;gap:10px;margin-top:10px;">
<input type="text" id="terminalInput" placeholder="$ พิมพ์คำสั่ง..." style="flex:1;background:#1a1a2e;border:1px solid #333;color:#0f0;padding:12px;border-radius:5px;font-family:monospace;" onkeypress="if(event.key==='Enter')runTerminal()">
<button onclick="runTerminal()" style="background:#0f0;color:#000;border:none;padding:12px 20px;border-radius:5px;cursor:pointer;font-weight:bold;">▶ Run</button>
</div>
</div>
</div>
`;
}

// Tools page  
else if(page === 'tools'){
content = `
<div class="grid-2">
<div class="card">
<h3>🔐 Password Checker</h3>
<input type="text" class="input-field" id="pwCheck" placeholder="ใส่รหัสผ่านเพื่อตรวจสอบ..." oninput="checkPassword()">
<div id="pwResult"></div>
</div>
<div class="card">
<h3>🎲 Password Generator</h3>
<div class="btn-group">
<button class="btn" onclick="generatePw(12)">12 ตัว</button>
<button class="btn" onclick="generatePw(16)">16 ตัว</button>
<button class="btn" onclick="generatePw(24)">24 ตัว</button>
<button class="btn" onclick="generatePw(32)">32 ตัว</button>
</div>
<div id="genResult"></div>
</div>
</div>
<div class="card">
<h3>🔍 Port Scanner</h3>
<p style="color:#94a3b8;margin-bottom:15px">ตรวจสอบ Port ที่เปิดอยู่ในระบบ</p>
<div class="port-grid">
${sec.ports.open.map(p=>`<span class="port-badge ${[21,22,23,25,80,443,3306,5432,6379,8080,8888].includes(p)?'common':''} ${sec.ports.dangerous.includes(p)?'danger':''}">${p}</span>`).join('')}
</div>
</div>
`;
}

// Alerts page
else if(page === 'alerts'){
content = `
<div class="card">
<h3>🔔 Recent Alerts</h3>
${notifications.length === 0 ? '<div class="success-box">✅ ไม่มี alerts ล่าสุด</div>' : `
<div class="alert-list">
${notifications.map(n=>`<div class="alert-item alert-${n.level}"><span class="alert-time">${new Date(n.time).toLocaleString('th-TH')}</span><span class="alert-type">${n.type}</span><span>${n.message}</span></div>`).join('')}
</div>
`}
</div>
<div class="card">
<h3>⚙️ Alert Settings</h3>
<p style="color:#64748b;margin-bottom:15px">ตั้งค่า threshold สำหรับ alerts</p>
<form onsubmit="saveAlertSettings(event)">
<div class="setting-row"><label>CPU Alert (%)</label><input type="number" id="alertCpu" value="90" min="50" max="100"></div>
<div class="setting-row"><label>Memory Alert (%)</label><input type="number" id="alertMem" value="90" min="50" max="100"></div>
<div class="setting-row"><label>Disk Alert (%)</label><input type="number" id="alertDisk" value="90" min="50" max="100"></div>
<button type="submit" class="btn btn-primary">💾 Save Settings</button>
</form>
</div>
`;
}

// Audit Log page
else if(page === 'audit'){
content = `
<div class="card">
<h3>📜 Audit Log</h3>
<p style="color:#94a3b8;margin-bottom:15px">ประวัติการทำงานในระบบ</p>
<table class="data-table">
<tr><th>เวลา</th><th>User</th><th>Action</th><th>Details</th><th>IP</th></tr>
${auditLogs.length ? auditLogs.map(l=>`<tr><td>${new Date(l.time).toLocaleString('th-TH')}</td><td>${l.user}</td><td>${l.action}</td><td>${l.details}</td><td>${l.ip||'-'}</td></tr>`).join('') : '<tr><td colspan="5" style="text-align:center">ไม่มี logs</td></tr>'}
</table>
</div>
<div class="card">
<h3>📋 Action Logs</h3>
<table class="data-table">
<tr><th>เวลา</th><th>Action</th><th>Status</th><th>Detail</th></tr>
${actionLogs.length ? actionLogs.map(l=>`<tr><td>${l.time}</td><td>${l.action}</td><td><span class="badge ${l.status==='success'?'badge-green':'badge-red'}">${l.status}</span></td><td>${l.detail}</td></tr>`).join('') : '<tr><td colspan="4" style="text-align:center">ไม่มี logs</td></tr>'}
</table>
</div>
`;
}

// Users page
else if(page === 'users'){
const userList = Object.values(users);
content = `
<div class="card">
<h3>👥 User Management</h3>
<table class="data-table">
<tr><th>Username</th><th>Name</th><th>Role</th><th>Created</th><th>Last Login</th></tr>
${userList.map(u=>`<tr><td>${u.username}</td><td>${u.name||'-'}</td><td><span class="badge ${u.role==='admin'?'badge-purple':'badge-blue'}">${u.role}</span></td><td>${new Date(u.created).toLocaleDateString('th-TH')}</td><td>${u.lastLogin?new Date(u.lastLogin).toLocaleString('th-TH'):'-'}</td></tr>`).join('')}
</table>
</div>
<div class="card">
<h3>➕ Add User</h3>
<form onsubmit="addUser(event)">
<div class="form-row">
<input type="text" id="newUsername" placeholder="Username" required class="input-field">
<input type="password" id="newPassword" placeholder="Password" required class="input-field">
<select id="newRole" class="input-field"><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Admin</option></select>
<button type="submit" class="btn btn-primary">➕ Add</button>
</div>
</form>
</div>
`;
}

// Settings page
else if(page === 'settings'){
content = `
<div class="card">
<h3>👤 Profile</h3>
<p>Logged in as: <strong>${user.username}</strong> (${usersDB.get(user.username)?.role || 'user'})</p>
</div>
<div class="card">
<h3>🔑 Change Password</h3>
<form onsubmit="changePassword(event)">
<input type="password" id="oldPw" placeholder="รหัสผ่านเดิม" class="input-field" required>
<input type="password" id="newPw" placeholder="รหัสผ่านใหม่" class="input-field" required>
<input type="password" id="confirmPw" placeholder="ยืนยันรหัสผ่านใหม่" class="input-field" required>
<button type="submit" class="btn btn-primary">💾 Change Password</button>
</form>
</div>
<div class="card">
<h3>📊 System Info</h3>
<div class="info-grid">
<div><strong>Version:</strong> Enterprise v5.0</div>
<div><strong>Node.js:</strong> ${process.version}</div>
<div><strong>Hostname:</strong> ${sys.hostname}</div>
<div><strong>IP:</strong> ${sys.ip}</div>
<div><strong>AI Provider:</strong> ${aiInfo.name}</div>
<div><strong>Uptime:</strong> ${sys.uptime}</div>
</div>
</div>
`;
}

return `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>🛡️ Enterprise Security - ${sys.hostname}</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',Tahoma,sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh}
.layout{display:flex;min-height:100vh}
.sidebar{width:240px;background:#1e293b;border-right:1px solid #334155;position:fixed;height:100vh;overflow-y:auto}
.logo{padding:20px;text-align:center;border-bottom:1px solid #334155}
.logo h2{font-size:1.2rem;background:linear-gradient(135deg,#3b82f6,#10b981);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.logo .hostname{font-size:0.8rem;color:#64748b;margin-top:5px}
.logo .ai-badge{display:inline-block;background:${aiInfo.color};color:#fff;padding:3px 10px;border-radius:12px;font-size:0.7rem;margin-top:8px}
.user-info{padding:15px;border-bottom:1px solid #334155;display:flex;align-items:center;gap:10px}
.user-avatar{width:36px;height:36px;background:#3b82f6;border-radius:50%;display:flex;align-items:center;justify-content:center}
.user-name{font-size:0.9rem}
.user-role{font-size:0.75rem;color:#64748b}
nav{padding:10px 0}
.nav-item{display:flex;align-items:center;padding:12px 20px;color:#94a3b8;cursor:pointer;transition:all 0.2s;border-left:3px solid transparent;text-decoration:none}
.nav-item:hover{background:#0f172a;color:#fff}
.nav-item.active{background:linear-gradient(90deg,rgba(59,130,246,0.2),transparent);color:#3b82f6;border-left-color:#3b82f6}
.nav-item .icon{margin-right:12px;font-size:1.1rem}
.nav-section{padding:10px 20px 5px;font-size:0.7rem;color:#64748b;text-transform:uppercase;letter-spacing:1px}
.main{flex:1;margin-left:240px;padding:25px}
.header{display:flex;justify-content:space-between;align-items:center;margin-bottom:25px}
.header h1{font-size:1.4rem}
.header-actions{display:flex;gap:10px;align-items:center}
.btn-logout{background:#ef4444;color:#fff;border:none;padding:8px 16px;border-radius:6px;cursor:pointer;display:flex;align-items:center;gap:5px}

.stats-grid{display:grid;grid-template-columns:repeat(6,1fr);gap:15px;margin-bottom:25px}
@media(max-width:1400px){.stats-grid{grid-template-columns:repeat(3,1fr)}}
@media(max-width:900px){.stats-grid{grid-template-columns:repeat(2,1fr)}}
.stat-card{background:#1e293b;padding:20px;border-radius:12px;text-align:center;border:1px solid #334155}
.stat-icon{font-size:1.8rem;margin-bottom:8px}
.stat-value{font-size:1.6rem;font-weight:bold;color:#fff}
.stat-label{color:#94a3b8;font-size:0.85rem;margin-top:5px}
.mini-bar{height:4px;background:#334155;border-radius:2px;margin-top:10px;overflow:hidden}
.mini-bar div{height:100%;border-radius:2px;transition:width 0.3s}

.score-card{grid-row:span 2}
.score-ring{width:120px;height:120px;margin:0 auto;position:relative}
.score-ring svg{transform:rotate(-90deg)}
.score-text{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);font-size:2rem;font-weight:bold}
.score-label{text-align:center;margin-top:10px;font-size:0.9rem}

.grid-2{display:grid;grid-template-columns:repeat(2,1fr);gap:20px;margin-bottom:20px}
@media(max-width:900px){.grid-2{grid-template-columns:1fr}}

.card{background:#1e293b;border-radius:12px;padding:20px;border:1px solid #334155;margin-bottom:20px}
.card h3{margin-bottom:15px;font-size:1.1rem;color:#fff;display:flex;align-items:center;gap:8px}
.card.alert-card{border-color:#ef4444;background:linear-gradient(135deg,#1e293b,#2d1f2f)}

.data-table{width:100%;border-collapse:collapse}
.data-table th,.data-table td{padding:12px;text-align:left;border-bottom:1px solid #334155}
.data-table th{color:#94a3b8;font-weight:500;background:#0f172a;font-size:0.85rem}
.data-table tr:hover{background:rgba(59,130,246,0.1)}
.mini-table{width:100%;border-collapse:collapse;font-size:0.9rem}
.mini-table th,.mini-table td{padding:8px;text-align:left;border-bottom:1px solid #334155}
.mini-table th{color:#94a3b8}

.badge{padding:4px 10px;border-radius:12px;font-size:0.75rem;font-weight:600}
.badge-green{background:#10b98130;color:#10b981}
.badge-red{background:#ef444430;color:#ef4444}
.badge-yellow{background:#f59e0b30;color:#f59e0b}
.badge-orange{background:#f9731630;color:#f97316}
.badge-blue{background:#3b82f630;color:#3b82f6}
.badge-purple{background:#8b5cf630;color:#8b5cf6}

.btn{padding:10px 20px;border:none;border-radius:8px;cursor:pointer;font-size:0.9rem;transition:all 0.2s;font-weight:500}
.btn-primary{background:#3b82f6;color:#fff}
.btn-success{background:#10b981;color:#fff}
.btn-danger{background:#ef4444;color:#fff}
.btn-warning{background:#f59e0b;color:#000}
.btn:hover{transform:translateY(-2px);opacity:0.9}
.btn-sm{padding:5px 12px;font-size:0.8rem}
.btn-group{display:flex;flex-wrap:wrap;gap:10px}
.full-width{width:100%}

.sec-items{display:flex;flex-direction:column;gap:10px;margin-bottom:15px}
.sec-item{display:flex;justify-content:space-between;align-items:center;padding:10px;background:#0f172a;border-radius:8px}

.threat-list{display:flex;flex-direction:column;gap:10px;margin-bottom:15px}
.threat-item{padding:15px;border-radius:10px;display:flex;flex-wrap:wrap;align-items:center;gap:10px}
.threat-critical{background:#ef444420;border:1px solid #ef4444}
.threat-high{background:#f9731620;border:1px solid #f97316}
.threat-medium{background:#f59e0b20;border:1px solid #f59e0b}
.threat-level{padding:4px 10px;border-radius:4px;font-size:0.75rem;font-weight:bold;background:#00000050}
.threat-type{color:#94a3b8;font-size:0.85rem}
.threat-msg{flex:1;min-width:200px}
.threat-summary{display:flex;gap:20px}
.summary-item{display:flex;align-items:center;gap:10px}

.success-box{background:#10b98120;border:1px solid #10b981;padding:20px;border-radius:10px;text-align:center;color:#10b981}

.services-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:15px}
.service-card{background:#0f172a;padding:15px;border-radius:10px;border:1px solid #334155;text-align:center}
.service-card.running{border-color:#10b981}
.service-card.stopped{border-color:#ef4444;opacity:0.7}
.service-status{font-size:1.5rem;margin-bottom:5px}
.service-name{font-weight:600;margin-bottom:10px}
.service-actions{display:flex;gap:5px;justify-content:center;flex-wrap:wrap}

.port-grid{display:flex;flex-wrap:wrap;gap:8px}
.port-badge{padding:6px 12px;background:#334155;border-radius:6px;font-family:monospace;font-size:0.85rem}
.port-badge.common{background:#3b82f630;border:1px solid #3b82f6}
.port-badge.danger{background:#ef444430;border:1px solid #ef4444}

.ai-card{min-height:500px;display:flex;flex-direction:column}
.ai-badge{display:inline-block;padding:5px 12px;border-radius:20px;color:#fff;font-size:0.85rem;margin-bottom:15px;width:fit-content}
.chatbox{flex:1;background:#0f172a;border-radius:8px;padding:15px;overflow-y:auto;min-height:300px;max-height:400px}
.chat-msg{margin-bottom:12px;padding:12px 16px;border-radius:12px;max-width:85%;white-space:pre-wrap;line-height:1.5}
.chat-msg.user{background:#3b82f6;margin-left:auto}
.chat-msg.ai{background:#334155}
.chat-input{display:flex;gap:10px;margin-top:15px}
.chat-input input{flex:1;padding:12px;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#fff;font-size:1rem}
.chat-input button{padding:12px 24px;background:#3b82f6;color:#fff;border:none;border-radius:8px;cursor:pointer}
.quick-btns{display:flex;flex-wrap:wrap;gap:8px;margin-top:15px}
.quick-btns button{background:#334155;color:#e2e8f0;border:none;padding:8px 14px;border-radius:20px;cursor:pointer;font-size:0.85rem}

.input-field{width:100%;padding:12px;border:1px solid #334155;border-radius:8px;background:#0f172a;color:#fff;margin-bottom:10px;font-size:1rem}
.input-field:focus{outline:none;border-color:#3b82f6}

.info-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:10px}
.info-grid div{padding:10px;background:#0f172a;border-radius:6px}

.progress-bar{background:#334155;border-radius:10px;height:20px;position:relative;overflow:hidden}
.progress-fill{height:100%;border-radius:10px;transition:width 0.3s}
.progress-bar span{position:absolute;right:8px;top:50%;transform:translateY(-50%);font-size:0.75rem;color:#fff}

.alert-list{display:flex;flex-direction:column;gap:8px}
.alert-item{display:flex;align-items:center;gap:10px;padding:10px;background:#0f172a;border-radius:8px}
.alert-item.alert-warning{border-left:3px solid #f59e0b}
.alert-item.alert-critical{border-left:3px solid #ef4444}
.alert-time{color:#64748b;font-size:0.8rem;min-width:150px}
.alert-type{background:#334155;padding:2px 8px;border-radius:4px;font-size:0.75rem}

.setting-row{display:flex;align-items:center;gap:10px;margin-bottom:15px}
.setting-row label{min-width:150px;color:#94a3b8}
.setting-row input{width:100px;padding:8px;border:1px solid #334155;border-radius:6px;background:#0f172a;color:#fff}

.form-row{display:flex;gap:10px;flex-wrap:wrap}
.form-row .input-field{flex:1;min-width:120px;margin-bottom:0}

.ip-cell{font-family:monospace}

#toast{position:fixed;bottom:20px;right:20px;padding:15px 25px;border-radius:10px;color:#fff;display:none;z-index:9999;animation:slideIn 0.3s}
@keyframes slideIn{from{transform:translateX(100%)}to{transform:translateX(0)}}
</style>
</head>
<body>
<div class="layout">
<aside class="sidebar">
<div class="logo">
<h2>🛡️ Enterprise Security</h2>
<div class="hostname">${sys.hostname}</div>
<div class="ai-badge">${aiInfo.icon} ${aiInfo.name}</div>
</div>
<div class="user-info">
<div class="user-avatar">👤</div>
<div><div class="user-name">${user.username}</div><div class="user-role">${usersDB.get(user.username)?.role || 'user'}</div></div>
</div>
<nav>
<div class="nav-section">Monitoring</div>
${menu.slice(0,4).map(m=>`<a href="/?page=${m.id}" class="nav-item ${page===m.id?'active':''}"><span class="icon">${m.icon}</span>${m.label}</a>`).join('')}
<div class="nav-section">Security</div>
${menu.slice(4,8).map(m=>`<a href="/?page=${m.id}" class="nav-item ${page===m.id?'active':''}"><span class="icon">${m.icon}</span>${m.label}</a>`).join('')}
<div class="nav-section">Tools</div>
${menu.slice(8,11).map(m=>`<a href="/?page=${m.id}" class="nav-item ${page===m.id?'active':''}"><span class="icon">${m.icon}</span>${m.label}</a>`).join('')}
<div class="nav-section">Admin</div>
${menu.slice(11).map(m=>`<a href="/?page=${m.id}" class="nav-item ${page===m.id?'active':''}"><span class="icon">${m.icon}</span>${m.label}</a>`).join('')}
</nav>
</aside>
<main class="main">
<div class="header">
<h1>${menu.find(m=>m.id===page)?.icon||'📊'} ${menu.find(m=>m.id===page)?.label||'Dashboard'}</h1>
<div class="header-actions">
<button class="btn" onclick="location.reload()">🔄 Refresh</button>
<button class="btn-logout" onclick="logout()">🚪 Logout</button>
</div>
</div>
${content}
</main>
</div>
<div id="toast"></div>
<script>
function showToast(msg,type='success'){const t=document.getElementById('toast');t.textContent=msg;t.style.background=type==='success'?'#10b981':type==='error'?'#ef4444':'#f59e0b';t.style.display='block';setTimeout(()=>t.style.display='none',3000)}
async function doAction(action,param=''){showToast('กำลังดำเนินการ...','info');try{const r=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,param})});const d=await r.json();showToast(d.message,d.success?'success':'error');if(d.success)setTimeout(()=>location.reload(),1500)}catch(e){showToast('เกิดข้อผิดพลาด','error')}}
async function sendChat(){const input=document.getElementById('chatInput'),msg=input.value.trim();if(!msg)return;const box=document.getElementById('chatbox');box.innerHTML+='<div class="chat-msg user">'+msg+'</div>';input.value='';box.innerHTML+='<div class="chat-msg ai" id="typing">⏳ กำลังคิด...</div>';box.scrollTop=box.scrollHeight;try{const r=await fetch('/api/chat',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:msg})});const d=await r.json();document.getElementById('typing').outerHTML='<div class="chat-msg ai">'+(d.reply||'').replace(/\n/g,'<br>')+'</div>';box.scrollTop=box.scrollHeight;if(d.autoRun&&d.commands&&d.commands.length>0){addTerminalLine('🤖 AI รันคำสั่ง...','#ff0');for(const cmd of d.commands){addTerminalLine('$ '+cmd,'#888');try{const tr=await fetch('/api/terminal',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command:cmd})});const td=await tr.json();addTerminalLine(td.success?td.output:(td.output||td.error),td.success?'#0f0':'#f55');}catch(te){addTerminalLine('Error: '+te.message,'#f55');}await new Promise(r=>setTimeout(r,500));}addTerminalLine('✅ เสร็จ','#0f0');}}catch(e){document.getElementById('typing').outerHTML='<div class="chat-msg ai">❌ Error</div>';}}
function addTerminalLine(t,c){const o=document.getElementById('terminalOutput');if(o){o.innerHTML+='<div style="color:'+c+'">'+t+'</div>';o.scrollTop=o.scrollHeight;}}
async function runTerminal(){const i=document.getElementById('terminalInput');const c=i.value.trim();if(!c)return;addTerminalLine('$ '+c,'#888');i.value='';try{const r=await fetch('/api/terminal',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command:c})});const d=await r.json();addTerminalLine(d.success?d.output:(d.output||d.error),d.success?'#0f0':'#f55');}catch(e){addTerminalLine('Error: '+e.message,'#f55');}}
function clearTerminal(){const o=document.getElementById('terminalOutput');if(o)o.innerHTML='<span style="color:#888">Terminal cleared</span>';}
function addTerminalLine(t,c){const o=document.getElementById('terminalOutput');if(o){o.innerHTML+='<div style="color:'+c+'">'+t+'</div>';o.scrollTop=o.scrollHeight;}}
async function runTerminal(){const i=document.getElementById('terminalInput');const c=i.value.trim();if(!c)return;addTerminalLine('$ '+c,'#888');i.value='';try{const r=await fetch('/api/terminal',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({command:c})});const d=await r.json();addTerminalLine(d.success?d.output:(d.output||d.error),d.success?'#0f0':'#f55');}catch(e){addTerminalLine('Error: '+e.message,'#f55');}}
function clearTerminal(){const o=document.getElementById('terminalOutput');if(o)o.innerHTML='<span style="color:#888">Terminal cleared</span>';}
function askQ(q){document.getElementById('chatInput').value=q;sendChat()}
async function checkPassword(){const pw=document.getElementById('pwCheck').value;if(!pw){document.getElementById('pwResult').innerHTML='';return}const r=await fetch('/api/checkpw',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});const d=await r.json();document.getElementById('pwResult').innerHTML='<div style="background:#0f172a;padding:15px;border-radius:8px;margin-top:10px"><div style="font-size:1.3rem;color:'+d.level.color+'">'+d.level.text+' ('+d.score+'/100)</div>'+(d.tips.length?'<div style="margin-top:10px;color:#94a3b8">'+d.tips.join('<br>')+'</div>':'')+'</div>'}
async function generatePw(len){const r=await fetch('/api/genpw?len='+len);const d=await r.json();const pw=d.password;document.getElementById('genResult').innerHTML='<div style="background:#0f172a;padding:15px;border-radius:8px;margin-top:10px"><code id="genPwCode" style="font-size:1.1rem;color:#10b981;word-break:break-all">'+pw+'</code><button class="btn btn-primary" style="margin-top:10px;width:100%" onclick="copyGenPw()">📋 Copy</button></div>';window.lastGenPw=pw}
async function logout(){await fetch('/api/logout',{method:'POST'});location.href='/login'}
function copyGenPw(){if(window.lastGenPw){navigator.clipboard.writeText(window.lastGenPw);showToast("📋 คัดลอกแล้ว!")}}
async function addUser(e){e.preventDefault();const username=document.getElementById('newUsername').value;const password=document.getElementById('newPassword').value;const role=document.getElementById('newRole').value;const r=await fetch('/api/users',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username,password,role})});const d=await r.json();showToast(d.message,d.success?'success':'error');if(d.success)location.reload()}
function saveAlertSettings(e){e.preventDefault();showToast('บันทึก settings เรียบร้อย','success')}
async function changePassword(e){e.preventDefault();const oldPw=document.getElementById('oldPw').value;const newPw=document.getElementById('newPw').value;const confirmPw=document.getElementById('confirmPw').value;if(newPw!==confirmPw){showToast('รหัสผ่านไม่ตรงกัน','error');return}const r=await fetch('/api/change-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({oldPassword:oldPw,newPassword:newPw})});const d=await r.json();showToast(d.message,d.success?'success':'error')}
</script>
</body>
</html>`;
}

// ==================== HTTP SERVER ====================
const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    const cookies = {};
    (req.headers.cookie || '').split(';').forEach(c => { const [k, v] = c.trim().split('='); if (k) cookies[k] = v; });
    
    const session = validateSession(cookies.session);
    const clientIP = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '';
    
    // Favicon
    if (url.pathname === '/favicon.svg' || url.pathname === '/favicon.ico') {
        res.writeHead(200, { 'Content-Type': 'image/svg+xml' });
        return res.end(FAVICON);
    }
    
    // Login page
    if (url.pathname === '/login') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        return res.end(getLoginHTML());
    }
    
    // API: Login
    if (url.pathname === '/api/login' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const { username, password } = JSON.parse(body);
                const user = usersDB.get(username);
                const hash = crypto.createHash('sha256').update(password || '').digest('hex');
                
                if (user && user.password === hash) {
                    const token = createSession(username);
                    user.lastLogin = new Date().toISOString();
                    usersDB.set(username, user);
                    addAudit(username, 'login', 'Login successful', clientIP);
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': `session=${token}; Path=/; HttpOnly; Max-Age=28800` });
                    res.end(JSON.stringify({ success: true }));
                } else {
                    addAudit(username || 'unknown', 'login_failed', 'Invalid credentials', clientIP);
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, message: '❌ Username หรือ Password ไม่ถูกต้อง' }));
                }
            } catch (e) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, message: 'Invalid request' }));
            }
        });
        return;
    }
    
    // API: Logout
    if (url.pathname === '/api/logout' && req.method === 'POST') {
        if (session) {
            addAudit(session.username, 'logout', 'User logged out', clientIP);
            const sessions = sessionsDB.all();
            delete sessions[cookies.session];
            sessionsDB.save();
        }
        res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'session=; Path=/; HttpOnly; Max-Age=0' });
        return res.end(JSON.stringify({ success: true }));
    }
    
    // Require authentication for all other routes
    if (!session) {
        if (url.pathname.startsWith('/api/')) {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            return res.end(JSON.stringify({ error: 'Unauthorized' }));
        }
        res.writeHead(302, { 'Location': '/login' });
        return res.end();
    }
    
    // API: Chat
    if (url.pathname === '/api/chat' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            try {
                const { message } = JSON.parse(body);
                addAudit(session.username, 'ai_chat', message.substring(0, 50), clientIP);
                const reply = await ai.chat(message);
                
                // Extract commands from AI response (```bash ... ``` blocks)
                const commands = [];
                const codeBlockRegex = /```(?:bash|sh)?\n([\s\S]*?)```/g;
                let match;
                while ((match = codeBlockRegex.exec(reply)) !== null) {
                    const block = match[1].trim();
                    block.split('\n').forEach(line => {
                        const cmd = line.trim();
                        if (cmd && !cmd.startsWith('#') && !['nano','vim','vi','exit'].some(e => cmd.startsWith(e))) {
                            commands.push(cmd);
                        }
                    });
                }
                
                // Check if user wants auto-run
                const wantRun = /รัน|run|execute|ติดตั้ง|install|ทำ|ช่วย|ลอง|เช็ค|check|ดู|show|แสดง/i.test(message);
                
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ 
                    reply,
                    commands: commands.slice(0, 10),
                    autoRun: wantRun && commands.length > 0
                }));
            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: e.message }));
            }
        });
        return;
    }
    
    // API: Action
    if (url.pathname === '/api/action' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            try {
                const { action, param } = JSON.parse(body);
                addAudit(session.username, 'action', `${action} ${param || ''}`, clientIP);
                const fn = actions[action];
                const result = fn ? await fn(param) : { success: false, message: '❌ Unknown action' };
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify(result));
            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, message: e.message }));
            }
        });
        return;
    }
    
    // API: Check Password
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
    
    // API: Generate Password
    // API: Terminal execution
    if (url.pathname === '/api/terminal' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => body += chunk);
        req.on('end', () => {
            try {
                const { command } = JSON.parse(body);
                if (!command) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    return res.end(JSON.stringify({ success: false, error: 'No command' }));
                }
                
                // Security: Block dangerous commands
                const dangerous = ['rm -rf /', 'mkfs', ':(){:|:&};:', 'dd if=/dev/zero', '> /dev/sda'];
                if (dangerous.some(d => command.includes(d))) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    return res.end(JSON.stringify({ success: false, output: '⛔ Command blocked for security' }));
                }
                
                const { execSync } = require('child_process');
                try {
                    const output = execSync(command, { encoding: 'utf8', timeout: 30000, maxBuffer: 5*1024*1024 });
                    log('Terminal: ' + command, 'info');
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: true, output: output || '(no output)' }));
                } catch(e) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, output: e.stderr || e.message }));
                }
            } catch(e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: e.message }));
            }
        });
        return;
    }
    
    // API: Terminal execution
    if (url.pathname === '/api/terminal' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => body += chunk);
        req.on('end', () => {
            try {
                const { command } = JSON.parse(body);
                if (!command) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    return res.end(JSON.stringify({ success: false, error: 'No command' }));
                }
                
                // Security: Block dangerous commands
                const dangerous = ['rm -rf /', 'mkfs', ':(){:|:&};:', 'dd if=/dev/zero', '> /dev/sda'];
                if (dangerous.some(d => command.includes(d))) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    return res.end(JSON.stringify({ success: false, output: '⛔ Command blocked for security' }));
                }
                
                const { execSync } = require('child_process');
                try {
                    const output = execSync(command, { encoding: 'utf8', timeout: 30000, maxBuffer: 5*1024*1024 });
                    log('Terminal: ' + command, 'info');
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: true, output: output || '(no output)' }));
                } catch(e) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ success: false, output: e.stderr || e.message }));
                }
            } catch(e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, error: e.message }));
            }
        });
        return;
    }
    
    if (url.pathname === '/api/genpw') {
        const len = parseInt(url.searchParams.get('len')) || 16;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ password: genPw(len) }));
    }
    
    // API: Status (for AJAX refresh)
    if (url.pathname === '/api/status') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({
            system: getSystemInfo(),
            security: getSecurityStatus(),
            score: calcScore(getSecurityStatus()),
            threats: getThreatAnalysis(),
            ai: ai.getInfo()
        }));
    }
    
    // API: Real-time data
    if (url.pathname === '/api/realtime') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify(realtimeData));
    }
    
    // API: Add User
    if (url.pathname === '/api/users' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const { username, password, role } = JSON.parse(body);
                const currentUser = usersDB.get(session.username);
                if (currentUser?.role !== 'admin') {
                    res.writeHead(403, { 'Content-Type': 'application/json' });
                    return res.end(JSON.stringify({ success: false, message: '❌ ไม่มีสิทธิ์' }));
                }
                if (usersDB.get(username)) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    return res.end(JSON.stringify({ success: false, message: '❌ Username นี้มีอยู่แล้ว' }));
                }
                usersDB.set(username, {
                    username,
                    password: crypto.createHash('sha256').update(password).digest('hex'),
                    role: role || 'viewer',
                    name: '',
                    email: '',
                    created: new Date().toISOString(),
                    lastLogin: null
                });
                addAudit(session.username, 'add_user', `Added user: ${username}`, clientIP);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, message: '✅ เพิ่ม User สำเร็จ' }));
            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, message: e.message }));
            }
        });
        return;
    }
    
    // API: Change Password
    if (url.pathname === '/api/change-password' && req.method === 'POST') {
        let body = '';
        req.on('data', c => body += c);
        req.on('end', () => {
            try {
                const { oldPassword, newPassword } = JSON.parse(body);
                const user = usersDB.get(session.username);
                const oldHash = crypto.createHash('sha256').update(oldPassword).digest('hex');
                if (user.password !== oldHash) {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    return res.end(JSON.stringify({ success: false, message: '❌ รหัสผ่านเดิมไม่ถูกต้อง' }));
                }
                user.password = crypto.createHash('sha256').update(newPassword).digest('hex');
                usersDB.set(session.username, user);
                addAudit(session.username, 'change_password', 'Password changed', clientIP);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: true, message: '✅ เปลี่ยนรหัสผ่านสำเร็จ' }));
            } catch (e) {
                res.writeHead(500, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ success: false, message: e.message }));
            }
        });
        return;
    }
    
    // SSE: Real-time updates
    if (url.pathname === '/api/sse') {
        res.writeHead(200, {
            'Content-Type': 'text/event-stream',
            'Cache-Control': 'no-cache',
            'Connection': 'keep-alive'
        });
        sseClients.add(res);
        req.on('close', () => sseClients.delete(res));
        
        // Send initial data
        res.write(`data: ${JSON.stringify({ type: 'connected' })}\n\n`);
        return;
    }
    
    // Main Dashboard
    const page = url.searchParams.get('page') || 'overview';
    addAudit(session.username, 'view_page', page, clientIP);
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(getDashboardHTML(page, session));
});

// Broadcast to SSE clients
setInterval(() => {
    const data = JSON.stringify({
        type: 'update',
        system: getSystemInfo(),
        threats: getThreatAnalysis().length
    });
    sseClients.forEach(client => {
        try { client.write(`data: ${data}\n\n`); } catch {}
    });
}, 10000);


// Start server
async function start() {
    await ai.init();
    server.listen(PORT, () => {
        console.log('');
        console.log('╔════════════════════════════════════════════════════════════════╗');
        console.log('║  🛡️  Enterprise Security Dashboard v5.0                       ║');
        console.log('╠════════════════════════════════════════════════════════════════╣');
        console.log(`║  🌐 URL: http://localhost:${PORT}                              ║`);
        console.log(`║  🤖 AI: ${ai.getInfo().name.padEnd(49)}║`);
        console.log('║  👤 Login: admin / admin123                                    ║');
        console.log('╠════════════════════════════════════════════════════════════════╣');
        console.log('║  ✅ ระบบพร้อมใช้งาน - Enterprise Security                     ║');
        console.log('╚════════════════════════════════════════════════════════════════╝');
        console.log('');
    });
}

start().catch(console.error);
