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
let actionLogs = [];

function addLog(action, status, detail) {
    actionLogs.unshift({ time: new Date().toLocaleString('th-TH'), action, status, detail });
    if (actionLogs.length > 50) actionLogs.pop();
}

// ==================== SYSTEM INFO ====================
function getSystemInfo() {
    const info = {};
    try { info.hostname = execSync('hostname', { encoding: 'utf-8' }).trim(); } catch (e) { info.hostname = 'unknown'; }
    try { info.os = execSync('lsb_release -d 2>/dev/null | cut -f2 || cat /etc/os-release | grep PRETTY_NAME | cut -d= -f2', { encoding: 'utf-8' }).trim().replace(/"/g, ''); } catch (e) { info.os = 'Linux'; }
    try { info.kernel = execSync('uname -r', { encoding: 'utf-8' }).trim(); } catch (e) {}
    try { info.uptime = execSync('uptime -p', { encoding: 'utf-8' }).trim(); } catch (e) {}
    try { const mem = execSync('free -m | grep Mem', { encoding: 'utf-8' }); const parts = mem.split(/\s+/); info.memTotal = parseInt(parts[1]); info.memUsed = parseInt(parts[2]); info.memPercent = Math.round(info.memUsed/info.memTotal*100); } catch (e) {}
    try { const disk = execSync('df -h / | tail -1', { encoding: 'utf-8' }); const parts = disk.split(/\s+/); info.diskTotal = parts[1]; info.diskUsed = parts[2]; info.diskPercent = parts[4]; } catch (e) {}
    try { info.ip = execSync("hostname -I | awk '{print $1}'", { encoding: 'utf-8' }).trim(); } catch (e) {}
    try { info.cpuModel = execSync("cat /proc/cpuinfo | grep 'model name' | head -1 | cut -d: -f2", { encoding: 'utf-8' }).trim(); } catch (e) {}
    try { info.cpuCores = parseInt(execSync("nproc", { encoding: 'utf-8' }).trim()); } catch (e) {}
    try { const load = execSync("cat /proc/loadavg", { encoding: 'utf-8' }).split(' '); info.loadAvg = [parseFloat(load[0]), parseFloat(load[1]), parseFloat(load[2])]; } catch (e) {}
    return info;
}

// ==================== TOP PROCESSES ====================
function getTopProcesses(sortBy = 'cpu', limit = 10) {
    try {
        const cmd = sortBy === 'mem' 
            ? `ps aux --sort=-%mem | head -${limit + 1} | tail -${limit}`
            : `ps aux --sort=-%cpu | head -${limit + 1} | tail -${limit}`;
        const output = execSync(cmd, { encoding: 'utf-8' });
        return output.split('\n').filter(l => l.trim()).map(line => {
            const parts = line.trim().split(/\s+/);
            return {
                user: parts[0],
                pid: parseInt(parts[1]),
                cpu: parseFloat(parts[2]),
                mem: parseFloat(parts[3]),
                vsz: parts[4],
                rss: parts[5],
                stat: parts[7],
                time: parts[9],
                cmd: parts.slice(10).join(' ').substring(0, 50)
            };
        });
    } catch (e) { return []; }
}

// ==================== DISK USAGE ====================
function getDiskUsage() {
    try {
        const output = execSync('df -h --output=source,fstype,size,used,avail,pcent,target | tail -n +2', { encoding: 'utf-8' });
        return output.split('\n').filter(l => l.trim() && !l.includes('tmpfs') && !l.includes('udev')).map(line => {
            const parts = line.trim().split(/\s+/);
            return {
                device: parts[0],
                type: parts[1],
                size: parts[2],
                used: parts[3],
                avail: parts[4],
                percent: parseInt(parts[5]) || 0,
                mount: parts[6]
            };
        });
    } catch (e) { return []; }
}

// ==================== LARGE FILES ====================
function getLargeFiles(path = '/', limit = 10) {
    try {
        const output = execSync(`find ${path} -type f -size +100M 2>/dev/null | head -${limit} | xargs -I {} du -h {} 2>/dev/null | sort -rh`, { encoding: 'utf-8', timeout: 10000 });
        return output.split('\n').filter(l => l.trim()).map(line => {
            const parts = line.trim().split(/\t/);
            return { size: parts[0], path: parts[1] };
        });
    } catch (e) { return []; }
}

// ==================== NETWORK CONNECTIONS ====================
function getNetworkConnections() {
    try {
        const output = execSync('ss -tunapl 2>/dev/null | tail -n +2 | head -30', { encoding: 'utf-8' });
        return output.split('\n').filter(l => l.trim()).map(line => {
            const parts = line.trim().split(/\s+/);
            return {
                proto: parts[0],
                state: parts[1],
                recvQ: parts[2],
                sendQ: parts[3],
                local: parts[4],
                peer: parts[5],
                process: parts[6] || ''
            };
        });
    } catch (e) { return []; }
}

// ==================== NETWORK BANDWIDTH ====================
function getNetworkStats() {
    try {
        const iface = execSync("ip route | grep default | awk '{print $5}'", { encoding: 'utf-8' }).trim();
        const rx1 = parseInt(fs.readFileSync(`/sys/class/net/${iface}/statistics/rx_bytes`, 'utf-8'));
        const tx1 = parseInt(fs.readFileSync(`/sys/class/net/${iface}/statistics/tx_bytes`, 'utf-8'));
        return { interface: iface, rxBytes: rx1, txBytes: tx1, rxMB: (rx1/1024/1024).toFixed(2), txMB: (tx1/1024/1024).toFixed(2) };
    } catch (e) { return null; }
}

// ==================== SERVICES STATUS ====================
function getServicesStatus() {
    const services = ['nginx', 'apache2', 'mysql', 'postgresql', 'redis', 'docker', 'ssh', 'fail2ban', 'ufw'];
    return services.map(s => {
        try {
            const status = execSync(`systemctl is-active ${s} 2>/dev/null`, { encoding: 'utf-8' }).trim();
            return { name: s, status: status === 'active' ? 'running' : status };
        } catch (e) { return { name: s, status: 'not installed' }; }
    });
}

// ==================== RECENT LOGINS ====================
function getRecentLogins() {
    try {
        const output = execSync('last -n 10 -a 2>/dev/null | head -10', { encoding: 'utf-8' });
        return output.split('\n').filter(l => l.trim() && !l.includes('wtmp')).map(line => {
            const parts = line.split(/\s+/);
            return { user: parts[0], terminal: parts[1], time: parts.slice(2, 6).join(' '), host: parts[parts.length - 1] };
        });
    } catch (e) { return []; }
}

function getRecentLogs() {
    const logs = {};
    try { logs.authFailed = execSync('grep "Failed password" /var/log/auth.log 2>/dev/null | tail -20 || echo ""', { encoding: 'utf-8' }); } catch (e) {}
    try { logs.sshConnections = execSync('who 2>/dev/null || echo ""', { encoding: 'utf-8' }); } catch (e) {}
    return logs;
}

function getNetworkInfo() {
    const net = {};
    try { net.listeningPorts = execSync('netstat -tuln 2>/dev/null | grep LISTEN || ss -tuln | grep LISTEN', { encoding: 'utf-8' }); } catch (e) {}
    try { net.established = execSync('netstat -tun 2>/dev/null | grep ESTABLISHED | head -10 || ss -tun | grep ESTAB | head -10', { encoding: 'utf-8' }); } catch (e) {}
    try { net.ufwStatus = execSync('ufw status verbose 2>/dev/null || echo "UFW not installed"', { encoding: 'utf-8' }); } catch (e) {}
    return net;
}

function getSecurityStatus() {
    const s = { firewall: { on: false, detail: '' }, fail2ban: { on: false, installed: false, detail: '' }, updates: { count: 0 }, ports: { dangerous: [], safe: true }, processes: { suspicious: [], safe: true } };
    try { const u = execSync('ufw status 2>/dev/null', { encoding: 'utf-8' }); s.firewall.on = u.includes('Status: active'); s.firewall.detail = s.firewall.on ? 'ทำงานอยู่' : 'ไม่ได้เปิด'; } catch (e) { s.firewall.detail = 'ไม่ได้ติดตั้ง'; }
    try { execSync('which fail2ban-client 2>/dev/null'); s.fail2ban.installed = true; const f = execSync('systemctl is-active fail2ban 2>/dev/null', { encoding: 'utf-8' }); s.fail2ban.on = f.trim() === 'active'; s.fail2ban.detail = s.fail2ban.on ? 'ทำงานอยู่' : 'หยุดอยู่'; } catch (e) { s.fail2ban.detail = 'ไม่ได้ติดตั้ง'; }
    try { const u = execSync('apt list --upgradable 2>/dev/null | wc -l', { encoding: 'utf-8' }); s.updates.count = Math.max(0, parseInt(u.trim()) - 1); } catch (e) {}
    const dp = [23, 135, 139, 445, 3389];
    try { const n = execSync('netstat -tuln 2>/dev/null || ss -tuln', { encoding: 'utf-8' }); dp.forEach(p => { if (n.includes(':' + p + ' ')) { s.ports.dangerous.push(p); s.ports.safe = false; } }); } catch (e) {}
    const mal = ['xmrig', 'cryptominer', 'minerd', 'kinsing'];
    try { const ps = execSync('ps aux 2>/dev/null', { encoding: 'utf-8' }).toLowerCase(); mal.forEach(m => { if (ps.includes(m) && !PROTECTED_PROCESSES.some(pp => m.includes(pp))) { s.processes.suspicious.push(m); s.processes.safe = false; } }); } catch (e) {}
    return s;
}

// ==================== AI ENGINE ====================
class AIEngine {
    constructor() { this.mode = process.env.AI_MODE || 'auto'; this.activeProvider = null; }
    async init() {
        if (this.mode !== 'auto') { this.activeProvider = this.mode; return; }
        try { const res = await this.httpReq('http://localhost:11434/api/tags', 'GET'); if (res && res.models) { this.activeProvider = 'ollama'; console.log('🧠 AI: Ollama'); return; } } catch (e) {}
        if (process.env.ANTHROPIC_API_KEY) { this.activeProvider = 'claude'; console.log('🧠 AI: Claude'); return; }
        if (process.env.OPENAI_API_KEY) { this.activeProvider = 'openai'; console.log('🧠 AI: OpenAI'); return; }
        this.activeProvider = 'rules'; console.log('🧠 AI: Smart Rules');
    }
    httpReq(url, method, data = null, headers = {}) {
        return new Promise((resolve, reject) => {
            const urlObj = new URL(url); const lib = urlObj.protocol === 'https:' ? https : http;
            const opts = { hostname: urlObj.hostname, port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80), path: urlObj.pathname, method, headers: { 'Content-Type': 'application/json', ...headers } };
            const req = lib.request(opts, res => { let b = ''; res.on('data', c => b += c); res.on('end', () => { try { resolve(JSON.parse(b)); } catch { resolve(b); } }); });
            req.on('error', reject); req.setTimeout(60000, () => { req.destroy(); reject(new Error('Timeout')); });
            if (data) req.write(JSON.stringify(data)); req.end();
        });
    }
    async smartChat(userMessage) {
        const sysInfo = getSystemInfo(); const status = getSecurityStatus(); const logs = getRecentLogs(); const network = getNetworkInfo();
        const topCpu = getTopProcesses('cpu', 5); const topMem = getTopProcesses('mem', 5);
        const systemContext = `คุณเป็น Security AI สำหรับเครื่อง Linux นี้โดยเฉพาะ ตอบภาษาไทย สั้นกระชับ ใช้ emoji

📊 ข้อมูลเครื่องนี้:
- Hostname: ${sysInfo.hostname}
- OS: ${sysInfo.os}
- IP: ${sysInfo.ip}
- CPU: ${sysInfo.cpuCores} cores, Load: ${sysInfo.loadAvg?.join(', ') || 'N/A'}
- RAM: ${sysInfo.memUsed}MB/${sysInfo.memTotal}MB (${sysInfo.memPercent}%)
- Disk: ${sysInfo.diskUsed}/${sysInfo.diskTotal} (${sysInfo.diskPercent})
- Uptime: ${sysInfo.uptime}

🔥 Top CPU Processes:
${topCpu.map(p => `${p.cmd}: ${p.cpu}%`).join('\n')}

💾 Top Memory Processes:
${topMem.map(p => `${p.cmd}: ${p.mem}%`).join('\n')}

🛡️ สถานะความปลอดภัย:
- Firewall: ${status.firewall.on ? '✅ เปิด' : '❌ ปิด'}
- Fail2Ban: ${status.fail2ban.on ? '✅ เปิด' : status.fail2ban.installed ? '⚠️ ปิดอยู่' : '❌ ไม่ได้ติดตั้ง'}
- Updates รอ: ${status.updates.count} รายการ
- Port อันตราย: ${status.ports.safe ? '✅ ปลอดภัย' : '❌ เปิดอยู่: ' + status.ports.dangerous.join(',')}
- Malware: ${status.processes.safe ? '✅ ไม่พบ' : '❌ พบ: ' + status.processes.suspicious.join(',')}

ตอบจากข้อมูลจริงของระบบนี้`;
        const fullPrompt = systemContext + '\n\nคำถาม: ' + userMessage;
        try {
            if (this.activeProvider === 'ollama') return await this.chatOllama(fullPrompt);
            if (this.activeProvider === 'claude') return await this.chatClaude(userMessage, systemContext);
            if (this.activeProvider === 'openai') return await this.chatOpenAI(userMessage, systemContext);
            return this.smartRuleResponse(userMessage, status, sysInfo, logs, topCpu, topMem);
        } catch (e) { console.error('AI Error:', e.message); return this.smartRuleResponse(userMessage, status, sysInfo, logs, topCpu, topMem); }
    }
    async chatOllama(prompt) { const res = await this.httpReq('http://localhost:11434/api/generate', 'POST', { model: process.env.OLLAMA_MODEL || 'llama3.2:3b', prompt, stream: false }); return res.response || 'ไม่สามารถวิเคราะห์ได้'; }
    async chatClaude(msg, sys) { const res = await this.httpReq('https://api.anthropic.com/v1/messages', 'POST', { model: 'claude-3-haiku-20240307', max_tokens: 1024, system: sys, messages: [{ role: 'user', content: msg }] }, { 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' }); return res.content?.[0]?.text || 'ไม่สามารถวิเคราะห์ได้'; }
    async chatOpenAI(msg, sys) { const res = await this.httpReq('https://api.openai.com/v1/chat/completions', 'POST', { model: 'gpt-4o-mini', messages: [{ role: 'system', content: sys }, { role: 'user', content: msg }], max_tokens: 1024 }, { 'Authorization': 'Bearer ' + process.env.OPENAI_API_KEY }); return res.choices?.[0]?.message?.content || 'ไม่สามารถวิเคราะห์ได้'; }
    smartRuleResponse(q, status, sysInfo, logs, topCpu, topMem) {
        const lower = q.toLowerCase();
        if (lower.includes('process') || lower.includes('cpu') || lower.includes('กิน')) {
            return '🔥 Top CPU:\n' + topCpu.slice(0,5).map((p,i) => `${i+1}. ${p.cmd} (${p.cpu}% CPU, ${p.mem}% RAM) PID:${p.pid}`).join('\n') +
                   '\n\n💾 Top RAM:\n' + topMem.slice(0,5).map((p,i) => `${i+1}. ${p.cmd} (${p.mem}% RAM, ${p.cpu}% CPU) PID:${p.pid}`).join('\n');
        }
        if (lower.includes('disk') || lower.includes('พื้นที่') || lower.includes('storage')) {
            const disks = getDiskUsage();
            return '💿 Disk Usage:\n' + disks.map(d => `${d.mount}: ${d.used}/${d.size} (${d.percent}%)`).join('\n');
        }
        if (lower.includes('ปลอดภัย') || lower.includes('สถานะ') || lower.includes('ระบบ')) {
            let score = 100; const issues = [];
            if (!status.firewall.on) { score -= 25; issues.push('❌ Firewall ปิดอยู่'); }
            if (!status.fail2ban.on) { score -= 15; issues.push('❌ Fail2Ban ปิดอยู่'); }
            if (!status.ports.safe) { score -= 20; issues.push('❌ Port อันตรายเปิด: ' + status.ports.dangerous.join(',')); }
            if (!status.processes.safe) { score -= 25; issues.push('❌ พบ Malware'); }
            if (sysInfo.memPercent > 90) { score -= 10; issues.push('⚠️ RAM ใช้มากกว่า 90%'); }
            if (score >= 80) return '✅ ระบบ ' + sysInfo.hostname + ' ปลอดภัยดี! (' + score + '/100)\n\n📊 Resources:\n- CPU Load: ' + (sysInfo.loadAvg?.[0] || 'N/A') + '\n- RAM: ' + sysInfo.memPercent + '%\n- Disk: ' + sysInfo.diskPercent;
            return '⚠️ ระบบ ' + sysInfo.hostname + ' มีความเสี่ยง! (' + score + '/100)\n\nปัญหา:\n' + issues.join('\n');
        }
        if (lower.includes('โจมตี') || lower.includes('hack') || lower.includes('brute')) {
            const failedLines = (logs.authFailed || '').split('\n').filter(l => l.trim());
            if (failedLines.length === 0) return '✅ ไม่พบความพยายามโจมตีล่าสุด';
            const ips = {}; failedLines.forEach(line => { const match = line.match(/from\s+(\d+\.\d+\.\d+\.\d+)/); if (match) ips[match[1]] = (ips[match[1]] || 0) + 1; });
            const topAttackers = Object.entries(ips).sort((a, b) => b[1] - a[1]).slice(0, 5);
            return '🚨 พบการ Brute Force!\n\nIP โจมตี:\n' + topAttackers.map(([ip, count]) => '• ' + ip + ': ' + count + ' ครั้ง').join('\n');
        }
        if (lower.includes('ip') || lower.includes('เครื่อง') || lower.includes('server')) return '📊 ข้อมูลเครื่อง:\n\n🖥️ ' + sysInfo.hostname + '\n💻 ' + sysInfo.os + '\n🌐 IP: ' + sysInfo.ip + '\n🔢 CPU: ' + sysInfo.cpuCores + ' cores\n💾 RAM: ' + sysInfo.memUsed + '/' + sysInfo.memTotal + 'MB (' + sysInfo.memPercent + '%)\n💿 Disk: ' + sysInfo.diskUsed + '/' + sysInfo.diskTotal + '\n⏰ ' + sysInfo.uptime;
        if (lower.includes('network') || lower.includes('connection')) {
            const conns = getNetworkConnections().slice(0, 10);
            return '🌐 Network Connections:\n' + conns.map(c => `${c.proto} ${c.state} ${c.local} → ${c.peer}`).join('\n');
        }
        if (lower.includes('service')) {
            const services = getServicesStatus();
            return '🔧 Services:\n' + services.map(s => `${s.status === 'running' ? '✅' : '❌'} ${s.name}: ${s.status}`).join('\n');
        }
        return '🤖 ถามได้เลย เช่น:\n• "ระบบปลอดภัยไหม"\n• "process กิน cpu"\n• "disk เหลือเท่าไหร่"\n• "มีใครโจมตีไหม"\n• "network connections"';
    }
    async analyzeStatus(status) { return await this.smartChat('วิเคราะห์ความปลอดภัยระบบนี้ สรุปสั้นๆ'); }
    async analyzeAttacks() {
        const logs = getRecentLogs();
        if (!logs.authFailed || !logs.authFailed.trim()) return { safe: true, message: '✅ ไม่พบการโจมตี', attacks: [] };
        const ips = {}; const re = /from\s+(\d+\.\d+\.\d+\.\d+)/g; let m;
        while ((m = re.exec(logs.authFailed)) !== null) ips[m[1]] = (ips[m[1]] || 0) + 1;
        const attacks = Object.entries(ips).map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count).slice(0, 10);
        if (attacks.length === 0) return { safe: true, message: '✅ ไม่พบการโจมตี', attacks: [] };
        const analysis = await this.smartChat('วิเคราะห์ IP ที่โจมตี: ' + attacks.map(a => a.ip + ':' + a.count).join(', '));
        return { safe: attacks[0]?.count < 10, message: analysis, attacks };
    }
    getInfo() { const p = { ollama: { name: 'Ollama', icon: '🏠', color: '#10b981' }, claude: { name: 'Claude', icon: '🤖', color: '#8b5cf6' }, openai: { name: 'OpenAI', icon: '🧠', color: '#10a37f' }, rules: { name: 'Smart Rules', icon: '📋', color: '#f59e0b' } }; return p[this.activeProvider] || p.rules; }
}
const ai = new AIEngine();

// ==================== ACTIONS ====================
function runCmd(cmd) { return new Promise(resolve => { exec(cmd, { timeout: 120000 }, (err, stdout, stderr) => resolve(err ? { success: false, error: err.message, output: stderr || stdout } : { success: true, output: stdout || stderr })); }); }
const actions = {
    enableFirewall: async () => { addLog('เปิด Firewall', 'running', '...'); const r = await runCmd('echo "y" | sudo ufw enable'); addLog('เปิด Firewall', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ เปิด Firewall สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    disableFirewall: async () => { const r = await runCmd('sudo ufw disable'); addLog('ปิด Firewall', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ ปิด Firewall สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    installFail2ban: async () => { addLog('ติดตั้ง Fail2Ban', 'running', '...'); await runCmd('apt-get update'); const r = await runCmd('apt-get install -y fail2ban'); if (r.success) await runCmd('systemctl enable fail2ban && systemctl start fail2ban'); addLog('ติดตั้ง Fail2Ban', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ ติดตั้ง Fail2Ban สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    startFail2ban: async () => { const r = await runCmd('systemctl start fail2ban'); addLog('เปิด Fail2Ban', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ เปิด Fail2Ban สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    stopFail2ban: async () => { const r = await runCmd('systemctl stop fail2ban'); addLog('ปิด Fail2Ban', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ ปิด Fail2Ban สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    blockAllDangerousPorts: async () => { for (const p of [23, 135, 139, 445, 3389]) { if (PROTECTED_PORTS.includes(p)) continue; await runCmd('ufw deny ' + p); } addLog('บล็อก Port', 'success', '✅'); return { success: true, message: '✅ บล็อก Port อันตรายสำเร็จ!' }; },
    killAllSuspicious: async () => { for (const m of ['xmrig', 'cryptominer', 'minerd', 'kinsing']) { if (PROTECTED_PROCESSES.some(pp => m.includes(pp))) continue; await runCmd('pkill -9 -f ' + m); } addLog('หยุด Process', 'success', '✅'); return { success: true, message: '✅ หยุด Process น่าสงสัยสำเร็จ!' }; },
    updateSystem: async () => { addLog('อัปเดต', 'running', '...'); await runCmd('apt-get update'); await runCmd('apt-get upgrade -y'); addLog('อัปเดต', 'success', '✅'); return { success: true, message: '✅ อัปเดตระบบสำเร็จ!' }; },
    fixAll: async () => { const s = getSecurityStatus(); let f = 0; if (!s.firewall.on) { await actions.enableFirewall(); f++; } if (!s.fail2ban.installed) { await actions.installFail2ban(); f++; } else if (!s.fail2ban.on) { await actions.startFail2ban(); f++; } if (!s.ports.safe) { await actions.blockAllDangerousPorts(); f++; } if (!s.processes.safe) { await actions.killAllSuspicious(); f++; } return { success: true, message: '✅ แก้ไข ' + f + ' รายการสำเร็จ!' }; },
    killProcess: async (pid) => { const r = await runCmd(`kill -9 ${pid}`); addLog('Kill PID ' + pid, r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ หยุด Process ' + pid + ' สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    restartService: async (name) => { const r = await runCmd(`systemctl restart ${name}`); return { success: r.success, message: r.success ? '✅ Restart ' + name + ' สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    blockIP: async (ip) => { const r = await runCmd(`ufw deny from ${ip}`); addLog('Block IP ' + ip, r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ บล็อก IP ' + ip + ' สำเร็จ!' : '❌ ไม่สำเร็จ' }; }
};

// ==================== UTILS ====================
function checkPw(pw) { let score = 0; const tips = []; if (pw.length >= 8) score += 20; else tips.push('❌ ควรมี 8+ ตัว'); if (pw.length >= 12) score += 10; if (pw.length >= 16) score += 10; if (/[a-z]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวพิมพ์เล็ก'); if (/[A-Z]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวพิมพ์ใหญ่'); if (/[0-9]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวเลข'); if (/[^a-zA-Z0-9]/.test(pw)) score += 15; else tips.push('❌ ใส่อักขระพิเศษ'); score = Math.max(0, Math.min(100, score)); const level = score >= 80 ? { text: '🟢 แข็งแกร่ง', color: '#10b981' } : score >= 60 ? { text: '🟡 พอใช้', color: '#f59e0b' } : { text: '🔴 อ่อนแอ', color: '#ef4444' }; return { score, level, tips }; }
function genPw(len = 16) { const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*'; let pw = ''; const bytes = crypto.randomBytes(len); for (let i = 0; i < len; i++) pw += chars[bytes[i] % chars.length]; return pw; }
function calcScore(s, sysInfo) { 
    let score = 100; 
    if (!s.firewall.on) score -= 25; 
    if (!s.fail2ban.on) score -= 15; 
    if (s.updates.count > 20) score -= 15; else if (s.updates.count > 5) score -= 5; 
    if (!s.ports.safe) score -= 20; 
    if (!s.processes.safe) score -= 25; 
    if (sysInfo?.memPercent > 90) score -= 5;
    score = Math.max(0, score); 
    const color = score >= 80 ? '#10b981' : score >= 50 ? '#f59e0b' : '#ef4444'; 
    const label = score >= 80 ? 'ปลอดภัยดี! ✅' : score >= 50 ? 'ควรปรับปรุง ⚠️' : 'อันตราย! 🚨'; 
    return { value: score, color, label }; 
}

// ==================== HTML TEMPLATE ====================
function getHTML(status, score, aiInfo, sysInfo) {
    const topCpu = getTopProcesses('cpu', 8);
    const topMem = getTopProcesses('mem', 8);
    const disks = getDiskUsage();
    const conns = getNetworkConnections().slice(0, 15);
    const services = getServicesStatus();
    const netStats = getNetworkStats();
    const logins = getRecentLogins();
    
    return `<!DOCTYPE html>
<html lang="th">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>🛡️ Security Pro - ${sysInfo.hostname}</title>
    <style>
        * { margin:0; padding:0; box-sizing:border-box; }
        body { font-family:'Segoe UI',sans-serif; background:#0a0a1a; color:#e2e8f0; min-height:100vh; }
        .dashboard { display:grid; grid-template-columns:280px 1fr; min-height:100vh; }
        
        /* Sidebar */
        .sidebar { background:linear-gradient(180deg,#0f172a,#1e293b); padding:20px; border-right:1px solid #334155; position:fixed; width:280px; height:100vh; overflow-y:auto; }
        .logo { display:flex; align-items:center; gap:12px; padding:15px; background:rgba(59,130,246,.1); border-radius:12px; margin-bottom:25px; }
        .logo h1 { font-size:1.3em; }
        .nav-item { display:flex; align-items:center; gap:12px; padding:14px 16px; border-radius:10px; cursor:pointer; margin-bottom:6px; transition:.2s; color:#94a3b8; }
        .nav-item:hover { background:rgba(59,130,246,.15); color:#fff; }
        .nav-item.active { background:linear-gradient(135deg,#3b82f6,#2563eb); color:#fff; }
        .nav-icon { font-size:1.3em; }
        
        /* Main Content */
        .main { margin-left:280px; padding:25px; }
        .header { display:flex; justify-content:space-between; align-items:center; margin-bottom:25px; }
        .header h2 { font-size:1.8em; }
        .ai-pill { display:flex; align-items:center; gap:8px; background:${aiInfo.color}20; padding:10px 20px; border-radius:25px; border:1px solid ${aiInfo.color}; }
        .ai-dot { width:10px; height:10px; border-radius:50%; background:${aiInfo.color}; animation:pulse 2s infinite; }
        @keyframes pulse { 0%,100%{opacity:1} 50%{opacity:.4} }
        
        /* Stats Row */
        .stats-row { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:15px; margin-bottom:25px; }
        .stat-card { background:linear-gradient(135deg,rgba(30,41,59,.9),rgba(15,23,42,.9)); border-radius:16px; padding:20px; border:1px solid #334155; }
        .stat-value { font-size:2em; font-weight:700; }
        .stat-label { color:#94a3b8; font-size:.9em; margin-top:5px; }
        .stat-icon { font-size:1.5em; float:right; }
        
        /* Panels */
        .panel { background:rgba(30,41,59,.9); border-radius:16px; border:1px solid #334155; margin-bottom:20px; overflow:hidden; }
        .panel-header { padding:18px 20px; background:rgba(15,23,42,.5); border-bottom:1px solid #334155; display:flex; justify-content:space-between; align-items:center; }
        .panel-header h3 { font-size:1.1em; display:flex; align-items:center; gap:10px; }
        .panel-body { padding:20px; max-height:400px; overflow-y:auto; }
        
        /* Table */
        .table { width:100%; border-collapse:collapse; }
        .table th, .table td { padding:12px; text-align:left; border-bottom:1px solid #334155; }
        .table th { color:#94a3b8; font-weight:600; font-size:.85em; }
        .table tr:hover { background:rgba(59,130,246,.1); }
        .table .mono { font-family:'Fira Code',monospace; font-size:.9em; }
        
        /* Progress Bar */
        .progress { height:8px; background:#1e293b; border-radius:4px; overflow:hidden; }
        .progress-fill { height:100%; border-radius:4px; transition:.3s; }
        .progress-green { background:linear-gradient(90deg,#10b981,#34d399); }
        .progress-yellow { background:linear-gradient(90deg,#f59e0b,#fbbf24); }
        .progress-red { background:linear-gradient(90deg,#ef4444,#f87171); }
        
        /* Badges */
        .badge { display:inline-flex; align-items:center; gap:5px; padding:4px 12px; border-radius:15px; font-size:.8em; font-weight:600; }
        .badge-on { background:#10b98130; color:#10b981; }
        .badge-off { background:#ef444430; color:#ef4444; }
        .badge-warn { background:#f59e0b30; color:#f59e0b; }
        
        /* Buttons */
        .btn { padding:10px 18px; border-radius:10px; border:none; cursor:pointer; font-weight:600; transition:.2s; display:inline-flex; align-items:center; gap:6px; }
        .btn-sm { padding:6px 12px; font-size:.85em; }
        .btn-primary { background:linear-gradient(135deg,#3b82f6,#2563eb); color:#fff; }
        .btn-danger { background:#ef4444; color:#fff; }
        .btn-success { background:#10b981; color:#fff; }
        .btn:hover { transform:scale(1.02); }
        .btn:disabled { opacity:.6; cursor:wait; }
        
        /* Grid Layouts */
        .grid-2 { display:grid; grid-template-columns:repeat(2,1fr); gap:20px; }
        .grid-3 { display:grid; grid-template-columns:repeat(3,1fr); gap:20px; }
        @media(max-width:1200px) { .grid-2,.grid-3 { grid-template-columns:1fr; } }
        
        /* Chat */
        .chat-box { height:300px; overflow-y:auto; padding:15px; background:#0a0a1a; border-radius:10px; margin-bottom:15px; }
        .chat-msg { max-width:85%; margin-bottom:12px; padding:12px 16px; border-radius:12px; line-height:1.5; white-space:pre-wrap; }
        .chat-ai { background:linear-gradient(135deg,#1e3a5f,#2d4a6f); margin-right:auto; border-bottom-left-radius:4px; }
        .chat-user { background:linear-gradient(135deg,#4f46e5,#6366f1); margin-left:auto; border-bottom-right-radius:4px; }
        .chat-input-row { display:flex; gap:10px; }
        .chat-input { flex:1; padding:14px; border-radius:10px; border:2px solid #334155; background:#0f172a; color:#fff; }
        .chat-input:focus { outline:none; border-color:#3b82f6; }
        
        /* Score Ring */
        .score-display { text-align:center; padding:20px; }
        .score-ring { width:140px; height:140px; margin:0 auto; position:relative; }
        .score-ring svg { transform:rotate(-90deg); }
        .score-value { position:absolute; top:50%; left:50%; transform:translate(-50%,-50%); font-size:2.5em; font-weight:700; }
        
        /* Disk Visual */
        .disk-visual { display:flex; align-items:center; gap:15px; padding:12px; background:rgba(15,23,42,.5); border-radius:10px; margin-bottom:10px; }
        .disk-icon { font-size:2em; }
        .disk-info { flex:1; }
        .disk-name { font-weight:600; margin-bottom:5px; }
        .disk-size { color:#94a3b8; font-size:.85em; }
        
        /* Hidden Panels */
        .page { display:none; }
        .page.active { display:block; }
        
        /* Refresh Timer */
        .refresh-timer { color:#94a3b8; font-size:.85em; }
        
        /* Kill Button */
        .kill-btn { background:#ef4444; color:#fff; border:none; padding:4px 10px; border-radius:6px; cursor:pointer; font-size:.75em; }
        .kill-btn:hover { background:#dc2626; }
    </style>
</head>
<body>
    <div class="dashboard">
        <nav class="sidebar">
            <div class="logo">
                <span style="font-size:2em">🛡️</span>
                <div>
                    <h1>Security Pro</h1>
                    <small style="color:#94a3b8">${sysInfo.hostname}</small>
                </div>
            </div>
            <div class="nav-item active" onclick="showPage('overview')"><span class="nav-icon">📊</span> ภาพรวม</div>
            <div class="nav-item" onclick="showPage('processes')"><span class="nav-icon">⚙️</span> Processes</div>
            <div class="nav-item" onclick="showPage('disks')"><span class="nav-icon">💿</span> Disk & Storage</div>
            <div class="nav-item" onclick="showPage('network')"><span class="nav-icon">🌐</span> Network</div>
            <div class="nav-item" onclick="showPage('security')"><span class="nav-icon">🔒</span> Security</div>
            <div class="nav-item" onclick="showPage('services')"><span class="nav-icon">🔧</span> Services</div>
            <div class="nav-item" onclick="showPage('ai')"><span class="nav-icon">🤖</span> AI Chat</div>
            <div class="nav-item" onclick="showPage('logs')"><span class="nav-icon">📜</span> Activity Log</div>
            <div style="margin-top:auto;padding-top:20px;border-top:1px solid #334155;margin-top:30px">
                <div class="nav-item" onclick="refresh()"><span class="nav-icon">🔄</span> รีเฟรช</div>
                <div class="nav-item" onclick="toggleAutoRefresh()"><span class="nav-icon">⏱️</span> <span id="autoRefreshLabel">Auto Refresh: ปิด</span></div>
            </div>
        </nav>
        
        <main class="main">
            <div class="header">
                <div>
                    <h2>🖥️ ${sysInfo.hostname}</h2>
                    <p style="color:#94a3b8">${sysInfo.os} • ${sysInfo.ip}</p>
                </div>
                <div style="display:flex;align-items:center;gap:15px">
                    <span class="refresh-timer" id="refreshTimer"></span>
                    <div class="ai-pill">
                        <span class="ai-dot"></span>
                        <span>${aiInfo.icon} ${aiInfo.name}</span>
                    </div>
                </div>
            </div>
            
            <!-- OVERVIEW PAGE -->
            <div id="page-overview" class="page active">
                <div class="stats-row">
                    <div class="stat-card">
                        <span class="stat-icon">💻</span>
                        <div class="stat-value">${sysInfo.cpuCores || 'N/A'}</div>
                        <div class="stat-label">CPU Cores</div>
                        <small style="color:#94a3b8">Load: ${sysInfo.loadAvg?.[0] || 'N/A'}</small>
                    </div>
                    <div class="stat-card">
                        <span class="stat-icon">💾</span>
                        <div class="stat-value">${sysInfo.memPercent || 0}%</div>
                        <div class="stat-label">RAM Usage</div>
                        <small style="color:#94a3b8">${sysInfo.memUsed}/${sysInfo.memTotal}MB</small>
                    </div>
                    <div class="stat-card">
                        <span class="stat-icon">💿</span>
                        <div class="stat-value">${sysInfo.diskPercent || 'N/A'}</div>
                        <div class="stat-label">Disk Usage</div>
                        <small style="color:#94a3b8">${sysInfo.diskUsed}/${sysInfo.diskTotal}</small>
                    </div>
                    <div class="stat-card">
                        <span class="stat-icon">⏰</span>
                        <div class="stat-value" style="font-size:1.2em">${sysInfo.uptime?.replace('up ','') || 'N/A'}</div>
                        <div class="stat-label">Uptime</div>
                    </div>
                </div>
                
                <div class="grid-2">
                    <div class="panel">
                        <div class="panel-header">
                            <h3>🔥 Top CPU Processes</h3>
                            <button class="btn btn-sm btn-primary" onclick="showPage('processes')">ดูทั้งหมด</button>
                        </div>
                        <div class="panel-body">
                            <table class="table">
                                <tr><th>Process</th><th>CPU%</th><th>MEM%</th><th>PID</th></tr>
                                ${topCpu.slice(0,5).map(p => `<tr>
                                    <td class="mono">${p.cmd.substring(0,25)}</td>
                                    <td><span style="color:${p.cpu>50?'#ef4444':p.cpu>20?'#f59e0b':'#10b981'}">${p.cpu}%</span></td>
                                    <td>${p.mem}%</td>
                                    <td class="mono">${p.pid}</td>
                                </tr>`).join('')}
                            </table>
                        </div>
                    </div>
                    
                    <div class="panel">
                        <div class="panel-header">
                            <h3>🛡️ Security Score</h3>
                        </div>
                        <div class="panel-body">
                            <div class="score-display">
                                <div class="score-ring">
                                    <svg width="140" height="140">
                                        <circle cx="70" cy="70" r="60" fill="none" stroke="#1e293b" stroke-width="12"/>
                                        <circle cx="70" cy="70" r="60" fill="none" stroke="${score.color}" stroke-width="12" stroke-dasharray="${score.value * 3.77} 377" stroke-linecap="round"/>
                                    </svg>
                                    <div class="score-value" style="color:${score.color}">${score.value}</div>
                                </div>
                                <p style="margin-top:15px;font-size:1.2em">${score.label}</p>
                            </div>
                            <div style="margin-top:15px">
                                <button class="btn btn-success" onclick="fixAll()" style="width:100%">🔧 แก้ไขทั้งหมดอัตโนมัติ</button>
                            </div>
                        </div>
                    </div>
                </div>
                
                <div class="panel">
                    <div class="panel-header">
                        <h3>💿 Disk Usage</h3>
                    </div>
                    <div class="panel-body">
                        ${disks.map(d => `
                        <div class="disk-visual">
                            <span class="disk-icon">💾</span>
                            <div class="disk-info">
                                <div class="disk-name">${d.mount}</div>
                                <div class="disk-size">${d.used} / ${d.size} (${d.avail} free)</div>
                                <div class="progress" style="margin-top:8px">
                                    <div class="progress-fill ${d.percent>90?'progress-red':d.percent>70?'progress-yellow':'progress-green'}" style="width:${d.percent}%"></div>
                                </div>
                            </div>
                            <span style="font-size:1.3em;font-weight:700;color:${d.percent>90?'#ef4444':d.percent>70?'#f59e0b':'#10b981'}">${d.percent}%</span>
                        </div>`).join('')}
                    </div>
                </div>
            </div>
            
            <!-- PROCESSES PAGE -->
            <div id="page-processes" class="page">
                <div class="grid-2">
                    <div class="panel">
                        <div class="panel-header"><h3>🔥 Top CPU</h3></div>
                        <div class="panel-body">
                            <table class="table">
                                <tr><th>PID</th><th>User</th><th>CPU%</th><th>MEM%</th><th>Command</th><th></th></tr>
                                ${topCpu.map(p => `<tr>
                                    <td class="mono">${p.pid}</td>
                                    <td>${p.user}</td>
                                    <td style="color:${p.cpu>50?'#ef4444':p.cpu>20?'#f59e0b':'#10b981'}">${p.cpu}%</td>
                                    <td>${p.mem}%</td>
                                    <td class="mono" title="${p.cmd}">${p.cmd.substring(0,30)}</td>
                                    <td><button class="kill-btn" onclick="killPid(${p.pid})">Kill</button></td>
                                </tr>`).join('')}
                            </table>
                        </div>
                    </div>
                    <div class="panel">
                        <div class="panel-header"><h3>💾 Top Memory</h3></div>
                        <div class="panel-body">
                            <table class="table">
                                <tr><th>PID</th><th>User</th><th>MEM%</th><th>CPU%</th><th>Command</th><th></th></tr>
                                ${topMem.map(p => `<tr>
                                    <td class="mono">${p.pid}</td>
                                    <td>${p.user}</td>
                                    <td style="color:${p.mem>50?'#ef4444':p.mem>20?'#f59e0b':'#10b981'}">${p.mem}%</td>
                                    <td>${p.cpu}%</td>
                                    <td class="mono" title="${p.cmd}">${p.cmd.substring(0,30)}</td>
                                    <td><button class="kill-btn" onclick="killPid(${p.pid})">Kill</button></td>
                                </tr>`).join('')}
                            </table>
                        </div>
                    </div>
                </div>
            </div>
            
            <!-- DISKS PAGE -->
            <div id="page-disks" class="page">
                <div class="panel">
                    <div class="panel-header"><h3>💿 Disk Partitions</h3></div>
                    <div class="panel-body">
                        <table class="table">
                            <tr><th>Device</th><th>Mount</th><th>Type</th><th>Size</th><th>Used</th><th>Avail</th><th>Usage</th></tr>
                            ${disks.map(d => `<tr>
                                <td class="mono">${d.device}</td>
                                <td>${d.mount}</td>
                                <td>${d.type}</td>
                                <td>${d.size}</td>
                                <td>${d.used}</td>
                                <td>${d.avail}</td>
                                <td>
                                    <div style="display:flex;align-items:center;gap:10px">
                                        <div class="progress" style="flex:1"><div class="progress-fill ${d.percent>90?'progress-red':d.percent>70?'progress-yellow':'progress-green'}" style="width:${d.percent}%"></div></div>
                                        <span>${d.percent}%</span>
                                    </div>
                                </td>
                            </tr>`).join('')}
                        </table>
                    </div>
                </div>
            </div>
            
            <!-- NETWORK PAGE -->
            <div id="page-network" class="page">
                ${netStats ? `
                <div class="stats-row">
                    <div class="stat-card">
                        <span class="stat-icon">📥</span>
                        <div class="stat-value">${netStats.rxMB} MB</div>
                        <div class="stat-label">Downloaded (${netStats.interface})</div>
                    </div>
                    <div class="stat-card">
                        <span class="stat-icon">📤</span>
                        <div class="stat-value">${netStats.txMB} MB</div>
                        <div class="stat-label">Uploaded (${netStats.interface})</div>
                    </div>
                </div>` : ''}
                <div class="panel">
                    <div class="panel-header"><h3>🌐 Active Connections</h3></div>
                    <div class="panel-body">
                        <table class="table">
                            <tr><th>Proto</th><th>State</th><th>Local</th><th>Remote</th><th>Process</th></tr>
                            ${conns.map(c => `<tr>
                                <td>${c.proto}</td>
                                <td><span class="badge ${c.state==='LISTEN'?'badge-on':c.state==='ESTAB'?'badge-warn':'badge-off'}">${c.state}</span></td>
                                <td class="mono">${c.local}</td>
                                <td class="mono">${c.peer}</td>
                                <td>${c.process}</td>
                            </tr>`).join('')}
                        </table>
                    </div>
                </div>
            </div>
            
            <!-- SECURITY PAGE -->
            <div id="page-security" class="page">
                <div class="stats-row">
                    <div class="stat-card" style="border-color:${status.firewall.on?'#10b981':'#ef4444'}">
                        <span class="stat-icon">🔥</span>
                        <div class="stat-value">${status.firewall.on?'เปิด':'ปิด'}</div>
                        <div class="stat-label">Firewall</div>
                        <button class="btn btn-sm ${status.firewall.on?'btn-danger':'btn-success'}" onclick="toggleFirewall(${!status.firewall.on})" style="margin-top:10px">
                            ${status.firewall.on?'ปิด':'เปิด'}
                        </button>
                    </div>
                    <div class="stat-card" style="border-color:${status.fail2ban.on?'#10b981':'#ef4444'}">
                        <span class="stat-icon">🚫</span>
                        <div class="stat-value">${status.fail2ban.on?'เปิด':status.fail2ban.installed?'ปิด':'ไม่มี'}</div>
                        <div class="stat-label">Fail2Ban</div>
                        <button class="btn btn-sm ${status.fail2ban.on?'btn-danger':'btn-success'}" onclick="toggleFail2ban(${!status.fail2ban.on})" style="margin-top:10px">
                            ${status.fail2ban.on?'ปิด':status.fail2ban.installed?'เปิด':'ติดตั้ง'}
                        </button>
                    </div>
                    <div class="stat-card" style="border-color:${status.updates.count<=5?'#10b981':'#f59e0b'}">
                        <span class="stat-icon">📦</span>
                        <div class="stat-value">${status.updates.count}</div>
                        <div class="stat-label">Updates รอ</div>
                        <button class="btn btn-sm btn-primary" onclick="updateSystem()" style="margin-top:10px">อัปเดต</button>
                    </div>
                    <div class="stat-card" style="border-color:${status.ports.safe?'#10b981':'#ef4444'}">
                        <span class="stat-icon">🚪</span>
                        <div class="stat-value">${status.ports.safe?'ปลอดภัย':'อันตราย'}</div>
                        <div class="stat-label">Port ที่เสี่ยง: ${status.ports.dangerous.join(', ')||'ไม่มี'}</div>
                        ${!status.ports.safe?'<button class="btn btn-sm btn-danger" onclick="blockPorts()" style="margin-top:10px">บล็อก</button>':''}
                    </div>
                </div>
                
                <div class="panel">
                    <div class="panel-header"><h3>🔐 Recent Logins</h3></div>
                    <div class="panel-body">
                        <table class="table">
                            <tr><th>User</th><th>Terminal</th><th>Time</th><th>Host</th></tr>
                            ${logins.map(l => `<tr>
                                <td>${l.user}</td>
                                <td>${l.terminal}</td>
                                <td>${l.time}</td>
                                <td class="mono">${l.host}</td>
                            </tr>`).join('')}
                        </table>
                    </div>
                </div>
            </div>
            
            <!-- SERVICES PAGE -->
            <div id="page-services" class="page">
                <div class="panel">
                    <div class="panel-header"><h3>🔧 System Services</h3></div>
                    <div class="panel-body">
                        <table class="table">
                            <tr><th>Service</th><th>Status</th><th>Actions</th></tr>
                            ${services.map(s => `<tr>
                                <td style="font-weight:600">${s.name}</td>
                                <td><span class="badge ${s.status==='running'?'badge-on':'badge-off'}">${s.status}</span></td>
                                <td>
                                    ${s.status==='running'?`<button class="btn btn-sm btn-danger" onclick="restartSvc('${s.name}')">Restart</button>`:''}
                                </td>
                            </tr>`).join('')}
                        </table>
                    </div>
                </div>
            </div>
            
            <!-- AI PAGE -->
            <div id="page-ai" class="page">
                <div class="panel">
                    <div class="panel-header">
                        <h3>${aiInfo.icon} AI Security Assistant</h3>
                        <span style="color:#94a3b8">ถามอะไรก็ได้เกี่ยวกับเครื่องนี้</span>
                    </div>
                    <div class="panel-body">
                        <div class="chat-box" id="chatBox">
                            <div class="chat-msg chat-ai">👋 สวัสดี! ฉันคือ AI สำหรับ ${sysInfo.hostname}

ถามได้เลยเช่น:
• "ระบบปลอดภัยไหม"
• "process กิน cpu"
• "disk เหลือเท่าไหร่"
• "มีใครโจมตีไหม"
• "network connections"</div>
                        </div>
                        <div class="chat-input-row">
                            <input type="text" class="chat-input" id="chatInput" placeholder="พิมพ์คำถาม..." onkeypress="if(event.key==='Enter')sendChat()">
                            <button class="btn btn-primary" onclick="sendChat()">📤 ส่ง</button>
                        </div>
                        <div style="margin-top:15px;display:flex;gap:10px;flex-wrap:wrap">
                            <button class="btn btn-sm" style="background:#334155" onclick="quickAsk('ระบบปลอดภัยไหม')">🛡️ Check Security</button>
                            <button class="btn btn-sm" style="background:#334155" onclick="quickAsk('process กิน cpu')">⚙️ Top Processes</button>
                            <button class="btn btn-sm" style="background:#334155" onclick="quickAsk('disk เหลือเท่าไหร่')">💿 Disk Space</button>
                            <button class="btn btn-sm" style="background:#334155" onclick="quickAsk('มีใครโจมตีไหม')">🚨 Check Attacks</button>
                        </div>
                    </div>
                </div>
            </div>
            
            <!-- LOGS PAGE -->
            <div id="page-logs" class="page">
                <div class="panel">
                    <div class="panel-header"><h3>📜 Activity Log</h3></div>
                    <div class="panel-body">
                        ${actionLogs.length ? `<table class="table">
                            <tr><th>Time</th><th>Action</th><th>Status</th><th>Detail</th></tr>
                            ${actionLogs.map(l => `<tr>
                                <td>${l.time}</td>
                                <td>${l.action}</td>
                                <td><span class="badge ${l.status==='success'?'badge-on':l.status==='failed'?'badge-off':'badge-warn'}">${l.status}</span></td>
                                <td>${l.detail}</td>
                            </tr>`).join('')}
                        </table>` : '<p style="color:#94a3b8;text-align:center;padding:40px">ยังไม่มีกิจกรรม</p>'}
                    </div>
                </div>
            </div>
        </main>
    </div>
    
    <script>
        let autoRefresh = false;
        let refreshInterval = null;
        
        function showPage(name) {
            document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
            document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
            document.getElementById('page-' + name).classList.add('active');
            event.target.closest('.nav-item').classList.add('active');
        }
        
        async function api(path, body) {
            const r = await fetch('/api/' + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
            return r.json();
        }
        
        function refresh() { location.reload(); }
        
        function toggleAutoRefresh() {
            autoRefresh = !autoRefresh;
            document.getElementById('autoRefreshLabel').textContent = 'Auto Refresh: ' + (autoRefresh ? 'เปิด (30s)' : 'ปิด');
            if (autoRefresh) {
                refreshInterval = setInterval(refresh, 30000);
            } else {
                clearInterval(refreshInterval);
            }
        }
        
        async function fixAll() {
            if (!confirm('ต้องการแก้ไขทั้งหมด?')) return;
            const r = await api('action', { action: 'fixAll' });
            alert(r.message);
            refresh();
        }
        
        async function toggleFirewall(enable) {
            const r = await api('action', { action: enable ? 'enableFirewall' : 'disableFirewall' });
            alert(r.message);
            refresh();
        }
        
        async function toggleFail2ban(enable) {
            const r = await api('action', { action: enable ? 'startFail2ban' : 'stopFail2ban' });
            alert(r.message);
            refresh();
        }
        
        async function updateSystem() {
            if (!confirm('อัปเดตระบบ? อาจใช้เวลาสักครู่')) return;
            alert('กำลังอัปเดต...');
            const r = await api('action', { action: 'updateSystem' });
            alert(r.message);
            refresh();
        }
        
        async function blockPorts() {
            const r = await api('action', { action: 'blockAllDangerousPorts' });
            alert(r.message);
            refresh();
        }
        
        async function killPid(pid) {
            if (!confirm('หยุด Process ' + pid + '?')) return;
            const r = await api('action', { action: 'killProcess', pid: pid });
            alert(r.message);
            refresh();
        }
        
        async function restartSvc(name) {
            const r = await api('action', { action: 'restartService', name: name });
            alert(r.message);
            refresh();
        }
        
        function addMsg(text, isUser) {
            const box = document.getElementById('chatBox');
            const d = document.createElement('div');
            d.className = 'chat-msg ' + (isUser ? 'chat-user' : 'chat-ai');
            d.textContent = text;
            box.appendChild(d);
            box.scrollTop = box.scrollHeight;
        }
        
        async function sendChat() {
            const inp = document.getElementById('chatInput');
            const msg = inp.value.trim();
            if (!msg) return;
            addMsg(msg, true);
            inp.value = '';
            addMsg('�� กำลังคิด...', false);
            const r = await api('chat', { message: msg });
            document.getElementById('chatBox').lastChild.textContent = r.response || '❌ เกิดข้อผิดพลาด';
        }
        
        function quickAsk(q) {
            document.getElementById('chatInput').value = q;
            sendChat();
        }
    </script>
</body>
</html>`;
}

// ==================== HTTP SERVER ====================
http.createServer(async (req, res) => {
    const url = new URL(req.url, `http://${req.headers.host}`);
    const cors = { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Methods': 'GET,POST,OPTIONS', 'Access-Control-Allow-Headers': 'Content-Type' };
    if (req.method === 'OPTIONS') { res.writeHead(200, cors); res.end(); return; }
    
    if (url.pathname.startsWith('/api/')) {
        res.writeHead(200, { 'Content-Type': 'application/json', ...cors });
        let body = '';
        req.on('data', c => body += c);
        req.on('end', async () => {
            let data = {};
            try { data = JSON.parse(body || '{}'); } catch {}
            
            if (url.pathname === '/api/status') {
                const sysInfo = getSystemInfo();
                const status = getSecurityStatus();
                const score = calcScore(status, sysInfo);
                res.end(JSON.stringify({ sysInfo, status, score, aiProvider: ai.activeProvider, logs: actionLogs }));
            }
            else if (url.pathname === '/api/processes') {
                res.end(JSON.stringify({ cpu: getTopProcesses('cpu', 15), mem: getTopProcesses('mem', 15) }));
            }
            else if (url.pathname === '/api/disks') {
                res.end(JSON.stringify({ disks: getDiskUsage() }));
            }
            else if (url.pathname === '/api/network') {
                res.end(JSON.stringify({ connections: getNetworkConnections(), stats: getNetworkStats() }));
            }
            else if (url.pathname === '/api/services') {
                res.end(JSON.stringify({ services: getServicesStatus() }));
            }
            else if (url.pathname === '/api/chat') {
                const response = await ai.smartChat(data.message || '');
                res.end(JSON.stringify({ response }));
            }
            else if (url.pathname === '/api/action') {
                if (data.action === 'killProcess' && data.pid) {
                    const result = await actions.killProcess(data.pid);
                    res.end(JSON.stringify(result));
                } else if (data.action === 'restartService' && data.name) {
                    const result = await actions.restartService(data.name);
                    res.end(JSON.stringify(result));
                } else if (data.action === 'blockIP' && data.ip) {
                    const result = await actions.blockIP(data.ip);
                    res.end(JSON.stringify(result));
                } else {
                    const action = actions[data.action];
                    if (action) {
                        const result = await action();
                        res.end(JSON.stringify(result));
                    } else {
                        res.end(JSON.stringify({ success: false, message: 'Unknown action' }));
                    }
                }
            }
            else if (url.pathname === '/api/analyze-attacks') {
                const result = await ai.analyzeAttacks();
                res.end(JSON.stringify(result));
            }
            else if (url.pathname === '/api/check-password') {
                res.end(JSON.stringify(checkPw(data.password || '')));
            }
            else if (url.pathname === '/api/generate-password') {
                res.end(JSON.stringify({ password: genPw(16) }));
            }
            else { res.end(JSON.stringify({ error: 'Not found' })); }
        });
        return;
    }
    
    if (url.pathname === '/' || url.pathname === '/index.html') {
        const sysInfo = getSystemInfo();
        const status = getSecurityStatus();
        const score = calcScore(status, sysInfo);
        const aiInfo = ai.getInfo();
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(getHTML(status, score, aiInfo, sysInfo));
        return;
    }
    
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
}).listen(PORT, async () => {
    await ai.init();
    const sysInfo = getSystemInfo();
    console.log(`
╔══════════════════════════════════════════════════════════════╗
║   🛡️  Security Pro v3 - PROFESSIONAL EDITION                 ║
╠══════════════════════════════════════════════════════════════╣
║  🖥️  Host: ${sysInfo.hostname.padEnd(47)}║
║  💻  OS: ${(sysInfo.os || 'Linux').substring(0,46).padEnd(48)}║
║  🌐  IP: ${sysInfo.ip.padEnd(48)}║
║  🔗  http://localhost:${PORT}                                 ║
║  🔗  http://${sysInfo.ip}:${PORT}                              ║
╠══════════════════════════════════════════════════════════════╣
║  🧠  AI: ${ai.getInfo().name.padEnd(48)}║
║  ⚠️  ต้องรันด้วย sudo เพื่อให้ทุกฟังก์ชันทำงาน                      ║
╚══════════════════════════════════════════════════════════════╝
`);
});
// Add favicon route to existing server
