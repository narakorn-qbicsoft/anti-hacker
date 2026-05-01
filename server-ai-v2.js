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
    try { const mem = execSync('free -m | grep Mem', { encoding: 'utf-8' }); const parts = mem.split(/\s+/); info.memTotal = parts[1] + 'MB'; info.memUsed = parts[2] + 'MB'; } catch (e) {}
    try { const disk = execSync('df -h / | tail -1', { encoding: 'utf-8' }); const parts = disk.split(/\s+/); info.diskTotal = parts[1]; info.diskUsed = parts[2]; info.diskPercent = parts[4]; } catch (e) {}
    try { info.ip = execSync("hostname -I | awk '{print $1}'", { encoding: 'utf-8' }).trim(); } catch (e) {}
    return info;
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

🔐 กำลัง Login: ${logs.sshConnections || 'ไม่มี'}

📜 Failed Login ล่าสุด:
${logs.authFailed ? logs.authFailed.split('\\n').slice(-5).join('\\n') : 'ไม่พบ'}

🌐 Port ที่เปิด:
${network.listeningPorts ? network.listeningPorts.split('\\n').slice(0, 8).join('\\n') : 'N/A'}

ตอบจากข้อมูลจริงของระบบนี้`;
        const fullPrompt = systemContext + '\\n\\nคำถาม: ' + userMessage;
        try {
            if (this.activeProvider === 'ollama') return await this.chatOllama(fullPrompt);
            if (this.activeProvider === 'claude') return await this.chatClaude(userMessage, systemContext);
            if (this.activeProvider === 'openai') return await this.chatOpenAI(userMessage, systemContext);
            return this.smartRuleResponse(userMessage, status, sysInfo, logs);
        } catch (e) { console.error('AI Error:', e.message); return this.smartRuleResponse(userMessage, status, sysInfo, logs); }
    }
    async chatOllama(prompt) { const res = await this.httpReq('http://localhost:11434/api/generate', 'POST', { model: process.env.OLLAMA_MODEL || 'llama3.2:3b', prompt, stream: false }); return res.response || 'ไม่สามารถวิเคราะห์ได้'; }
    async chatClaude(msg, sys) { const res = await this.httpReq('https://api.anthropic.com/v1/messages', 'POST', { model: 'claude-3-haiku-20240307', max_tokens: 1024, system: sys, messages: [{ role: 'user', content: msg }] }, { 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' }); return res.content?.[0]?.text || 'ไม่สามารถวิเคราะห์ได้'; }
    async chatOpenAI(msg, sys) { const res = await this.httpReq('https://api.openai.com/v1/chat/completions', 'POST', { model: 'gpt-4o-mini', messages: [{ role: 'system', content: sys }, { role: 'user', content: msg }], max_tokens: 1024 }, { 'Authorization': 'Bearer ' + process.env.OPENAI_API_KEY }); return res.choices?.[0]?.message?.content || 'ไม่สามารถวิเคราะห์ได้'; }
    smartRuleResponse(q, status, sysInfo, logs) {
        const lower = q.toLowerCase();
        if (lower.includes('ปลอดภัย') || lower.includes('สถานะ') || lower.includes('ระบบ')) {
            let score = 100; const issues = [];
            if (!status.firewall.on) { score -= 25; issues.push('❌ Firewall ปิดอยู่'); }
            if (!status.fail2ban.on) { score -= 15; issues.push('❌ Fail2Ban ปิดอยู่'); }
            if (!status.ports.safe) { score -= 20; issues.push('❌ Port อันตรายเปิด: ' + status.ports.dangerous.join(',')); }
            if (!status.processes.safe) { score -= 25; issues.push('❌ พบ Malware'); }
            if (score >= 80) return '✅ ระบบ ' + sysInfo.hostname + ' ปลอดภัยดี! (' + score + '/100)\\n\\n🛡️ Firewall: เปิด\\n🚫 Fail2Ban: ' + (status.fail2ban.on ? 'เปิด' : 'ปิด') + '\\n📦 Updates: ' + status.updates.count + ' รายการ';
            return '⚠️ ระบบ ' + sysInfo.hostname + ' มีความเสี่ยง! (' + score + '/100)\\n\\nปัญหา:\\n' + issues.join('\\n') + '\\n\\nกดปุ่ม "แก้ไขทั้งหมด" ที่หน้า Dashboard';
        }
        if (lower.includes('โจมตี') || lower.includes('hack') || lower.includes('brute')) {
            const failedLines = (logs.authFailed || '').split('\\n').filter(l => l.trim());
            if (failedLines.length === 0) return '✅ ไม่พบความพยายามโจมตีล่าสุด';
            const ips = {}; failedLines.forEach(line => { const match = line.match(/from\\s+(\\d+\\.\\d+\\.\\d+\\.\\d+)/); if (match) ips[match[1]] = (ips[match[1]] || 0) + 1; });
            const topAttackers = Object.entries(ips).sort((a, b) => b[1] - a[1]).slice(0, 5);
            return '🚨 พบการ Brute Force!\\n\\nIP โจมตี:\\n' + topAttackers.map(([ip, count]) => '• ' + ip + ': ' + count + ' ครั้ง').join('\\n');
        }
        if (lower.includes('ip') || lower.includes('เครื่อง') || lower.includes('server')) return '📊 ข้อมูลเครื่อง:\\n\\n🖥️ ' + sysInfo.hostname + '\\n💻 ' + sysInfo.os + '\\n🌐 IP: ' + sysInfo.ip + '\\n💾 RAM: ' + sysInfo.memUsed + '/' + sysInfo.memTotal + '\\n💿 Disk: ' + sysInfo.diskUsed + '/' + sysInfo.diskTotal + '\\n⏰ ' + sysInfo.uptime;
        if (lower.includes('firewall')) return status.firewall.on ? '✅ Firewall เปิดอยู่!' : '❌ Firewall ปิด! อันตราย!';
        if (lower.includes('port')) return '🚪 Port ที่เปิด:\\n' + (getNetworkInfo().listeningPorts || 'N/A');
        return '🤖 ถามได้เลย เช่น:\\n• "ระบบปลอดภัยไหม"\\n• "มีใครโจมตีไหม"\\n• "IP เครื่องคืออะไร"';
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
    fixAll: async () => { const s = getSecurityStatus(); let f = 0; if (!s.firewall.on) { await actions.enableFirewall(); f++; } if (!s.fail2ban.installed) { await actions.installFail2ban(); f++; } else if (!s.fail2ban.on) { await actions.startFail2ban(); f++; } if (!s.ports.safe) { await actions.blockAllDangerousPorts(); f++; } if (!s.processes.safe) { await actions.killAllSuspicious(); f++; } return { success: true, message: '✅ แก้ไข ' + f + ' รายการสำเร็จ!' }; }
};

// ==================== UTILS ====================
function checkPw(pw) { let score = 0; const tips = []; if (pw.length >= 8) score += 20; else tips.push('❌ ควรมี 8+ ตัว'); if (pw.length >= 12) score += 10; if (pw.length >= 16) score += 10; if (/[a-z]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวพิมพ์เล็ก'); if (/[A-Z]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวพิมพ์ใหญ่'); if (/[0-9]/.test(pw)) score += 15; else tips.push('❌ ใส่ตัวเลข'); if (/[^a-zA-Z0-9]/.test(pw)) score += 15; else tips.push('❌ ใส่อักขระพิเศษ'); score = Math.max(0, Math.min(100, score)); const level = score >= 80 ? { text: '🟢 แข็งแกร่ง', color: '#10b981' } : score >= 60 ? { text: '🟡 พอใช้', color: '#f59e0b' } : { text: '🔴 อ่อนแอ', color: '#ef4444' }; return { score, level, tips }; }
function genPw(len = 16) { const chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*'; let pw = ''; const bytes = crypto.randomBytes(len); for (let i = 0; i < len; i++) pw += chars[bytes[i] % chars.length]; return pw; }
function calcScore(s) { let score = 100; if (!s.firewall.on) score -= 25; if (!s.fail2ban.on) score -= 15; if (s.updates.count > 20) score -= 15; else if (s.updates.count > 5) score -= 5; if (!s.ports.safe) score -= 20; if (!s.processes.safe) score -= 25; score = Math.max(0, score); const color = score >= 80 ? '#10b981' : score >= 50 ? '#f59e0b' : '#ef4444'; const label = score >= 80 ? 'ปลอดภัยดี! ✅' : score >= 50 ? 'ควรปรับปรุง ⚠️' : 'อันตราย! 🚨'; return { value: score, color, label }; }

// ==================== HTML TEMPLATE ====================
function getHTML(status, score, aiInfo) {
    const sysInfo = getSystemInfo();
    return `<!DOCTYPE html>
<html lang="th">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>🛡️ AI Security Dashboard - ${sysInfo.hostname}</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}body{font-family:'Segoe UI',sans-serif;background:linear-gradient(135deg,#0f172a,#1e293b);color:#f1f5f9;min-height:100vh}.container{max-width:1400px;margin:0 auto;padding:20px}
.header{text-align:center;padding:30px;background:rgba(30,41,59,.8);border-radius:20px;margin-bottom:30px;border:1px solid #334155}
.ai-badge{display:inline-flex;align-items:center;gap:10px;background:${aiInfo.color}20;padding:12px 24px;border-radius:30px;margin-top:15px;border:1px solid ${aiInfo.color}}
.score-ring{width:150px;height:150px;margin:20px auto;position:relative}.score-ring svg{transform:rotate(-90deg)}.score-value{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);font-size:2.5em;font-weight:700}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:20px;margin-bottom:30px}
.card{background:rgba(30,41,59,.9);border-radius:16px;padding:20px;border:1px solid #334155;transition:.3s}.card:hover{border-color:#60a5fa}
.card-header{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px}.card-icon{font-size:2em}.status-badge{padding:6px 14px;border-radius:20px;font-size:.85em;font-weight:600}
.status-on{background:#10b98130;color:#10b981;border:1px solid #10b981}.status-off{background:#ef444430;color:#ef4444;border:1px solid #ef4444}.status-warn{background:#f59e0b30;color:#f59e0b;border:1px solid #f59e0b}
.toggle-btn{padding:8px 16px;border-radius:10px;border:none;cursor:pointer;font-weight:600;font-size:.9em;transition:.2s}
.toggle-on{background:#ef4444;color:#fff}.toggle-on:hover{background:#dc2626}.toggle-off{background:#10b981;color:#fff}.toggle-off:hover{background:#059669}
.btn{padding:12px 24px;border-radius:12px;border:none;cursor:pointer;font-weight:600;display:inline-flex;align-items:center;gap:8px;transition:.3s;font-size:1em}
.btn-primary{background:linear-gradient(135deg,#3b82f6,#2563eb);color:#fff}.btn-primary:hover{transform:scale(1.02);box-shadow:0 8px 25px #3b82f640}
.btn-danger{background:linear-gradient(135deg,#ef4444,#dc2626);color:#fff}.btn-success{background:linear-gradient(135deg,#10b981,#059669);color:#fff}
.chat-container{background:rgba(30,41,59,.9);border-radius:20px;border:1px solid #334155;overflow:hidden;margin-bottom:30px}
.chat-header{padding:20px;background:linear-gradient(135deg,#1e3a5f,#2d3748);border-bottom:1px solid #334155;display:flex;align-items:center;gap:15px}
.chat-messages{height:350px;overflow-y:auto;padding:20px}.message{max-width:85%;margin-bottom:15px;padding:14px 18px;border-radius:16px;line-height:1.6;white-space:pre-wrap}
.msg-ai{background:linear-gradient(135deg,#1e3a5f,#2d4a6f);border:1px solid #3b82f6;margin-right:auto;border-bottom-left-radius:4px}
.msg-user{background:linear-gradient(135deg,#4f46e5,#6366f1);margin-left:auto;border-bottom-right-radius:4px}
.chat-input-area{display:flex;gap:10px;padding:20px;border-top:1px solid #334155;background:rgba(15,23,42,.5)}
.chat-input{flex:1;padding:15px;border-radius:12px;border:2px solid #334155;background:#0f172a;color:#f1f5f9;font-size:1em}
.chat-input:focus{outline:none;border-color:#3b82f6}
.sys-info{background:rgba(30,41,59,.9);border-radius:16px;padding:20px;border:1px solid #334155;margin-bottom:30px}
.sys-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:15px}
.sys-item{display:flex;align-items:center;gap:10px;padding:10px;background:rgba(15,23,42,.5);border-radius:10px}
.quick-btns{display:flex;flex-wrap:wrap;gap:10px;justify-content:center;margin:20px 0}
.tools-section{background:rgba(30,41,59,.9);border-radius:20px;padding:25px;border:1px solid #334155;margin-bottom:30px}
.pw-container{display:flex;gap:10px;margin-bottom:15px}
.pw-input{flex:1;padding:12px;border-radius:10px;border:2px solid #334155;background:#0f172a;color:#f1f5f9;font-size:1em}
.pw-meter{height:8px;border-radius:4px;margin:10px 0;background:#334155}.pw-fill{height:100%;border-radius:4px;transition:.3s}
.activity-list{max-height:300px;overflow-y:auto}
.activity-item{display:flex;gap:15px;padding:12px;border-radius:10px;margin-bottom:8px;background:rgba(15,23,42,.5)}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}.loading{animation:pulse 1.5s infinite}
</style>
</head>
<body>
<div class="container">
<div class="header">
<h1>🛡️ AI Security Dashboard</h1>
<p style="color:#94a3b8;margin-top:8px">ระบบป้องกัน Hacker อัจฉริยะ</p>
<div class="ai-badge"><span style="font-size:1.5em">${aiInfo.icon}</span><span>AI: ${aiInfo.name}</span></div>
</div>

<!-- System Info -->
<div class="sys-info">
<h3 style="margin-bottom:15px">📊 ข้อมูลเครื่อง: ${sysInfo.hostname}</h3>
<div class="sys-grid">
<div class="sys-item"><span>💻</span><div><small style="color:#94a3b8">OS</small><div>${sysInfo.os || 'N/A'}</div></div></div>
<div class="sys-item"><span>🌐</span><div><small style="color:#94a3b8">IP</small><div>${sysInfo.ip || 'N/A'}</div></div></div>
<div class="sys-item"><span>��</span><div><small style="color:#94a3b8">RAM</small><div>${sysInfo.memUsed || 'N/A'}/${sysInfo.memTotal || 'N/A'}</div></div></div>
<div class="sys-item"><span>💿</span><div><small style="color:#94a3b8">Disk</small><div>${sysInfo.diskUsed || 'N/A'}/${sysInfo.diskTotal || 'N/A'} (${sysInfo.diskPercent || 'N/A'})</div></div></div>
<div class="sys-item"><span>⏰</span><div><small style="color:#94a3b8">Uptime</small><div>${sysInfo.uptime || 'N/A'}</div></div></div>
</div>
</div>

<!-- Score -->
<div style="text-align:center;margin-bottom:30px">
<div class="score-ring">
<svg width="150" height="150"><circle cx="75" cy="75" r="65" fill="none" stroke="#334155" stroke-width="12"/><circle cx="75" cy="75" r="65" fill="none" stroke="${score.color}" stroke-width="12" stroke-dasharray="${score.value * 4.08} 408" stroke-linecap="round"/></svg>
<div class="score-value" style="color:${score.color}">${score.value}</div>
</div>
<div style="font-size:1.3em;font-weight:600">${score.label}</div>
</div>

<!-- Quick Actions -->
<div class="quick-btns">
<button class="btn btn-primary" onclick="fixAll()">🔧 แก้ไขทั้งหมด</button>
<button class="btn btn-success" onclick="refresh()">🔄 รีเฟรช</button>
<button class="btn btn-danger" onclick="analyzeAttacks()">🎯 วิเคราะห์การโจมตี</button>
</div>

<!-- Status Cards - ภาษาไทยทั้งหมด -->
<div class="grid">
<div class="card">
<div class="card-header"><span class="card-icon">🔥</span><span class="status-badge ${status.firewall.on?'status-on':'status-off'}">${status.firewall.on?'เปิด':'ปิด'}</span></div>
<h3>Firewall (UFW)</h3>
<p style="color:#94a3b8;margin:10px 0">${status.firewall.detail}</p>
<button class="toggle-btn ${status.firewall.on?'toggle-on':'toggle-off'}" onclick="toggleFirewall(${!status.firewall.on})">${status.firewall.on?'กดเพื่อปิด':'กดเพื่อเปิด'}</button>
</div>
<div class="card">
<div class="card-header"><span class="card-icon">🚫</span><span class="status-badge ${status.fail2ban.on?'status-on':status.fail2ban.installed?'status-warn':'status-off'}">${status.fail2ban.on?'เปิด':status.fail2ban.installed?'หยุด':'ไม่ได้ติดตั้ง'}</span></div>
<h3>Fail2Ban</h3>
<p style="color:#94a3b8;margin:10px 0">${status.fail2ban.detail}</p>
<button class="toggle-btn ${status.fail2ban.on?'toggle-on':'toggle-off'}" onclick="toggleFail2ban(${!status.fail2ban.on})">${status.fail2ban.on?'กดเพื่อปิด':status.fail2ban.installed?'กดเพื่อเปิด':'กดเพื่อติดตั้ง'}</button>
</div>
<div class="card">
<div class="card-header"><span class="card-icon">📦</span><span class="status-badge ${status.updates.count<=5?'status-on':'status-warn'}">${status.updates.count<=5?'อัปเดตแล้ว':status.updates.count+' รอ'}</span></div>
<h3>ซอฟต์แวร์อัปเดต</h3>
<p style="color:#94a3b8;margin:10px 0">${status.updates.count<=5?'เป็นเวอร์ชันล่าสุด':'มี '+status.updates.count+' รายการรอ'}</p>
<button class="toggle-btn toggle-off" onclick="updateSystem()">กดเพื่ออัปเดต</button>
</div>
<div class="card">
<div class="card-header"><span class="card-icon">🚪</span><span class="status-badge ${status.ports.safe?'status-on':'status-off'}">${status.ports.safe?'ปลอดภัย':'อันตราย'}</span></div>
<h3>Port อันตราย</h3>
<p style="color:#94a3b8;margin:10px 0">${status.ports.safe?'ไม่พบ Port อันตราย':'เปิดอยู่: '+status.ports.dangerous.join(', ')}</p>
${!status.ports.safe?'<button class="toggle-btn toggle-off" onclick="blockPorts()">กดเพื่อบล็อก</button>':''}
</div>
<div class="card">
<div class="card-header"><span class="card-icon">🦠</span><span class="status-badge ${status.processes.safe?'status-on':'status-off'}">${status.processes.safe?'ปลอดภัย':'พบมัลแวร์'}</span></div>
<h3>Malware</h3>
<p style="color:#94a3b8;margin:10px 0">${status.processes.safe?'ไม่พบโปรแกรมอันตราย':'พบ: '+status.processes.suspicious.join(', ')}</p>
${!status.processes.safe?'<button class="toggle-btn toggle-on" onclick="killProcess()">กดเพื่อหยุด</button>':''}
</div>
</div>

<!-- AI Chat -->
<div class="chat-container">
<div class="chat-header"><span style="font-size:2em">${aiInfo.icon}</span><div><h3>AI Security Assistant</h3><small style="color:#94a3b8">ถามอะไรก็ได้เกี่ยวกับความปลอดภัยเครื่องนี้</small></div></div>
<div class="chat-messages" id="chatBox"><div class="message msg-ai">👋 สวัสดี! ฉันเป็น AI สำหรับ ${sysInfo.hostname}\n\n��️ เครื่องนี้: ${sysInfo.hostname}\n🌐 IP: ${sysInfo.ip}\n\nถามฉันได้เลยว่า:\n• "ระบบปลอดภัยไหม"\n• "มีใครโจมตีไหม"\n• "IP เครื่องคืออะไร"</div></div>
<div class="chat-input-area">
<input type="text" class="chat-input" id="chatInput" placeholder="ถามคำถามเกี่ยวกับความปลอดภัย..." onkeypress="if(event.key==='Enter')sendChat()">
<button class="btn btn-primary" onclick="sendChat()">📤 ส่ง</button>
</div>
</div>

<!-- Tools -->
<div class="tools-section">
<h3 style="margin-bottom:20px">🔐 ตรวจสอบรหัสผ่าน</h3>
<div class="pw-container">
<input type="text" class="pw-input" id="pwInput" placeholder="พิมพ์รหัสผ่านเพื่อตรวจสอบ..." oninput="checkPassword()">
<button class="btn btn-success" onclick="generatePassword()">🎲 สุ่ม</button>
</div>
<div class="pw-meter"><div class="pw-fill" id="pwFill" style="width:0%"></div></div>
<div id="pwResult"></div>
</div>

<!-- Activity Log -->
<div class="tools-section">
<h3 style="margin-bottom:20px">📜 ประวัติการทำงาน</h3>
<div class="activity-list" id="activityList">${actionLogs.map(l=>'<div class="activity-item"><span>'+l.time+'</span><span>'+l.action+'</span><span style="color:'+(l.status==='success'?'#10b981':l.status==='failed'?'#ef4444':'#f59e0b')+'">'+l.detail+'</span></div>').join('')||'<p style="color:#94a3b8">ยังไม่มีกิจกรรม</p>'}</div>
</div>
</div>

<script>
async function api(path,body){const r=await fetch('/api/'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body||{})});return r.json();}
function addMsg(text,isUser){const box=document.getElementById('chatBox');const d=document.createElement('div');d.className='message '+(isUser?'msg-user':'msg-ai');d.textContent=text;box.appendChild(d);box.scrollTop=box.scrollHeight;}
async function sendChat(){const inp=document.getElementById('chatInput');const msg=inp.value.trim();if(!msg)return;addMsg(msg,true);inp.value='';addMsg('🤔 กำลังคิด...',false);const r=await api('chat',{message:msg});document.getElementById('chatBox').lastChild.textContent=r.response||'❌ เกิดข้อผิดพลาด';}
async function fixAll(){if(!confirm('ต้องการแก้ไขทั้งหมด?'))return;const r=await api('action',{action:'fixAll'});alert(r.message);location.reload();}
function refresh(){location.reload();}
async function toggleFirewall(enable){const r=await api('action',{action:enable?'enableFirewall':'disableFirewall'});alert(r.message);location.reload();}
async function toggleFail2ban(enable){const r=await api('action',{action:enable?'startFail2ban':'stopFail2ban'});alert(r.message);location.reload();}
async function updateSystem(){if(!confirm('อัปเดตระบบ?'))return;alert('กำลังอัปเดต...');const r=await api('action',{action:'updateSystem'});alert(r.message);location.reload();}
async function blockPorts(){const r=await api('action',{action:'blockAllDangerousPorts'});alert(r.message);location.reload();}
async function killProcess(){const r=await api('action',{action:'killAllSuspicious'});alert(r.message);location.reload();}
async function analyzeAttacks(){addMsg('วิเคราะห์การโจมตีล่าสุด',true);const r=await api('analyze-attacks');addMsg(r.message||'❌ เกิดข้อผิดพลาด',false);}
function checkPassword(){const pw=document.getElementById('pwInput').value;if(!pw){document.getElementById('pwFill').style.width='0%';document.getElementById('pwResult').innerHTML='';return;}
fetch('/api/check-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})}).then(r=>r.json()).then(d=>{document.getElementById('pwFill').style.width=d.score+'%';document.getElementById('pwFill').style.background=d.level.color;document.getElementById('pwResult').innerHTML='<p style="color:'+d.level.color+';font-weight:600">'+d.level.text+' ('+d.score+'/100)</p>'+(d.tips.length?'<p style="margin-top:10px">'+d.tips.join('<br>')+'</p>':'');});}
function generatePassword(){fetch('/api/generate-password').then(r=>r.json()).then(d=>{document.getElementById('pwInput').value=d.password;checkPassword();});}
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
                const status = getSecurityStatus();
                const score = calcScore(status);
                res.end(JSON.stringify({ status, score, aiProvider: ai.activeProvider, logs: actionLogs }));
            }
            else if (url.pathname === '/api/chat') {
                const response = await ai.smartChat(data.message || '');
                res.end(JSON.stringify({ response }));
            }
            else if (url.pathname === '/api/action') {
                const action = actions[data.action];
                if (action) {
                    const result = await action();
                    res.end(JSON.stringify(result));
                } else {
                    res.end(JSON.stringify({ success: false, message: 'Unknown action' }));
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
            else if (url.pathname === '/api/system-info') {
                res.end(JSON.stringify({ sysInfo: getSystemInfo(), logs: getRecentLogs(), network: getNetworkInfo() }));
            }
            else { res.end(JSON.stringify({ error: 'Not found' })); }
        });
        return;
    }
    
    if (url.pathname === '/' || url.pathname === '/index.html') {
        const status = getSecurityStatus();
        const score = calcScore(status);
        const aiInfo = ai.getInfo();
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(getHTML(status, score, aiInfo));
        return;
    }
    
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not Found');
}).listen(PORT, async () => {
    await ai.init();
    const sysInfo = getSystemInfo();
    console.log(`
╔══════════════════════════════════════════════════════════╗
║    ��️  AI Security Dashboard v2 - SMART AI 🧠           ║
╠══════════════════════════════════════════════════════════╣
║  🖥️  Host: ${sysInfo.hostname.padEnd(44)}║
║  🌐  IP: ${sysInfo.ip.padEnd(46)}║
║  🔗  http://localhost:${PORT}                              ║
║  🔗  http://${sysInfo.ip}:${PORT}                          ║
╠══════════════════════════════════════════════════════════╣
║  ✅ AI จะตอบจากข้อมูลจริงของเครื่องนี้!                       ║
╚══════════════════════════════════════════════════════════╝
`);
});
