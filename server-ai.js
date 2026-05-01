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
        if (key && !key.startsWith('#')) {
            process.env[key.trim()] = vals.join('=').trim();
        }
    });
}

const PORT = process.env.PORT || 8888;
let actionLogs = [];

function addLog(action, status, detail) {
    actionLogs.unshift({ time: new Date().toLocaleString('th-TH'), action, status, detail });
    if (actionLogs.length > 50) actionLogs.pop();
}

class AIEngine {
    constructor() {
        this.mode = process.env.AI_MODE || 'auto';
        this.activeProvider = null;
    }

    async init() {
        if (this.mode !== 'auto') {
            this.activeProvider = this.mode;
            return;
        }
        try {
            const res = await this.httpReq('http://localhost:11434/api/tags', 'GET');
            if (res && res.models) { this.activeProvider = 'ollama'; console.log('🧠 AI: Ollama'); return; }
        } catch (e) {}
        if (process.env.ANTHROPIC_API_KEY) { this.activeProvider = 'claude'; console.log('🧠 AI: Claude'); return; }
        if (process.env.OPENAI_API_KEY) { this.activeProvider = 'openai'; console.log('🧠 AI: OpenAI'); return; }
        this.activeProvider = 'rules'; console.log('🧠 AI: Rule-based');
    }

    httpReq(url, method, data = null, headers = {}) {
        return new Promise((resolve, reject) => {
            const urlObj = new URL(url);
            const lib = urlObj.protocol === 'https:' ? https : http;
            const opts = { hostname: urlObj.hostname, port: urlObj.port || (urlObj.protocol === 'https:' ? 443 : 80), path: urlObj.pathname, method, headers: { 'Content-Type': 'application/json', ...headers } };
            const req = lib.request(opts, res => { let b = ''; res.on('data', c => b += c); res.on('end', () => { try { resolve(JSON.parse(b)); } catch { resolve(b); } }); });
            req.on('error', reject);
            req.setTimeout(30000, () => { req.destroy(); reject(new Error('Timeout')); });
            if (data) req.write(JSON.stringify(data));
            req.end();
        });
    }

    async chat(prompt, sys = '') {
        const fullSys = 'คุณเป็นผู้เชี่ยวชาญความปลอดภัยไซเบอร์ ตอบภาษาไทย สั้นกระชับ ' + sys;
        try {
            if (this.activeProvider === 'ollama') return await this.chatOllama(prompt, fullSys);
            if (this.activeProvider === 'claude') return await this.chatClaude(prompt, fullSys);
            if (this.activeProvider === 'openai') return await this.chatOpenAI(prompt, fullSys);
            return this.ruleResponse(prompt);
        } catch (e) { console.error('AI Error:', e.message); return this.ruleResponse(prompt); }
    }

    async chatOllama(prompt, sys) {
        const res = await this.httpReq('http://localhost:11434/api/generate', 'POST', { model: process.env.OLLAMA_MODEL || 'llama3.2:3b', prompt: sys + '\n\nUser: ' + prompt, stream: false });
        return res.response || 'ไม่สามารถวิเคราะห์ได้';
    }

    async chatClaude(prompt, sys) {
        const res = await this.httpReq('https://api.anthropic.com/v1/messages', 'POST', { model: 'claude-3-haiku-20240307', max_tokens: 1024, system: sys, messages: [{ role: 'user', content: prompt }] }, { 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' });
        return res.content?.[0]?.text || 'ไม่สามารถวิเคราะห์ได้';
    }

    async chatOpenAI(prompt, sys) {
        const res = await this.httpReq('https://api.openai.com/v1/chat/completions', 'POST', { model: 'gpt-4o-mini', messages: [{ role: 'system', content: sys }, { role: 'user', content: prompt }], max_tokens: 1024 }, { 'Authorization': 'Bearer ' + process.env.OPENAI_API_KEY });
        return res.choices?.[0]?.message?.content || 'ไม่สามารถวิเคราะห์ได้';
    }

    ruleResponse(p) {
        const l = p.toLowerCase();
        if (l.includes('firewall') && l.includes('ปิด')) return '⚠️ อันตราย! Firewall ปิดอยู่ ควรเปิดทันที';
        if (l.includes('fail2ban')) return '🛡️ Fail2Ban ช่วยป้องกัน Brute Force ควรติดตั้งและเปิดใช้งาน';
        if (l.includes('port')) return '🚨 Port อันตรายควรปิด โดยเฉพาะ 23, 445, 3389';
        return '🤖 ระบบ Rule-based - ติดตั้ง Ollama หรือใส่ API Key เพื่อใช้ AI';
    }

    async analyzeStatus(status) {
        const prompt = 'วิเคราะห์สถานะความปลอดภัย:\n- Firewall: ' + (status.firewall.on ? 'เปิด' : 'ปิด') + '\n- Fail2Ban: ' + (status.fail2ban.on ? 'เปิด' : 'ปิด') + '\n- Updates: ' + status.updates.count + ' รายการ\n- Port อันตราย: ' + (status.ports.dangerous.length > 0 ? status.ports.dangerous.join(',') : 'ไม่มี') + '\n- Process น่าสงสัย: ' + (status.processes.suspicious.length > 0 ? status.processes.suspicious.join(',') : 'ไม่มี') + '\n\nสรุปสั้นๆ และบอกสิ่งที่ต้องแก้ไขเร่งด่วน';
        return await this.chat(prompt);
    }

    async analyzeAttacks() {
        try {
            const logs = execSync('grep "Failed password" /var/log/auth.log 2>/dev/null | tail -50 || echo ""', { encoding: 'utf-8' });
            if (!logs.trim()) return { safe: true, message: '✅ ไม่พบการโจมตี', attacks: [] };
            const ips = {}; let m; const re = /from\s+(\d+\.\d+\.\d+\.\d+)/g;
            while ((m = re.exec(logs)) !== null) ips[m[1]] = (ips[m[1]] || 0) + 1;
            const attacks = Object.entries(ips).map(([ip, count]) => ({ ip, count })).sort((a, b) => b.count - a.count).slice(0, 10);
            if (attacks.length === 0) return { safe: true, message: '✅ ไม่พบการโจมตี', attacks: [] };
            const analysis = await this.chat('วิเคราะห์การโจมตี Brute Force:\n' + attacks.map(a => 'IP ' + a.ip + ': ' + a.count + ' ครั้ง').join('\n'));
            return { safe: attacks[0]?.count < 5, message: analysis, attacks };
        } catch (e) { return { safe: true, message: '⚠️ ไม่สามารถอ่าน log ได้', attacks: [] }; }
    }

    getInfo() {
        const p = { ollama: { name: 'Ollama', icon: '🏠', color: '#10b981' }, claude: { name: 'Claude', icon: '🤖', color: '#8b5cf6' }, openai: { name: 'OpenAI', icon: '🧠', color: '#10a37f' }, rules: { name: 'Rule-based', icon: '📋', color: '#6b7280' } };
        return p[this.activeProvider] || p.rules;
    }
}

const ai = new AIEngine();

function runCmd(cmd) {
    return new Promise(resolve => {
        exec(cmd, { timeout: 120000 }, (err, stdout, stderr) => resolve(err ? { success: false, error: err.message, output: stderr || stdout } : { success: true, output: stdout || stderr }));
    });
}

async function getStatus() {
    const s = { firewall: { on: false, detail: '' }, fail2ban: { on: false, installed: false, detail: '' }, updates: { count: 0 }, ports: { dangerous: [], safe: true }, processes: { suspicious: [], safe: true } };
    try { const u = execSync('ufw status 2>/dev/null', { encoding: 'utf-8' }); s.firewall.on = u.includes('Status: active'); s.firewall.detail = s.firewall.on ? 'เปิด' : 'ปิด'; } catch (e) { s.firewall.detail = 'ไม่ได้ติดตั้ง'; }
    try { execSync('which fail2ban-client 2>/dev/null'); s.fail2ban.installed = true; const f = execSync('systemctl is-active fail2ban 2>/dev/null', { encoding: 'utf-8' }); s.fail2ban.on = f.trim() === 'active'; s.fail2ban.detail = s.fail2ban.on ? 'เปิด' : 'ปิด'; } catch (e) { s.fail2ban.detail = 'ไม่ได้ติดตั้ง'; }
    try { const u = execSync('apt list --upgradable 2>/dev/null | wc -l', { encoding: 'utf-8' }); s.updates.count = Math.max(0, parseInt(u.trim()) - 1); } catch (e) {}
    const dp = [23, 135, 139, 445, 3389];
    try { const n = execSync('netstat -tuln 2>/dev/null || ss -tuln', { encoding: 'utf-8' }); dp.forEach(p => { if (n.includes(':' + p + ' ')) { s.ports.dangerous.push(p); s.ports.safe = false; } }); } catch (e) {}
    const mal = ['xmrig', 'cryptominer', 'minerd', 'kinsing'];
    try { const ps = execSync('ps aux 2>/dev/null', { encoding: 'utf-8' }).toLowerCase(); mal.forEach(m => { if (ps.includes(m) && !PROTECTED_PROCESSES.some(pp => m.includes(pp))) { s.processes.suspicious.push(m); s.processes.safe = false; } }); } catch (e) {}
    return s;
}

const actions = {
    enableFirewall: async () => { addLog('เปิด Firewall', 'running', '...'); const r = await runCmd('echo "y" | sudo ufw enable'); addLog('เปิด Firewall', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ เปิด Firewall สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    installFail2ban: async () => { addLog('ติดตั้ง Fail2Ban', 'running', '...'); await runCmd('apt-get update'); const r = await runCmd('apt-get install -y fail2ban'); if (r.success) await runCmd('systemctl enable fail2ban && systemctl start fail2ban'); addLog('ติดตั้ง Fail2Ban', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ ติดตั้ง Fail2Ban สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    startFail2ban: async () => { const r = await runCmd('systemctl start fail2ban'); addLog('เปิด Fail2Ban', r.success ? 'success' : 'failed', r.success ? '✅' : r.error); return { success: r.success, message: r.success ? '✅ เปิด Fail2Ban สำเร็จ!' : '❌ ไม่สำเร็จ' }; },
    blockAllDangerousPorts: async () => { for (const p of [23, 135, 139, 445, 3389]) { if (PROTECTED_PORTS.includes(p)) continue; await runCmd('ufw deny ' + p); } addLog('บล็อก Port', 'success', '✅'); return { success: true, message: '✅ บล็อก Port อันตรายสำเร็จ!' }; },
    killAllSuspicious: async () => { for (const m of ['xmrig', 'cryptominer', 'minerd', 'kinsing']) { if (PROTECTED_PROCESSES.some(pp => m.includes(pp))) continue; await runCmd('pkill -9 -f ' + m); } addLog('หยุด Process', 'success', '✅'); return { success: true, message: '✅ หยุด Process น่าสงสัยสำเร็จ!' }; },
    updateSystem: async () => { addLog('อัปเดต', 'running', '...'); await runCmd('apt-get update'); await runCmd('apt-get upgrade -y'); addLog('อัปเดต', 'success', '✅'); return { success: true, message: '✅ อัปเดตระบบสำเร็จ!' }; },
    fixAll: async () => { const s = await getStatus(); let f = 0; if (!s.firewall.on) { await actions.enableFirewall(); f++; } if (!s.fail2ban.installed) { await actions.installFail2ban(); f++; } else if (!s.fail2ban.on) { await actions.startFail2ban(); f++; } if (!s.ports.safe) { await actions.blockAllDangerousPorts(); f++; } if (!s.processes.safe) { await actions.killAllSuspicious(); f++; } return { success: true, message: '✅ แก้ไข ' + f + ' รายการสำเร็จ!' }; }
};

function checkPw(pw) {
    let score = 0; const tips = [];
    if (pw.length >= 8) score += 20; else tips.push('❌ ควรมีอย่างน้อย 8 ตัว');
    if (pw.length >= 12) score += 10; if (pw.length >= 16) score += 10;
    if (/[a-z]/.test(pw)) score += 15; else tips.push('❌ ควรมีตัวพิมพ์เล็ก');
    if (/[A-Z]/.test(pw)) score += 15; else tips.push('❌ ควรมีตัวพิมพ์ใหญ่');
    if (/[0-9]/.test(pw)) score += 15; else tips.push('❌ ควรมีตัวเลข');
    if (/[^a-zA-Z0-9]/.test(pw)) score += 15; else tips.push('❌ ควรมีอักขระพิเศษ');
    if (['password', '123456', 'qwerty'].some(c => pw.toLowerCase().includes(c))) { score -= 30; tips.push('❌ รหัสผ่านง่ายเกินไป!'); }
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

function getHTML() {
    const info = ai.getInfo();
    return '<!DOCTYPE html><html lang="th"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>🛡️ AI Security Dashboard</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:Segoe UI,sans-serif;background:linear-gradient(135deg,#0f0f1a,#1a1a2e);min-height:100vh;color:#fff}.container{max-width:1000px;margin:0 auto;padding:20px}header{text-align:center;padding:20px 0}header h1{font-size:2.2em}header h1 span{color:#00ff88}.ai-badge{display:inline-flex;align-items:center;gap:8px;background:rgba(255,255,255,.1);padding:8px 16px;border-radius:20px;font-size:.9em;margin-top:10px}.ai-badge .dot{width:8px;height:8px;border-radius:50%;background:' + info.color + ';animation:pulse 2s infinite}@keyframes pulse{0%,100%{opacity:1}50%{opacity:.5}}.tabs{display:flex;justify-content:center;gap:8px;margin:20px 0;flex-wrap:wrap}.tab-btn{padding:10px 20px;border:none;border-radius:10px;cursor:pointer;background:rgba(255,255,255,.1);color:#fff;font-weight:700;transition:all .3s}.tab-btn.active{background:#00ff88;color:#000}.tab-panel{display:none}.tab-panel.active{display:block}.score-card{background:rgba(255,255,255,.05);border-radius:20px;padding:25px;margin:15px 0;text-align:center;border:2px solid rgba(255,255,255,.1)}.score-big{font-size:4em;font-weight:700}.score-label{font-size:1.2em;margin-top:5px}.ai-insight{background:linear-gradient(135deg,rgba(139,92,246,.2),rgba(16,185,129,.2));border-radius:15px;padding:20px;margin:15px 0;border:1px solid rgba(139,92,246,.3)}.ai-insight h3{color:#a78bfa;margin-bottom:10px}.ai-insight .content{line-height:1.6;white-space:pre-wrap}.btn-row{display:flex;gap:10px;justify-content:center;flex-wrap:wrap;margin:15px 0}.btn{padding:12px 24px;border:none;border-radius:10px;cursor:pointer;font-weight:700;transition:all .3s}.btn:disabled{opacity:.6;cursor:wait}.btn-primary{background:#00ff88;color:#000}.btn-fix{background:linear-gradient(135deg,#667eea,#764ba2);color:#fff;font-size:1.1em;padding:15px 30px}.status-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:15px;margin:20px 0}.status-card{background:rgba(255,255,255,.05);border-radius:15px;padding:20px;border:2px solid rgba(255,255,255,.1)}.status-header{display:flex;align-items:center;gap:10px;margin-bottom:12px}.status-icon{font-size:1.8em}.status-name{font-weight:700;flex:1}.status-badge{padding:5px 15px;border-radius:20px;font-weight:700;font-size:.85em}.status-detail{color:#aaa;font-size:.9em;margin:8px 0}.btn-action{width:100%;padding:12px;border:none;border-radius:10px;cursor:pointer;font-weight:700;margin-top:10px}.btn-action.fix{background:#00ff88;color:#000}.btn-action.safe{background:rgba(16,185,129,.2);color:#10b981;border:2px solid #10b981}.chat-container{background:rgba(0,0,0,.3);border-radius:15px;padding:20px;margin:15px 0}.chat-messages{max-height:400px;overflow-y:auto;margin-bottom:15px}.chat-msg{margin:10px 0;padding:12px 16px;border-radius:12px;max-width:85%}.chat-msg.user{background:#00ff88;color:#000;margin-left:auto}.chat-msg.ai{background:rgba(139,92,246,.3)}.chat-input-row{display:flex;gap:10px}.chat-input{flex:1;padding:12px;border:2px solid #333;border-radius:10px;background:rgba(0,0,0,.3);color:#fff;font-size:1em}.attack-list{background:rgba(0,0,0,.3);border-radius:15px;padding:20px;margin:15px 0}.attack-item{display:flex;justify-content:space-between;padding:12px;border-bottom:1px solid rgba(255,255,255,.1)}.attack-ip{font-family:monospace;color:#ff6b6b}.attack-count{background:#ff4757;padding:4px 12px;border-radius:15px}.logs-section{background:rgba(0,0,0,.3);border-radius:15px;padding:20px}.log-item{display:flex;gap:10px;padding:10px;border-bottom:1px solid rgba(255,255,255,.1);font-size:.9em}.log-time{color:#666;min-width:150px}.log-status{padding:2px 10px;border-radius:10px;font-size:.8em}.log-status.success{background:#10b981;color:#000}.log-status.failed{background:#ef4444}.tool-card{background:rgba(255,255,255,.05);border-radius:15px;padding:25px;margin:15px 0}.tool-card h3{color:#00ff88;margin-bottom:15px}.input-box{width:100%;padding:12px;border:2px solid #333;border-radius:8px;background:rgba(0,0,0,.3);color:#fff;font-size:1em;margin:10px 0}.pw-result{background:rgba(0,0,0,.3);border-radius:10px;padding:15px;margin-top:15px}.spinner{width:30px;height:30px;border:3px solid #333;border-top-color:#00ff88;border-radius:50%;animation:spin 1s linear infinite;margin:20px auto}@keyframes spin{to{transform:rotate(360deg)}}.toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);padding:15px 30px;border-radius:10px;font-weight:700;z-index:1000}.toast.success{background:#10b981;color:#000}.toast.error{background:#ef4444}.hidden{display:none!important}footer{text-align:center;padding:30px;color:#555}</style></head><body><div class="container"><header><h1>🛡️ AI Security <span>Dashboard</span></h1><p style="color:#888">ระบบรักษาความปลอดภัยอัจฉริยะ</p><div class="ai-badge"><span class="dot"></span><span>' + info.icon + ' ' + info.name + '</span></div></header><div class="tabs"><button class="tab-btn active" onclick="showTab(\'dashboard\')">📊 Dashboard</button><button class="tab-btn" onclick="showTab(\'ai\')">🤖 AI Chat</button><button class="tab-btn" onclick="showTab(\'attacks\')">🚨 การโจมตี</button><button class="tab-btn" onclick="showTab(\'logs\')">📜 ประวัติ</button><button class="tab-btn" onclick="showTab(\'tools\')">🔐 เครื่องมือ</button></div><div id="tab-dashboard" class="tab-panel active"><div class="score-card" id="scoreCard"><div class="score-big" id="scoreBig">--</div><div class="score-label" id="scoreLabel">กำลังตรวจสอบ...</div></div><div class="ai-insight" id="aiInsight"><h3>🧠 AI วิเคราะห์</h3><div class="content" id="aiContent">กำลังวิเคราะห์...</div></div><div class="btn-row"><button class="btn btn-primary" onclick="scanNow()">🔍 ตรวจสอบใหม่</button><button class="btn btn-fix" onclick="fixAll()" id="btnFixAll">🔧 แก้ไขทั้งหมดอัตโนมัติ</button></div><h3 style="margin:25px 0 15px;text-align:center">📊 สถานะระบบ</h3><div class="status-grid" id="statusGrid"><div style="text-align:center;padding:30px"><div class="spinner"></div></div></div></div><div id="tab-ai" class="tab-panel"><div class="chat-container"><h3 style="color:#a78bfa;margin-bottom:15px">💬 AI Security Assistant</h3><p style="color:#888;margin-bottom:15px">ถามอะไรก็ได้เกี่ยวกับความปลอดภัย</p><div class="chat-messages" id="chatMessages"><div class="chat-msg ai">สวัสดีครับ! ผมคือ AI Security Assistant 🛡️</div></div><div class="chat-input-row"><input type="text" class="chat-input" id="chatInput" placeholder="พิมพ์คำถาม..." onkeypress="if(event.key===\'Enter\')sendChat()"><button class="btn btn-primary" onclick="sendChat()">ส่ง</button></div></div><div class="btn-row"><button class="btn" style="background:rgba(255,255,255,.1);color:#fff" onclick="quickAsk(\'วิเคราะห์ระบบของฉัน\')">📊 วิเคราะห์ระบบ</button><button class="btn" style="background:rgba(255,255,255,.1);color:#fff" onclick="quickAsk(\'มีคนโจมตีฉันไหม\')">🚨 ตรวจการโจมตี</button></div></div><div id="tab-attacks" class="tab-panel"><div class="ai-insight"><h3>🚨 วิเคราะห์การโจมตี</h3><div class="content" id="attackContent">กำลังวิเคราะห์...</div></div><div class="attack-list"><h3 style="color:#ff6b6b;margin-bottom:15px">🔴 IP ที่พยายามโจมตี</h3><div id="attackItems"><div class="spinner"></div></div></div><button class="btn btn-primary" onclick="loadAttacks()">🔄 รีเฟรช</button></div><div id="tab-logs" class="tab-panel"><div class="logs-section"><h3 style="color:#00ff88;margin-bottom:15px">📜 ประวัติการทำงาน</h3><div id="logsContainer"><p style="color:#888;text-align:center">ยังไม่มีประวัติ</p></div></div></div><div id="tab-tools" class="tab-panel"><div class="tool-card"><h3>🔐 ตรวจสอบรหัสผ่าน</h3><input type="text" class="input-box" id="pwInput" placeholder="พิมพ์รหัสผ่าน..." oninput="checkPwUI()"><div id="pwResult" class="pw-result hidden"></div></div><div class="tool-card"><h3>🎲 สร้างรหัสผ่าน</h3><label style="color:#aaa">ความยาว:</label><input type="number" class="input-box" id="pwLen" value="16" min="8" max="32" style="width:100px;display:inline-block"><button class="btn btn-primary" onclick="genPwUI()">สร้าง</button><div id="genPwResult" class="pw-result hidden"></div></div></div><footer>🛡️ AI Security Dashboard | ' + info.icon + ' ' + info.name + '</footer></div><script>function showTab(n){document.querySelectorAll(".tab-panel").forEach(p=>p.classList.remove("active"));document.querySelectorAll(".tab-btn").forEach(b=>b.classList.remove("active"));document.getElementById("tab-"+n).classList.add("active");event.target.classList.add("active");if(n==="logs")loadLogs();if(n==="attacks")loadAttacks()}function showToast(m,t="success"){const e=document.createElement("div");e.className="toast "+t;e.textContent=m;document.body.appendChild(e);setTimeout(()=>e.remove(),3500)}async function scanNow(){document.getElementById("statusGrid").innerHTML=\'<div style="text-align:center;padding:30px"><div class="spinner"></div></div>\';document.getElementById("aiContent").textContent="กำลังวิเคราะห์...";const r=await fetch("/api/status");const d=await r.json();renderDashboard(d);const a=await fetch("/api/ai/analyze");const ad=await a.json();document.getElementById("aiContent").textContent=ad.analysis}function renderDashboard(d){const{status:s,score:sc}=d;document.getElementById("scoreBig").textContent=sc.value;document.getElementById("scoreBig").style.color=sc.color;document.getElementById("scoreLabel").textContent=sc.label;document.getElementById("scoreCard").style.borderColor=sc.color;const sys=[{id:"firewall",icon:"🔥",name:"Firewall",isOn:s.firewall.on,detail:s.firewall.detail,action:"enableFirewall",btn:"เปิด"},{id:"fail2ban",icon:"🚫",name:"Fail2Ban",isOn:s.fail2ban.on,detail:s.fail2ban.detail,action:s.fail2ban.installed?"startFail2ban":"installFail2ban",btn:s.fail2ban.installed?"เปิด":"ติดตั้ง"},{id:"updates",icon:"📦",name:"อัปเดต",isOn:s.updates.count<=5,detail:s.updates.count===0?"ล่าสุดแล้ว":s.updates.count+" รายการ",action:"updateSystem",btn:"อัปเดต"},{id:"ports",icon:"🚪",name:"Port อันตราย",isOn:s.ports.safe,detail:s.ports.safe?"ปลอดภัย":"Port "+s.ports.dangerous.join(","),action:"blockAllDangerousPorts",btn:"บล็อก"},{id:"processes",icon:"🦠",name:"โปรแกรมอันตราย",isOn:s.processes.safe,detail:s.processes.safe?"ไม่พบ":"พบ: "+s.processes.suspicious.join(","),action:"killAllSuspicious",btn:"หยุด"}];document.getElementById("statusGrid").innerHTML=sys.map(x=>\'<div class="status-card" style="border-color:\'+(x.isOn?"#10b981":"#ef4444")+\'"><div class="status-header"><span class="status-icon">\'+x.icon+\'</span><span class="status-name">\'+x.name+\'</span><span class="status-badge" style="background:\'+(x.isOn?"#10b981":"#ef4444")+\'">\'+( x.isOn?"ON":"OFF")+\'</span></div><div class="status-detail">\'+x.detail+\'</div>\'+(x.isOn?\'<button class="btn-action safe">✅ ปลอดภัย</button>\':\'<button class="btn-action fix" onclick="doAction(\\\'\'+x.action+\'\\\')">🔧 \'+x.btn+\'</button>\')+\'</div>\').join("")}async function doAction(a){showToast("⏳ กำลังทำงาน...");const r=await fetch("/api/action/"+a);const d=await r.json();showToast(d.message,d.success?"success":"error");setTimeout(scanNow,1000)}async function fixAll(){const b=document.getElementById("btnFixAll");b.disabled=true;b.textContent="⏳ กำลังแก้ไข...";const r=await fetch("/api/action/fixAll");const d=await r.json();showToast(d.message);b.disabled=false;b.textContent="🔧 แก้ไขทั้งหมดอัตโนมัติ";setTimeout(scanNow,1500)}async function sendChat(){const i=document.getElementById("chatInput");const m=i.value.trim();if(!m)return;const c=document.getElementById("chatMessages");c.innerHTML+=\'<div class="chat-msg user">\'+m+\'</div>\';i.value="";c.innerHTML+=\'<div class="chat-msg ai" id="typing">⏳ กำลังคิด...</div>\';c.scrollTop=c.scrollHeight;const r=await fetch("/api/ai/chat",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({message:m})});const d=await r.json();document.getElementById("typing").textContent=d.response;document.getElementById("typing").removeAttribute("id");c.scrollTop=c.scrollHeight}function quickAsk(q){document.getElementById("chatInput").value=q;sendChat()}async function loadAttacks(){document.getElementById("attackItems").innerHTML=\'<div class="spinner"></div>\';document.getElementById("attackContent").textContent="กำลังวิเคราะห์...";const r=await fetch("/api/ai/attacks");const d=await r.json();document.getElementById("attackContent").textContent=d.message;document.getElementById("attackItems").innerHTML=d.attacks&&d.attacks.length>0?d.attacks.map(a=>\'<div class="attack-item"><span class="attack-ip">\'+a.ip+\'</span><span class="attack-count">\'+a.count+\' ครั้ง</span></div>\').join(""):\'<p style="color:#10b981;text-align:center;padding:20px">✅ ไม่พบการโจมตี</p>\'}async function loadLogs(){const r=await fetch("/api/logs");const l=await r.json();const c=document.getElementById("logsContainer");c.innerHTML=l.length===0?\'<p style="color:#888;text-align:center">ยังไม่มีประวัติ</p>\':l.map(x=>\'<div class="log-item"><span class="log-time">\'+x.time+\'</span><span>\'+x.action+\'</span><span class="log-status \'+x.status+\'">\'+x.status+\'</span><span style="color:#888">\'+x.detail+\'</span></div>\').join("")}function checkPwUI(){const p=document.getElementById("pwInput").value;if(!p){document.getElementById("pwResult").classList.add("hidden");return}fetch("/api/password/check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:p})}).then(r=>r.json()).then(d=>{const e=document.getElementById("pwResult");e.classList.remove("hidden");e.innerHTML=\'<div style="font-size:1.5em;text-align:center;color:\'+d.level.color+\'">\'+d.level.text+\' (\'+d.score+\'/100)</div><ul style="list-style:none;margin-top:10px">\'+d.tips.map(t=>"<li>"+t+"</li>").join("")+\'</ul>\'})}function genPwUI(){const l=document.getElementById("pwLen").value||16;fetch("/api/password/generate?length="+l).then(r=>r.json()).then(d=>{const e=document.getElementById("genPwResult");e.classList.remove("hidden");e.innerHTML=\'<code style="font-size:1.3em;color:#00ff88;word-break:break-all">\'+d.password+\'</code><br><br><button class="btn btn-primary" onclick="navigator.clipboard.writeText(\\\'\'+d.password+\'\\\').then(()=>showToast(\\\'📋 คัดลอกแล้ว!\\\'))">📋 คัดลอก</button>\'})}scanNow();</script></body></html>';
}

const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://' + req.headers.host);
    const p = url.pathname;
    res.setHeader('Access-Control-Allow-Origin', '*');
    if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
    if (p === '/' || p === '/index.html') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }); return res.end(getHTML()); }
    if (p === '/api/status') { const s = await getStatus(); const sc = calcScore(s); res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ status: s, score: sc })); }
    if (p === '/api/logs') { res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(actionLogs)); }
    if (p.startsWith('/api/action/')) { const a = p.split('/').pop(); if (actions[a]) { const r = await actions[a](); res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(r)); } }
    if (p === '/api/ai/analyze') { const s = await getStatus(); const a = await ai.analyzeStatus(s); res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ analysis: a })); }
    if (p === '/api/ai/chat') { let b = ''; req.on('data', c => b += c); req.on('end', async () => { try { const { message } = JSON.parse(b); const r = await ai.chat(message); res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ response: r })); } catch (e) { res.writeHead(400); res.end(JSON.stringify({ error: e.message })); } }); return; }
    if (p === '/api/ai/attacks') { const r = await ai.analyzeAttacks(); res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify(r)); }
    if (p === '/api/password/check') { let b = ''; req.on('data', c => b += c); req.on('end', () => { const { password } = JSON.parse(b || '{}'); res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(checkPw(password || ''))); }); return; }
    if (p === '/api/password/generate') { const l = parseInt(url.searchParams.get('length')) || 16; res.writeHead(200, { 'Content-Type': 'application/json' }); return res.end(JSON.stringify({ password: genPw(l) })); }
    res.writeHead(404); res.end('Not Found');
});

(async () => {
    await ai.init();
    server.listen(PORT, () => {
        console.log('\n╔════════════════════════════════════════════════════════════════════╗');
        console.log('║   🛡️  AI Security Dashboard พร้อมใช้งาน!                          ║');
        console.log('╠════════════════════════════════════════════════════════════════════╣');
        console.log('║   🌐 เปิด Browser: http://localhost:' + PORT + '                         ║');
        console.log('║   🧠 AI: ' + ai.getInfo().name.padEnd(15) + '                                 ║');
        console.log('║   ⚠️  ต้องรันด้วย sudo เพื่อให้ปุ่มทำงานได้                        ║');
        console.log('╚════════════════════════════════════════════════════════════════════╝\n');
    });
})();
