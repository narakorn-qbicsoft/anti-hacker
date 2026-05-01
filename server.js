const http = require('http');
const { execSync, exec } = require('child_process');
const crypto = require('crypto');
const PORT = 8888;

// 🛡️ Protected Apps - ห้าม block port และห้าม kill process ของแอปเหล่านี้
const PROTECTED_APPS = [
    { name: "ai-document", port: 8742, process: "AI-Document" },
    { name: "ai-chat-demo", port: 5000, process: "AI-Chat-Demo" },
    { name: "ai-addproduct", port: 3009, process: "ai-addproduct" },
    { name: "ocp", port: 6443, process: "ocp" },
    { name: "openshift", port: 8443, process: "openshift" },
    { name: "crio", port: 0, process: "crio" },
    { name: "kubelet", port: 10250, process: "kubelet" },
];
const PROTECTED_PORTS = PROTECTED_APPS.map(a => a.port);
const PROTECTED_PROCESSES = PROTECTED_APPS.map(a => a.process);

let actionLogs = [];
function addLog(action, status, detail) {
    actionLogs.unshift({ time: new Date().toLocaleString('th-TH'), action, status, detail });
    if (actionLogs.length > 50) actionLogs.pop();
}

function runCommand(cmd) {
    return new Promise((resolve) => {
        exec(cmd, { timeout: 120000 }, (error, stdout, stderr) => {
            if (error) resolve({ success: false, error: error.message, output: stderr || stdout });
            else resolve({ success: true, output: stdout || stderr });
        });
    });
}

async function getSystemStatus() {
    const status = {
        firewall: { on: false, detail: '' },
        fail2ban: { on: false, installed: false, detail: '' },
        updates: { count: 0 },
        ports: { dangerous: [], safe: true },
        processes: { suspicious: [], safe: true }
    };
    try {
        const ufw = execSync('ufw status 2>/dev/null', { encoding: 'utf-8' });
        status.firewall.on = ufw.includes('Status: active');
        status.firewall.detail = status.firewall.on ? 'เปิดอยู่' : 'ปิดอยู่';
    } catch (e) { status.firewall.detail = 'ไม่ได้ติดตั้ง'; }
    try {
        execSync('which fail2ban-client 2>/dev/null', { encoding: 'utf-8' });
        status.fail2ban.installed = true;
        const f2b = execSync('systemctl is-active fail2ban 2>/dev/null', { encoding: 'utf-8' });
        status.fail2ban.on = f2b.trim() === 'active';
        status.fail2ban.detail = status.fail2ban.on ? 'เปิดอยู่' : 'ติดตั้งแล้วแต่ปิด';
    } catch (e) { status.fail2ban.detail = 'ยังไม่ติดตั้ง'; }
    try {
        const updates = execSync('apt list --upgradable 2>/dev/null | wc -l', { encoding: 'utf-8' });
        status.updates.count = Math.max(0, parseInt(updates.trim()) - 1);
    } catch (e) {}
    try {
        const netstat = execSync('ss -tuln 2>/dev/null | grep LISTEN', { encoding: 'utf-8' });
        [23, 135, 139, 445, 3389].forEach(p => { if (!PROTECTED_PORTS.includes(p) && netstat.includes(':' + p + ' ')) status.ports.dangerous.push(p); });
        status.ports.safe = status.ports.dangerous.length === 0;
    } catch (e) {}
    try {
        const ps = execSync('ps aux 2>/dev/null', { encoding: 'utf-8' }).toLowerCase();
        ['cryptominer', 'xmrig', 'minerd', 'kdevtmpfsi'].forEach(n => { if (ps.includes(n) && !PROTECTED_PROCESSES.some(pp => n.includes(pp.toLowerCase()))) status.processes.suspicious.push(n); });
        status.processes.safe = status.processes.suspicious.length === 0;
    } catch (e) {}
    return status;
}

const actions = {
    enableFirewall: async () => {
        addLog('เปิด Firewall', 'running', 'กำลังเปิด...');
        const r = await runCommand('echo "y" | ufw enable');
        if (r.success || r.output.includes('active')) { addLog('เปิด Firewall', 'success', 'เปิดแล้ว!'); return { success: true, message: '✅ เปิด Firewall สำเร็จ!' }; }
        addLog('เปิด Firewall', 'failed', r.error); return { success: false, message: '❌ ไม่สำเร็จ' };
    },
    installFail2ban: async () => {
        addLog('ติดตั้ง Fail2Ban', 'running', 'กำลังติดตั้ง...');
        await runCommand('apt update && apt install -y fail2ban');
        await runCommand('systemctl enable fail2ban && systemctl start fail2ban');
        addLog('ติดตั้ง Fail2Ban', 'success', 'ติดตั้งแล้ว!');
        return { success: true, message: '✅ ติดตั้ง Fail2Ban สำเร็จ!' };
    },
    startFail2ban: async () => {
        addLog('เปิด Fail2Ban', 'running', 'กำลังเปิด...');
        await runCommand('systemctl enable fail2ban && systemctl start fail2ban');
        addLog('เปิด Fail2Ban', 'success', 'เปิดแล้ว!');
        return { success: true, message: '✅ เปิด Fail2Ban แล้ว!' };
    },
    blockAllDangerousPorts: async () => {
        const st = await getSystemStatus();
        for (const p of st.ports.dangerous) { if (PROTECTED_PORTS.includes(p)) { addLog('ข้าม Port ' + p + ' (protected app)', 'success', '🛡️'); continue; } await runCommand('ufw deny ' + p + '/tcp'); addLog('บล็อก Port ' + p, 'success', '✅'); }
        return { success: true, message: '✅ บล็อก ' + st.ports.dangerous.length + ' ports!' };
    },
    killAllSuspicious: async () => {
        const st = await getSystemStatus();
        for (const p of st.processes.suspicious) { if (PROTECTED_PROCESSES.some(pp => p.toLowerCase().includes(pp.toLowerCase()))) { addLog('ข้าม ' + p + ' (protected app)', 'success', '🛡️'); continue; } await runCommand('pkill -9 -f ' + p); addLog('หยุด ' + p, 'success', '✅'); }
        return { success: true, message: '✅ หยุดทุก process แล้ว!' };
    },
    updateSystem: async () => {
        addLog('อัปเดตระบบ', 'running', 'กำลังอัปเดต...');
        await runCommand('apt update && apt upgrade -y');
        addLog('อัปเดตระบบ', 'success', 'เสร็จแล้ว!');
        return { success: true, message: '✅ อัปเดตสำเร็จ!' };
    },
    fixAll: async () => {
        const st = await getSystemStatus();
        let f = 0;
        if (!st.firewall.on) { await actions.enableFirewall(); f++; }
        if (!st.fail2ban.installed) { await actions.installFail2ban(); f++; }
        else if (!st.fail2ban.on) { await actions.startFail2ban(); f++; }
        if (!st.ports.safe) { await actions.blockAllDangerousPorts(); f++; }
        if (!st.processes.safe) { await actions.killAllSuspicious(); f++; }
        addLog('แก้ไขทั้งหมด', 'success', 'แก้ไข ' + f + ' รายการ');
        return { success: true, message: '✅ แก้ไขทั้งหมด ' + f + ' รายการ!' };
    }
};

function checkPassword(pw) {
    const common = ['123456', 'password', 'qwerty', 'abc123', 'admin', 'root'];
    let score = 0, tips = [];
    if (pw.length >= 8) score += 20; else tips.push('❌ สั้นเกินไป');
    if (pw.length >= 12) score += 10;
    if (/[A-Z]/.test(pw)) score += 15; else tips.push('❌ เพิ่มตัวพิมพ์ใหญ่');
    if (/[a-z]/.test(pw)) score += 15; else tips.push('❌ เพิ่มตัวพิมพ์เล็ก');
    if (/[0-9]/.test(pw)) score += 15; else tips.push('❌ เพิ่มตัวเลข');
    if (/[!@#$%^&*]/.test(pw)) score += 15; else tips.push('❌ เพิ่มสัญลักษณ์');
    if (common.includes(pw.toLowerCase())) { score -= 50; tips.unshift('🚨 รหัสนี้โดนแฮกบ่อย!'); }
    score = Math.max(0, Math.min(100, score));
    const level = score >= 80 ? { text: 'แข็งแรงมาก 💪', color: '#2ed573' } : score >= 60 ? { text: 'ดี 👍', color: '#7bed9f' } : score >= 40 ? { text: 'พอใช้ 😐', color: '#ffa502' } : { text: 'อ่อนแอ 😱', color: '#ff4757' };
    return { score, level, tips };
}

function generatePassword(len = 16) {
    const chars = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%&*';
    let pw = ''; const bytes = crypto.randomBytes(len);
    for (let i = 0; i < len; i++) pw += chars[bytes[i] % chars.length];
    return pw;
}

const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    
    if (url.pathname === '/api/status') {
        const status = await getSystemStatus();
        let d = 0;
        if (!status.firewall.on) d += 30;
        if (!status.fail2ban.on) d += 10;
        if (status.updates.count > 20) d += 15;
        if (!status.ports.safe) d += 25;
        if (!status.processes.safe) d += 40;
        const v = Math.max(0, 100 - d);
        const l = v >= 80 ? 'ปลอดภัยดี! ✅' : v >= 60 ? 'มีความเสี่ยง ⚠️' : 'อันตราย! 🚨';
        const c = v >= 80 ? '#2ed573' : v >= 60 ? '#ffa502' : '#ff4757';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ status, score: { value: v, label: l, color: c } }));
        return;
    }
    if (url.pathname === '/api/logs') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(actionLogs));
        return;
    }
    if (url.pathname.startsWith('/api/action/')) {
        const action = url.pathname.replace('/api/action/', '');
        let result = { success: false, message: 'Unknown action' };
        if (actions[action]) result = await actions[action]();
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(result));
        return;
    }
    if (url.pathname === '/api/password/check' && req.method === 'POST') {
        let body = '';
        req.on('data', chunk => body += chunk);
        req.on('end', () => {
            const { password } = JSON.parse(body);
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(checkPassword(password)));
        });
        return;
    }
    if (url.pathname === '/api/password/generate') {
        const length = parseInt(url.searchParams.get('length')) || 16;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ password: generatePassword(length) }));
        return;
    }
    
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(getHTML());
});

function getHTML() {
    return '<!DOCTYPE html><html lang="th"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><title>🛡️ Anti-Hacker</title><style>*{margin:0;padding:0;box-sizing:border-box}body{font-family:Segoe UI,sans-serif;background:linear-gradient(135deg,#0f0f1a,#1a1a2e);min-height:100vh;color:#fff}.container{max-width:900px;margin:0 auto;padding:20px}header{text-align:center;padding:20px 0}header h1{font-size:2.5em}header h1 span{color:#00ff88}.score-card{background:rgba(255,255,255,0.05);border-radius:20px;padding:25px;margin:15px 0;text-align:center;border:2px solid rgba(255,255,255,0.1)}.score-big{font-size:3.5em;font-weight:bold}.score-label{font-size:1.2em;margin-top:5px}.btn-fix-all{display:block;width:100%;padding:18px;margin:15px 0;font-size:1.2em;font-weight:bold;border:none;border-radius:15px;cursor:pointer;background:linear-gradient(135deg,#667eea,#764ba2);color:#fff;transition:all 0.3s}.btn-fix-all:hover{transform:translateY(-2px);box-shadow:0 5px 20px rgba(102,126,234,0.4)}.btn-fix-all:disabled{opacity:0.6;cursor:wait}.btn-scan{display:inline-block;padding:10px 25px;margin:10px 5px;font-weight:bold;border:none;border-radius:10px;cursor:pointer;background:#00ff88;color:#000}.status-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:15px;margin:20px 0}.status-card{background:rgba(255,255,255,0.05);border-radius:15px;padding:20px;border:2px solid rgba(255,255,255,0.1)}.status-header{display:flex;align-items:center;gap:10px;margin-bottom:12px}.status-icon{font-size:1.8em}.status-name{font-weight:bold;flex:1}.status-badge{padding:5px 15px;border-radius:20px;font-weight:bold}.status-detail{color:#aaa;font-size:0.9em;margin:8px 0}.risk-box{background:rgba(255,71,87,0.15);border:1px solid #ff4757;border-radius:10px;padding:12px;margin:12px 0;font-size:0.9em}.risk-box strong{color:#ff4757}.btn-action{width:100%;padding:14px;border:none;border-radius:10px;cursor:pointer;font-weight:bold;font-size:1em;transition:all 0.3s;margin-top:12px}.btn-action.on{background:#00ff88;color:#000}.btn-action.on:hover{background:#00cc6a;transform:translateY(-2px)}.btn-action:disabled{opacity:0.7;cursor:wait}.btn-action.safe{background:rgba(46,213,115,0.2);color:#2ed573;cursor:default;border:2px solid #2ed573}.tabs{display:flex;justify-content:center;gap:10px;margin:15px 0}.tab-btn{padding:10px 20px;border:none;border-radius:10px;cursor:pointer;background:rgba(255,255,255,0.1);color:#fff;font-weight:bold}.tab-btn.active{background:#00ff88;color:#000}.tab-panel{display:none}.tab-panel.active{display:block}.logs-section{background:rgba(0,0,0,0.3);border-radius:15px;padding:20px;margin:20px 0}.log-item{display:flex;gap:10px;padding:10px;border-bottom:1px solid rgba(255,255,255,0.1);font-size:0.9em;flex-wrap:wrap}.log-time{color:#666;min-width:130px}.log-status{padding:3px 12px;border-radius:15px;font-size:0.8em}.log-status.success{background:#2ed573;color:#000}.log-status.failed{background:#ff4757}.log-status.running{background:#ffa502;color:#000}.tool-card{background:rgba(255,255,255,0.05);border-radius:15px;padding:25px;margin:15px 0}.tool-card h3{color:#00ff88;margin-bottom:15px}.input-box{width:100%;padding:12px;border:2px solid #333;border-radius:8px;background:rgba(0,0,0,0.3);color:#fff;font-size:1em;margin:10px 0}.btn{padding:10px 20px;border:none;border-radius:8px;cursor:pointer;font-weight:bold}.btn-primary{background:#00ff88;color:#000}.pw-result{background:rgba(0,0,0,0.3);border-radius:10px;padding:15px;margin-top:15px}.generated-pw{background:#000;border-radius:10px;padding:15px;margin-top:15px;text-align:center}.generated-pw code{font-size:1.3em;color:#00ff88}.hidden{display:none!important}.spinner{width:35px;height:35px;border:4px solid #333;border-top-color:#00ff88;border-radius:50%;animation:spin 1s linear infinite;margin:20px auto}@keyframes spin{to{transform:rotate(360deg)}}.toast{position:fixed;bottom:20px;left:50%;transform:translateX(-50%);padding:15px 30px;border-radius:10px;font-weight:bold;z-index:1000;animation:slideUp 0.3s}.toast.success{background:#2ed573;color:#000}.toast.error{background:#ff4757;color:#fff}@keyframes slideUp{from{opacity:0;transform:translateX(-50%) translateY(20px)}}footer{text-align:center;padding:30px;color:#555}</style></head><body><div class="container"><header><h1>🛡️ Anti-<span>Hacker</span></h1><p style="color:#888">ตรวจสอบและแก้ไขความปลอดภัยอัตโนมัติ</p></header><div class="tabs"><button class="tab-btn active" onclick="showTab(\'dashboard\')">📊 สถานะระบบ</button><button class="tab-btn" onclick="showTab(\'logs\')">📜 ประวัติ</button><button class="tab-btn" onclick="showTab(\'tools\')">🔐 เครื่องมือ</button></div><div id="tab-dashboard" class="tab-panel active"><div class="score-card" id="scoreCard"><div class="score-big" id="scoreBig">--</div><div class="score-label" id="scoreLabel">กำลังตรวจสอบ...</div></div><div style="text-align:center"><button class="btn-scan" onclick="scanNow()">🔍 ตรวจสอบใหม่</button></div><button class="btn-fix-all" onclick="fixAll()" id="btnFixAll">🔧 แก้ไขทั้งหมดอัตโนมัติ (กดปุ่มเดียว)</button><h3 style="margin:20px 0;text-align:center">📊 สถานะแต่ละระบบ</h3><p style="color:#888;text-align:center;margin-bottom:15px">�� ถ้าระบบ <span style="color:#ff4757">OFF</span> กดปุ่มด้านล่างแต่ละช่องเพื่อเปิด/ติดตั้งได้เลย</p><div class="status-grid" id="statusGrid"><div style="text-align:center;padding:30px"><div class="spinner"></div></div></div></div><div id="tab-logs" class="tab-panel"><div class="logs-section"><h3 style="color:#00ff88;margin-bottom:15px">📜 ประวัติการทำงาน</h3><div id="logsContainer"><p style="color:#888;text-align:center">ยังไม่มีประวัติ</p></div></div></div><div id="tab-tools" class="tab-panel"><div class="tool-card"><h3>🔐 ตรวจสอบรหัสผ่าน</h3><input type="text" class="input-box" id="pwInput" placeholder="พิมพ์รหัสผ่าน..." oninput="checkPw()"><div id="pwResult" class="pw-result hidden"></div></div><div class="tool-card"><h3>🎲 สร้างรหัสผ่าน</h3><label style="color:#aaa">ความยาว: </label><input type="number" class="input-box" id="pwLen" value="16" min="8" max="32" style="width:100px;display:inline-block"><button class="btn btn-primary" onclick="genPw()">สร้าง</button><div id="genPwResult" class="generated-pw hidden"></div></div></div><footer>🛡️ Anti-Hacker | รันด้วย <code style="color:#00ff88">sudo node server.js</code></footer></div><script>function showTab(n){document.querySelectorAll(".tab-panel").forEach(p=>p.classList.remove("active"));document.querySelectorAll(".tab-btn").forEach(b=>b.classList.remove("active"));document.getElementById("tab-"+n).classList.add("active");event.target.classList.add("active");if(n==="logs")loadLogs()}function showToast(m,t="success"){const toast=document.createElement("div");toast.className="toast "+t;toast.textContent=m;document.body.appendChild(toast);setTimeout(()=>toast.remove(),3500)}async function scanNow(){document.getElementById("statusGrid").innerHTML=\'<div style="text-align:center;padding:30px;grid-column:1/-1"><div class="spinner"></div><p style="margin-top:10px;color:#888">กำลังตรวจสอบ...</p></div>\';const res=await fetch("/api/status");const data=await res.json();renderDashboard(data)}function renderDashboard(data){const{status,score}=data;document.getElementById("scoreBig").textContent=score.value;document.getElementById("scoreBig").style.color=score.color;document.getElementById("scoreLabel").textContent=score.label;document.getElementById("scoreCard").style.borderColor=score.color;const systems=[{id:"firewall",icon:"🔥",name:"Firewall (กำแพงป้องกัน)",isOn:status.firewall.on,detail:status.firewall.detail,action:"enableFirewall",btnText:"เปิด Firewall",risk:!status.firewall.on?{level:"สูงมาก",why:"ไม่มี Firewall = ใครก็เข้ามาได้!"}:null},{id:"fail2ban",icon:"🚫",name:"Fail2Ban (กัน Brute Force)",isOn:status.fail2ban.on,detail:status.fail2ban.detail,action:status.fail2ban.installed?"startFail2ban":"installFail2ban",btnText:status.fail2ban.installed?"เปิด Fail2Ban":"ติดตั้ง Fail2Ban",risk:!status.fail2ban.on?{level:"ปานกลาง",why:"ไม่มีการป้องกัน Brute Force"}:null},{id:"updates",icon:"📦",name:"ซอฟต์แวร์อัปเดต",isOn:status.updates.count<=5,detail:status.updates.count<=5?"อัปเดตล่าสุดแล้ว":"มี "+status.updates.count+" รายการรอ",action:"updateSystem",btnText:"อัปเดตทั้งหมด",risk:status.updates.count>5?{level:"ปานกลาง",why:"ซอฟต์แวร์เก่ามีช่องโหว่"}:null},{id:"ports",icon:"🚪",name:"Port อันตราย",isOn:status.ports.safe,detail:status.ports.safe?"ไม่มี Port อันตรายเปิด":"Port "+status.ports.dangerous.join(", ")+" เปิดอยู่!",action:"blockAllDangerousPorts",btnText:"บล็อก Port ทั้งหมด",risk:!status.ports.safe?{level:"สูง",why:"Port เหล่านี้ถูกใช้โจมตีบ่อย"}:null},{id:"processes",icon:"🦠",name:"โปรแกรมอันตราย",isOn:status.processes.safe,detail:status.processes.safe?"ไม่พบโปรแกรมน่าสงสัย":"พบ: "+status.processes.suspicious.join(", "),action:"killAllSuspicious",btnText:"หยุดทั้งหมด",risk:!status.processes.safe?{level:"อันตรายมาก!",why:"อาจเป็น Malware"}:null}];const grid=document.getElementById("statusGrid");grid.innerHTML=systems.map(sys=>`<div class="status-card" style="border-color:${sys.isOn?"#2ed573":"#ff4757"}"><div class="status-header"><span class="status-icon">${sys.icon}</span><span class="status-name">${sys.name}</span><span class="status-badge" style="background:${sys.isOn?"#2ed573":"#ff4757"};color:${sys.isOn?"#000":"#fff"}">${sys.isOn?"ON":"OFF"}</span></div><div class="status-detail">${sys.detail}</div>${sys.risk?`<div class="risk-box"><strong>⚠️ ความเสี่ยง: ${sys.risk.level}</strong><br>${sys.risk.why}</div>`:""} ${sys.isOn?`<button class="btn-action safe">✅ ปลอดภัยแล้ว</button>`:`<button class="btn-action on" id="btn-${sys.id}" onclick="doAction(\'${sys.action}\',\'${sys.id}\')">🔧 ${sys.btnText}</button>`}</div>`).join("")}async function doAction(action,id){const btn=document.getElementById("btn-"+id);if(!btn)return;const originalText=btn.innerHTML;btn.disabled=true;btn.innerHTML="⏳ กำลังดำเนินการ...";try{const res=await fetch("/api/action/"+action);const result=await res.json();showToast(result.message,result.success?"success":"error");setTimeout(scanNow,1000)}catch(e){showToast("❌ เกิดข้อผิดพลาด","error");btn.disabled=false;btn.innerHTML=originalText}}async function fixAll(){const btn=document.getElementById("btnFixAll");btn.disabled=true;btn.innerHTML="⏳ กำลังแก้ไขทั้งหมด...";try{const res=await fetch("/api/action/fixAll");const result=await res.json();showToast(result.message,"success");setTimeout(scanNow,1500)}catch(e){showToast("❌ เกิดข้อผิดพลาด","error")}btn.disabled=false;btn.innerHTML="🔧 แก้ไขทั้งหมดอัตโนมัติ (กดปุ่มเดียว)"}async function loadLogs(){const res=await fetch("/api/logs");const logs=await res.json();const container=document.getElementById("logsContainer");if(logs.length===0){container.innerHTML=\'<p style="color:#888;text-align:center">ยังไม่มีประวัติ</p>\';return}container.innerHTML=logs.map(log=>`<div class="log-item"><span class="log-time">${log.time}</span><span>${log.action}</span><span class="log-status ${log.status}">${log.status}</span><span style="color:#888;flex:1">${log.detail}</span></div>`).join("")}function checkPw(){const pw=document.getElementById("pwInput").value;if(!pw){document.getElementById("pwResult").classList.add("hidden");return}fetch("/api/password/check",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:pw})}).then(r=>r.json()).then(data=>{const result=document.getElementById("pwResult");result.classList.remove("hidden");result.innerHTML=`<div style="font-size:1.5em;text-align:center;color:${data.level.color};margin-bottom:10px">${data.level.text} (${data.score}/100)</div><ul style="list-style:none">${data.tips.map(t=>"<li>"+t+"</li>").join("")||\'<li style="color:#2ed573">✅ ดีมาก!</li>\'}</ul>`})}function genPw(){const len=document.getElementById("pwLen").value||16;fetch("/api/password/generate?length="+len).then(r=>r.json()).then(data=>{const result=document.getElementById("genPwResult");result.classList.remove("hidden");result.innerHTML="<code>"+data.password+"</code><br><br><button class=\\"btn btn-primary\\" onclick=\\"navigator.clipboard.writeText(\'"+data.password+"\').then(()=>showToast(\'📋 คัดลอกแล้ว!\'))\\" >📋 คัดลอก</button>"})}scanNow();</script></body></html>';
}

server.listen(PORT, () => {
    console.log('');
    console.log('╔═══════════════════════════════════════════════════════════════╗');
    console.log('║   🛡️  Anti-Hacker Dashboard พร้อมใช้งาน!                      ║');
    console.log('╠═══════════════════════════════════════════════════════════════╣');
    console.log('║   🌐 เปิด Browser: http://localhost:' + PORT + '                   ║');
    console.log('║   ⚠️  ต้องรันด้วย sudo เพื่อให้ปุ่มทำงานได้                   ║');
    console.log('║   ✨ กดปุ่มเพื่อเปิด/ติดตั้ง/แก้ไขได้เลย!                     ║');
    console.log('╚═══════════════════════════════════════════════════════════════╝');
    console.log('');
});
