#!/usr/bin/env node
const readline = require('readline');
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// ═══════════════════════════════════════════════════════════════
// VULNERABILITY SCANNER
// ═══════════════════════════════════════════════════════════════
class VulnerabilityScanner {
    constructor() {
        this.vulnerabilities = [];
        this.scanResults = { critical: [], high: [], medium: [], low: [], info: [] };
    }

    async fullScan() {
        console.log('🔍 เริ่มต้นการสแกนช่องโหว่ทั้งหมด...\n');
        await this.checkOpenPorts();
        await this.checkSuspiciousProcesses();
        await this.checkNetworkConnections();
        await this.checkSystemConfiguration();
        return this.generateReport();
    }

    async checkOpenPorts() {
        console.log('📡 ตรวจสอบ Port ที่เปิดอยู่...');
        const dangerousPorts = {
            21: 'FTP - ไม่เข้ารหัส',
            22: 'SSH - ตรวจสอบการตั้งค่า',
            23: 'Telnet - ไม่ปลอดภัย ควรปิด',
            25: 'SMTP - ควรตรวจสอบ',
            80: 'HTTP - ควรใช้ HTTPS',
            135: 'RPC - เป้าหมาย malware',
            139: 'NetBIOS - ควรปิด',
            445: 'SMB - เป้าหมาย ransomware',
            3306: 'MySQL - ควรจำกัดการเข้าถึง',
            3389: 'RDP - เป้าหมาย brute force'
        };

        try {
            const result = execSync('netstat -tuln 2>/dev/null || ss -tuln 2>/dev/null', { encoding: 'utf-8' });
            let openPorts = [];
            Object.keys(dangerousPorts).forEach(port => {
                if (result.includes(':' + port)) {
                    openPorts.push(parseInt(port));
                    this.addVulnerability([23, 135, 139, 445].includes(parseInt(port)) ? 'high' : 'medium', 'OPEN_PORT', {
                        port: port,
                        description: dangerousPorts[port],
                        recommendation: `พิจารณาปิด port ${port}`
                    });
                }
            });
            console.log(`   พบ ${openPorts.length} port ที่ต้องตรวจสอบ\n`);
        } catch (e) {
            console.log('   ⚠️ ไม่สามารถตรวจสอบ port ได้\n');
        }
    }

    async checkSuspiciousProcesses() {
        console.log('👁️ ตรวจสอบ Process ที่น่าสงสัย...');
        const suspicious = ['cryptominer', 'xmrig', 'minerd', 'nc.exe', 'netcat', 'mimikatz', 'backdoor', 'keylogger'];
        try {
            const processList = execSync('ps aux 2>/dev/null', { encoding: 'utf-8' }).toLowerCase();
            let found = 0;
            suspicious.forEach(name => {
                if (processList.includes(name)) {
                    this.addVulnerability('critical', 'SUSPICIOUS_PROCESS', {
                        processName: name,
                        description: 'พบ process ที่อาจเป็นอันตราย',
                        recommendation: 'ตรวจสอบและยุติ process นี้'
                    });
                    found++;
                }
            });
            console.log(`   พบ ${found} process ที่น่าสงสัย\n`);
        } catch (e) {
            console.log('   ⚠️ ไม่สามารถตรวจสอบ process ได้\n');
        }
    }

    async checkNetworkConnections() {
        console.log('🌐 ตรวจสอบการเชื่อมต่อเครือข่าย...');
        try {
            const connections = execSync('netstat -an 2>/dev/null || ss -an 2>/dev/null', { encoding: 'utf-8' });
            const established = (connections.match(/ESTABLISHED/g) || []).length;
            const listening = (connections.match(/LISTEN/g) || []).length;
            console.log(`   พบ ${established} ESTABLISHED, ${listening} LISTENING\n`);
        } catch (e) {
            console.log('   ⚠️ ไม่สามารถตรวจสอบได้\n');
        }
    }

    async checkSystemConfiguration() {
        console.log('⚙️ ตรวจสอบการตั้งค่าความปลอดภัย...');
        try {
            execSync('which ufw', { encoding: 'utf-8' });
            const ufwStatus = execSync('ufw status 2>/dev/null || echo "inactive"', { encoding: 'utf-8' });
            if (ufwStatus.includes('inactive')) {
                this.addVulnerability('high', 'FIREWALL_DISABLED', {
                    description: 'Firewall ไม่ได้เปิดใช้งาน',
                    recommendation: 'เปิด Firewall: sudo ufw enable'
                });
            }
        } catch (e) {}
        console.log('   เสร็จสิ้น\n');
    }

    addVulnerability(severity, type, details) {
        const vuln = { id: Date.now() + '-' + Math.random().toString(36).substr(2, 9), severity, type, ...details, timestamp: new Date().toISOString() };
        this.vulnerabilities.push(vuln);
        this.scanResults[severity].push(vuln);
    }

    generateReport() {
        const weights = { critical: 40, high: 25, medium: 15, low: 5, info: 1 };
        let riskScore = 0;
        for (const [severity, vulns] of Object.entries(this.scanResults)) {
            riskScore += vulns.length * weights[severity];
        }
        return {
            scanDate: new Date().toISOString(),
            summary: {
                total: this.vulnerabilities.length,
                critical: this.scanResults.critical.length,
                high: this.scanResults.high.length,
                medium: this.scanResults.medium.length,
                low: this.scanResults.low.length
            },
            vulnerabilities: this.vulnerabilities,
            riskScore: Math.min(100, riskScore)
        };
    }

    reset() {
        this.vulnerabilities = [];
        this.scanResults = { critical: [], high: [], medium: [], low: [], info: [] };
    }
}

// ═══════════════════════════════════════════════════════════════
// FIREWALL MONITOR
// ═══════════════════════════════════════════════════════════════
class FirewallMonitor {
    async getStatus() {
        const status = { enabled: false, profiles: [], activeRules: 0 };
        try {
            const ufwStatus = execSync('ufw status verbose 2>/dev/null', { encoding: 'utf-8' });
            status.enabled = ufwStatus.includes('Status: active');
            status.profiles.push({ name: 'UFW', enabled: status.enabled });
            status.activeRules = (ufwStatus.match(/ALLOW|DENY|REJECT/g) || []).length;
        } catch (e) {
            try {
                execSync('iptables -L -n 2>/dev/null', { encoding: 'utf-8' });
                status.enabled = true;
                status.profiles.push({ name: 'iptables', enabled: true });
            } catch (e2) {}
        }
        return status;
    }

    async blockIP(ip) {
        // Whitelist check
        const whitelistedIPs = ['127.0.0.1', '192.168.2.38'];
        if (whitelistedIPs.includes(ip)) { console.log(`\n⚪ IP ${ip} อยู่ใน whitelist - ไม่บล็อก`); return; }
        console.log(`\n💡 รันคำสั่งนี้เพื่อบล็อก IP ${ip}:`);
        console.log(`   sudo iptables -A INPUT -s ${ip} -j DROP`);
        console.log(`   sudo iptables -A OUTPUT -d ${ip} -j DROP`);
        console.log(`   หรือ: sudo ufw deny from ${ip}\n`);
    }

    async blockPort(port, protocol = 'tcp') {
        console.log(`\n💡 รันคำสั่งนี้เพื่อบล็อก Port ${port}/${protocol}:`);
        console.log(`   sudo iptables -A INPUT -p ${protocol} --dport ${port} -j DROP`);
        console.log(`   หรือ: sudo ufw deny ${port}/${protocol}\n`);
    }

    async setupBasicRules() {
        console.log('\n⚙️ คำสั่งตั้งค่า Firewall พื้นฐาน:\n');
        console.log('   # เปิด UFW');
        console.log('   sudo ufw enable\n');
        console.log('   # บล็อก Port อันตราย');
        console.log('   sudo ufw deny 23/tcp   # Telnet');
        console.log('   sudo ufw deny 139/tcp  # NetBIOS');
        console.log('   sudo ufw deny 445/tcp  # SMB\n');
        console.log('   # อนุญาต SSH');
        console.log('   sudo ufw allow 22/tcp\n');
    }
}

// ═══════════════════════════════════════════════════════════════
// PASSWORD SECURITY TOOL
// ═══════════════════════════════════════════════════════════════
class PasswordSecurityTool {
    constructor() {
        this.commonPasswords = ['123456', 'password', '123456789', 'qwerty', 'abc123', 'admin', 'letmein', 'welcome', 'root', 'toor'];
    }

    analyzePassword(password) {
        const result = {
            password: password[0] + '*'.repeat(password.length - 2) + password[password.length - 1],
            length: password.length, score: 0, strength: 'weak', issues: [], suggestions: [],
            checks: { length: false, uppercase: false, lowercase: false, numbers: false, special: false, noCommon: false }
        };

        if (password.length >= 8) { result.checks.length = true; result.score += 10; }
        if (password.length >= 12) result.score += 10;
        if (password.length >= 16) result.score += 10;
        if (password.length < 8) { result.issues.push('รหัสผ่านสั้นเกินไป'); result.suggestions.push('เพิ่มความยาวอย่างน้อย 12 ตัว'); }

        if (/[A-Z]/.test(password)) { result.checks.uppercase = true; result.score += 15; }
        else { result.issues.push('ไม่มีตัวพิมพ์ใหญ่'); result.suggestions.push('เพิ่มตัวพิมพ์ใหญ่ (A-Z)'); }

        if (/[a-z]/.test(password)) { result.checks.lowercase = true; result.score += 15; }
        else { result.issues.push('ไม่มีตัวพิมพ์เล็ก'); result.suggestions.push('เพิ่มตัวพิมพ์เล็ก (a-z)'); }

        if (/[0-9]/.test(password)) { result.checks.numbers = true; result.score += 15; }
        else { result.issues.push('ไม่มีตัวเลข'); result.suggestions.push('เพิ่มตัวเลข (0-9)'); }

        if (/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)) { result.checks.special = true; result.score += 15; }
        else { result.issues.push('ไม่มีอักขระพิเศษ'); result.suggestions.push('เพิ่มอักขระพิเศษ (!@#$%^&*)'); }

        if (!this.commonPasswords.includes(password.toLowerCase())) { result.checks.noCommon = true; result.score += 10; }
        else { result.issues.push('รหัสผ่านนี้ใช้บ่อยมาก'); result.score -= 30; }

        result.score = Math.max(0, Math.min(100, result.score));
        if (result.score >= 80) result.strength = 'very_strong';
        else if (result.score >= 60) result.strength = 'strong';
        else if (result.score >= 40) result.strength = 'medium';
        else if (result.score >= 20) result.strength = 'weak';
        else result.strength = 'very_weak';

        return result;
    }

    generateSecurePassword(length = 16) {
        const charset = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789!@#$%^&*-_=+';
        let password = '';
        const bytes = crypto.randomBytes(length);
        for (let i = 0; i < length; i++) {
            password += charset[bytes[i] % charset.length];
        }
        return { password, analysis: this.analyzePassword(password) };
    }

    generatePassphrase(wordCount = 4) {
        const words = ['apple', 'banana', 'cherry', 'dragon', 'eagle', 'forest', 'guitar', 'harbor', 'island', 'jungle', 'knight', 'lemon', 'mountain', 'noble', 'ocean', 'piano', 'queen', 'river', 'sunset', 'tiger', 'umbrella', 'valley', 'winter', 'crystal', 'galaxy', 'horizon', 'journey', 'kingdom', 'legacy', 'phoenix'];
        const selected = [];
        const bytes = crypto.randomBytes(wordCount);
        for (let i = 0; i < wordCount; i++) {
            let word = words[bytes[i] % words.length];
            if (crypto.randomBytes(1)[0] > 128) word = word.charAt(0).toUpperCase() + word.slice(1);
            selected.push(word);
        }
        selected.push((crypto.randomBytes(2).readUInt16BE(0) % 100).toString());
        return { passphrase: selected.join('-'), analysis: this.analyzePassword(selected.join('')) };
    }

    displayAnalysis(analysis) {
        const labels = { very_weak: '🔴 อ่อนแอมาก', weak: '🟠 อ่อนแอ', medium: '🟡 ปานกลาง', strong: '🟢 แข็งแรง', very_strong: '�� แข็งแรงมาก' };
        console.log('\n═══════════════════════════════════════════════════');
        console.log('🔐 ผลการวิเคราะห์รหัสผ่าน');
        console.log('═══════════════════════════════════════════════════\n');
        console.log(`รหัสผ่าน: ${analysis.password}`);
        console.log(`ความยาว: ${analysis.length} ตัวอักษร`);
        console.log(`คะแนน: ${analysis.score}/100`);
        console.log(`ความแข็งแรง: ${labels[analysis.strength]}`);
        console.log('\n📋 การตรวจสอบ:');
        console.log(`   ${analysis.checks.length ? '✅' : '❌'} ความยาวเพียงพอ`);
        console.log(`   ${analysis.checks.uppercase ? '✅' : '❌'} มีตัวพิมพ์ใหญ่`);
        console.log(`   ${analysis.checks.lowercase ? '✅' : '❌'} มีตัวพิมพ์เล็ก`);
        console.log(`   ${analysis.checks.numbers ? '✅' : '❌'} มีตัวเลข`);
        console.log(`   ${analysis.checks.special ? '✅' : '❌'} มีอักขระพิเศษ`);
        console.log(`   ${analysis.checks.noCommon ? '✅' : '❌'} ไม่ใช่รหัสผ่านทั่วไป`);
        if (analysis.issues.length > 0) { console.log('\n⚠️ ปัญหา:'); analysis.issues.forEach(i => console.log(`   • ${i}`)); }
        if (analysis.suggestions.length > 0) { console.log('\n💡 คำแนะนำ:'); analysis.suggestions.forEach(s => console.log(`   • ${s}`)); }
    }
}

// ═══════════════════════════════════════════════════════════════
// INTRUSION DETECTION
// ═══════════════════════════════════════════════════════════════
class IntrusionDetection {
    async analyzeAuthLogs() {
        console.log('📜 วิเคราะห์ Auth Logs...');
        const alerts = [];
        try {
            const content = fs.readFileSync('/var/log/auth.log', 'utf-8');
            const failedLogins = content.split('\n').filter(l => l.toLowerCase().includes('failed') && l.toLowerCase().includes('password'));
            if (failedLogins.length > 10) {
                alerts.push({ type: 'BRUTE_FORCE_ATTEMPT', severity: 'high', count: failedLogins.length, message: `พบความพยายามเข้าสู่ระบบที่ล้มเหลว ${failedLogins.length} ครั้ง` });
            }
        } catch (e) { console.log('   ⚠️ ไม่สามารถอ่าน auth.log (ต้องการ root)'); }
        return alerts;
    }

    async detectNetworkAnomalies() {
        console.log('🌐 ตรวจสอบ Network Anomalies...');
        const anomalies = [];
        try {
            const conn = execSync('netstat -an 2>/dev/null || ss -an', { encoding: 'utf-8' });
            const synRecv = (conn.match(/SYN_RECV/g) || []).length;
            if (synRecv > 100) {
                anomalies.push({ type: 'SYN_FLOOD', severity: 'critical', count: synRecv, message: `พบ SYN_RECV ${synRecv} connections (อาจเป็น SYN Flood)` });
            }
        } catch (e) {}
        return anomalies;
    }

    async generateReport() {
        const findings = { authLogs: await this.analyzeAuthLogs(), networkAnomalies: await this.detectNetworkAnomalies() };
        let critical = 0, high = 0, medium = 0, low = 0;
        Object.values(findings).forEach(f => f.forEach(item => {
            if (item.severity === 'critical') critical++;
            else if (item.severity === 'high') high++;
            else if (item.severity === 'medium') medium++;
            else low++;
        }));
        return { generatedAt: new Date().toISOString(), findings, summary: { critical, high, medium, low, total: critical + high + medium + low, riskLevel: critical > 0 ? 'CRITICAL' : high > 0 ? 'HIGH' : medium > 0 ? 'MEDIUM' : 'LOW' } };
    }

    validateInput(input) {
        const threats = [];
        if (/('|"|;|--|\bor\b|\band\b|\bunion\b|\bselect\b)/gi.test(input)) threats.push({ type: 'SQL_INJECTION', severity: 'critical' });
        if (/<script|onerror|javascript:/gi.test(input)) threats.push({ type: 'XSS', severity: 'high' });
        if (/\.\.\/|\.\.\\|/g.test(input)) threats.push({ type: 'PATH_TRAVERSAL', severity: 'high' });
        return { safe: threats.length === 0, threats };
    }
}

// ═══════════════════════════════════════════════════════════════
// CLI INTERFACE
// ═══════════════════════════════════════════════════════════════
const scanner = new VulnerabilityScanner();
const firewall = new FirewallMonitor();
const passwordTool = new PasswordSecurityTool();
const ids = new IntrusionDetection();

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = (q) => new Promise(r => rl.question(q, a => r(a.trim())));
const waitEnter = async () => await ask('\n📌 กด Enter เพื่อดำเนินการต่อ...');

function showBanner() {
    console.clear();
    console.log(`
╔═══════════════════════════════════════════════════════════════╗
║     █████╗ ███╗   ██╗████████╗██╗    ██╗  ██╗ █████╗  ██████╗██╗  ██╗███████╗██████╗ ║
║    ██╔══██╗████╗  ██║╚══██╔══╝██║    ██║  ██║██╔══██╗██╔════╝██║ ██╔╝██╔════╝██╔══██╗║
║    ███████║██╔██╗ ██║   ██║   ██║    ███████║███████║██║     █████╔╝ █████╗  ██████╔╝║
║    ██╔══██║██║╚██╗██║   ██║   ██║    ██╔══██║██╔══██║██║     ██╔═██╗ ██╔══╝  ██╔══██╗║
║    ██║  ██║██║ ╚████║   ██║   ██║    ██║  ██║██║  ██║╚██████╗██║  ██╗███████╗██║  ██║║
║    ╚═╝  ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚═╝    ╚═╝  ╚═╝╚═╝  ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝║
║                 🛡️  Security Protection Suite v1.0  🛡️                              ║
╚═══════════════════════════════════════════════════════════════╝
    `);
}

function showMainMenu() {
    console.log(`
┌─────────────────────────────────────────────────────────────────┐
│                         📋 เมนูหลัก                            │
├─────────────────────────────────────────────────────────────────┤
│   1. 🔍 สแกนช่องโหว่ระบบ                                       │
│   2. 🔥 จัดการ Firewall                                        │
│   3. 👁️  ระบบตรวจจับการบุกรุก (IDS)                            │
│   4. 🔐 เครื่องมือรหัสผ่าน                                      │
│   5. 📊 สร้างรายงานความปลอดภัย                                  │
│   6. 🛡️  ตรวจสอบ Input (SQL/XSS)                               │
│   0. 🚪 ออกจากโปรแกรม                                          │
└─────────────────────────────────────────────────────────────────┘
`);
}

async function handlePasswordMenu() {
    while (true) {
        console.log(`
┌─────────────────────────────────────────────────────────────────┐
│                    🔐 เครื่องมือรหัสผ่าน                       │
├─────────────────────────────────────────────────────────────────┤
│   1. ตรวจสอบความแข็งแรงของรหัสผ่าน                             │
│   2. สร้างรหัสผ่านที่ปลอดภัย                                    │
│   3. สร้าง Passphrase                                           │
│   0. กลับเมนูหลัก                                               │
└─────────────────────────────────────────────────────────────────┘
`);
        const choice = await ask('เลือกเมนู: ');
        switch (choice) {
            case '1':
                const pw = await ask('ใส่รหัสผ่านที่ต้องการตรวจสอบ: ');
                passwordTool.displayAnalysis(passwordTool.analyzePassword(pw));
                await waitEnter(); break;
            case '2':
                const len = parseInt(await ask('ความยาว [16]: ') || '16');
                const gen = passwordTool.generateSecurePassword(len);
                console.log(`\n🔐 รหัสผ่านที่สร้าง: ${gen.password}`);
                passwordTool.displayAnalysis(gen.analysis);
                await waitEnter(); break;
            case '3':
                const wc = parseInt(await ask('จำนวนคำ [4]: ') || '4');
                const pp = passwordTool.generatePassphrase(wc);
                console.log(`\n🔐 Passphrase: ${pp.passphrase}`);
                passwordTool.displayAnalysis(pp.analysis);
                await waitEnter(); break;
            case '0': return;
        }
    }
}

async function handleFirewallMenu() {
    while (true) {
        console.log(`
┌─────────────────────────────────────────────────────────────────┐
│                      🔥 จัดการ Firewall                        │
├─────────────────────────────────────────────────────────────────┤
│   1. ตรวจสอบสถานะ Firewall                                     │
│   2. วิธีบล็อก IP                                               │
│   3. วิธีบล็อก Port                                             │
│   4. ตั้งค่า Rules พื้นฐาน                                      │
│   0. กลับเมนูหลัก                                               │
└─────────────────────────────────────────────────────────────────┘
`);
        const choice = await ask('เลือกเมนู: ');
        switch (choice) {
            case '1':
                const status = await firewall.getStatus();
                console.log(`\n�� สถานะ Firewall: ${status.enabled ? '✅ เปิดใช้งาน' : '❌ ปิดอยู่'}`);
                status.profiles.forEach(p => console.log(`   ${p.name}: ${p.enabled ? '✅' : '❌'}`));
                console.log(`   Rules: ${status.activeRules}`);
                await waitEnter(); break;
            case '2':
                const ip = await ask('ใส่ IP ที่ต้องการบล็อก: ');
                await firewall.blockIP(ip);
                await waitEnter(); break;
            case '3':
                const port = await ask('ใส่ Port ที่ต้องการบล็อก: ');
                await firewall.blockPort(port);
                await waitEnter(); break;
            case '4':
                await firewall.setupBasicRules();
                await waitEnter(); break;
            case '0': return;
        }
    }
}

async function generateSecurityReport() {
    console.log('\n📊 กำลังสร้างรายงาน...\n');
    scanner.reset();
    const scanReport = await scanner.fullScan();
    const idsReport = await ids.generateReport();
    const fwStatus = await firewall.getStatus();
    const totalRisk = Math.min(100, (scanReport.riskScore + (idsReport.summary.critical * 40 + idsReport.summary.high * 25)) / 2);
    const level = totalRisk >= 75 ? 'CRITICAL 🔴' : totalRisk >= 50 ? 'HIGH 🟠' : totalRisk >= 25 ? 'MEDIUM 🟡' : 'LOW 🟢';

    console.log(`
╔═══════════════════════════════════════════════════════════════╗
║                   📊 รายงานความปลอดภัย                        ║
╠═══════════════════════════════════════════════════════════════╣
║  📅 วันที่: ${new Date().toLocaleString('th-TH')}
║  💻 ระบบ: ${process.platform} (${process.arch})
║
║  ความเสี่ยงโดยรวม: ${level} (${totalRisk.toFixed(0)}/100)
║
║  🔍 ผลการสแกนช่องโหว่:
║     • Critical: ${scanReport.summary.critical}
║     • High: ${scanReport.summary.high}
║     • Medium: ${scanReport.summary.medium}
║     • Low: ${scanReport.summary.low}
║
║  👁️ ผลการตรวจจับการบุกรุก:
║     • ความเสี่ยง: ${idsReport.summary.riskLevel}
║     • พบปัญหา: ${idsReport.summary.total}
║
║  🔥 Firewall: ${fwStatus.enabled ? '✅ เปิดใช้งาน' : '❌ ปิดอยู่'}
╚═══════════════════════════════════════════════════════════════╝
    `);

    // Save report
    const reportPath = path.join(process.cwd(), 'reports', `report-${Date.now()}.json`);
    try {
        fs.writeFileSync(reportPath, JSON.stringify({ scanReport, idsReport, fwStatus, totalRisk }, null, 2));
        console.log(`📄 รายงานบันทึกที่: ${reportPath}`);
    } catch (e) {}
}

async function mainMenu() {
    while (true) {
        showBanner();
        showMainMenu();
        const choice = await ask('เลือกเมนู: ');
        switch (choice) {
            case '1':
                console.log('\n');
                scanner.reset();
                const report = await scanner.fullScan();
                console.log('📊 สรุปผลการสแกน:');
                console.log(`   Critical: ${report.summary.critical}`);
                console.log(`   High: ${report.summary.high}`);
                console.log(`   Medium: ${report.summary.medium}`);
                console.log(`   Low: ${report.summary.low}`);
                console.log(`   Risk Score: ${report.riskScore}/100`);
                if (report.vulnerabilities.length > 0) {
                    console.log('\n📋 รายละเอียด:');
                    report.vulnerabilities.forEach(v => console.log(`   [${v.severity.toUpperCase()}] ${v.type}: ${v.description}`));
                }
                await waitEnter(); break;
            case '2': await handleFirewallMenu(); break;
            case '3':
                console.log('\n');
                const idsReport = await ids.generateReport();
                console.log(`\n📊 ระดับความเสี่ยง: ${idsReport.summary.riskLevel}`);
                console.log(`   พบปัญหาทั้งหมด: ${idsReport.summary.total}`);
                await waitEnter(); break;
            case '4': await handlePasswordMenu(); break;
            case '5': await generateSecurityReport(); await waitEnter(); break;
            case '6':
                const input = await ask('ใส่ข้อความที่ต้องการตรวจสอบ: ');
                const result = ids.validateInput(input);
                if (result.safe) {
                    console.log('\n✅ ข้อความปลอดภัย');
                } else {
                    console.log('\n🚨 พบความเสี่ยง:');
                    result.threats.forEach(t => console.log(`   ⚠️ ${t.type} (${t.severity})`));
                }
                await waitEnter(); break;
            case '0':
                console.log('\n👋 ขอบคุณที่ใช้งาน Anti-Hacker!\n');
                rl.close();
                process.exit(0);
            default:
                console.log('❌ เลือกเมนูไม่ถูกต้อง');
                await waitEnter();
        }
    }
}

// Handle command line arguments
const args = process.argv.slice(2);
if (args.includes('--scan')) {
    showBanner();
    scanner.fullScan().then(r => {
        console.log(`\nRisk Score: ${r.riskScore}/100, Issues: ${r.summary.total}`);
        process.exit(0);
    });
} else if (args.includes('--report')) {
    showBanner();
    generateSecurityReport().then(() => process.exit(0));
} else if (args.includes('--help') || args.includes('-h')) {
    showBanner();
    console.log('Usage: node src/main.js [options]');
    console.log('  --scan    สแกนช่องโหว่');
    console.log('  --report  สร้างรายงาน');
    console.log('  --help    แสดงความช่วยเหลือ');
    process.exit(0);
} else {
    mainMenu().catch(console.error);
}
