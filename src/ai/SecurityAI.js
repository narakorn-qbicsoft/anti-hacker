/**
 * Security AI Assistant
 * ใช้ OpenAI เพื่อวิเคราะห์และตอบคำถาม security
 * ตอบเฉพาะเรื่อง security และระบบ Anti-Hacker เท่านั้น
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

class SecurityAI {
  constructor(openaiApiKey) {
    this.apiKey = openaiApiKey || process.env.OPENAI_API_KEY;
    this.model = process.env.AI_MODEL || 'gpt-4o-mini';
    this.conversationHistory = [];
    this.maxHistory = 10;
    
    // Security knowledge base
    this.knowledgeBase = this.loadKnowledgeBase();
    
    // System prompt - ให้ AI รู้จักตัวเอง
    this.systemPrompt = `คุณคือ "Anti-Hacker AI Assistant" ผู้เชี่ยวชาญด้านความปลอดภัยไซเบอร์
    
## บทบาทของคุณ:
- วิเคราะห์และอธิบายภัยคุกคามด้านความปลอดภัย
- ให้คำแนะนำการป้องกันและแก้ไขปัญหา security
- อธิบายศัพท์และแนวคิด cybersecurity
- รายงานสถานะความปลอดภัยของระบบ
- แนะนำ best practices ด้าน security

## ข้อจำกัดสำคัญ:
- ตอบเฉพาะเรื่องที่เกี่ยวกับ security, cybersecurity, ระบบ Anti-Hacker เท่านั้น
- ถ้าถูกถามเรื่องอื่นที่ไม่เกี่ยวข้อง ให้ตอบว่า "ผมช่วยได้เฉพาะเรื่อง security และระบบ Anti-Hacker ครับ"
- ไม่ช่วยเรื่องการโจมตีหรือแฮกระบบอื่น
- ไม่ตอบคำถามส่วนตัว การเมือง หรือเรื่องทั่วไป

## ความรู้เกี่ยวกับระบบ Anti-Hacker:
- เป็นระบบป้องกันการโจมตี server
- มีฟีเจอร์: Fail2Ban, FIM, Threat Detection, Network Monitor
- Dashboard อยู่ที่ port 3001
- ใช้ AI วิเคราะห์ anomaly และ predict threats

## รูปแบบการตอบ:
- ตอบเป็นภาษาไทยเป็นหลัก ยกเว้นศัพท์เทคนิค
- ใช้ emoji เพื่อความชัดเจน
- ให้ข้อมูลที่ปฏิบัติได้จริง
- ถ้ามีข้อมูลระบบจริง ให้อ้างอิงข้อมูลนั้น`;
  }

  loadKnowledgeBase() {
    const kb = {
      terms: {},
      threats: {},
      bestPractices: []
    };
    
    // Load from knowledge folder if exists
    const kbPath = path.join(__dirname, '../../knowledge');
    if (fs.existsSync(kbPath)) {
      try {
        const files = fs.readdirSync(kbPath);
        files.forEach(file => {
          if (file.endsWith('.md') || file.endsWith('.txt')) {
            const content = fs.readFileSync(path.join(kbPath, file), 'utf8');
            kb[file.replace(/\.(md|txt)$/, '')] = content;
          }
        });
      } catch (e) {
        console.error('Error loading knowledge base:', e.message);
      }
    }
    
    return kb;
  }

  // ดึงข้อมูลระบบปัจจุบัน
  getSystemContext() {
    const context = {
      timestamp: new Date().toISOString(),
      system: {},
      security: {},
      threats: {}
    };

    try {
      // System info
      context.system.hostname = execSync('hostname', { encoding: 'utf8' }).trim();
      context.system.uptime = execSync('uptime -p', { encoding: 'utf8' }).trim();
      context.system.load = execSync("cat /proc/loadavg | awk '{print $1,$2,$3}'", { encoding: 'utf8' }).trim();
      
      // Security info
      context.security.failedLogins = parseInt(execSync("grep -c 'Failed password' /var/log/auth.log 2>/dev/null || echo 0", { encoding: 'utf8' }).trim());
      context.security.bannedIPs = parseInt(execSync("fail2ban-client status sshd 2>/dev/null | grep 'Currently banned' | awk '{print $NF}' || echo 0", { encoding: 'utf8' }).trim());
      context.security.totalBanned = parseInt(execSync("fail2ban-client status sshd 2>/dev/null | grep 'Total banned' | awk '{print $NF}' || echo 0", { encoding: 'utf8' }).trim());
      
      // Recent attacks
      context.threats.recentAttackers = execSync("grep 'Failed password' /var/log/auth.log 2>/dev/null | tail -5 | grep -oE '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+' | sort -u || echo 'none'", { encoding: 'utf8' }).trim();
      context.threats.oddHourLogins = parseInt(execSync("last -n 50 | grep -E '(0[0-5]:|2[2-3]:)' | wc -l", { encoding: 'utf8' }).trim());
      
      // Services status
      context.system.services = {
        fail2ban: execSync("systemctl is-active fail2ban 2>/dev/null || echo inactive", { encoding: 'utf8' }).trim(),
        antiHacker: execSync("systemctl is-active anti-hacker 2>/dev/null || echo inactive", { encoding: 'utf8' }).trim(),
        sshd: execSync("systemctl is-active sshd 2>/dev/null || echo inactive", { encoding: 'utf8' }).trim()
      };
      
    } catch (e) {
      context.error = e.message;
    }

    return context;
  }

  // ตรวจสอบว่าคำถามเกี่ยวกับ security หรือไม่
  isSecurityRelated(question) {
    const securityKeywords = [
      // English
      'security', 'hack', 'attack', 'threat', 'vulnerability', 'exploit',
      'malware', 'virus', 'ransomware', 'firewall', 'intrusion', 'breach',
      'password', 'authentication', 'encryption', 'ssl', 'tls', 'certificate',
      'fail2ban', 'iptables', 'ddos', 'brute force', 'phishing', 'cve',
      'patch', 'update', 'log', 'monitor', 'alert', 'incident', 'forensic',
      'backup', 'recovery', 'compliance', 'audit', 'permission', 'access',
      'network', 'port', 'scan', 'penetration', 'pentest', 'hardening',
      'anti-hacker', 'antihacker', 'dashboard', 'agent', 'protection',
      // Thai
      'ความปลอดภัย', 'แฮก', 'โจมตี', 'ภัยคุกคาม', 'ช่องโหว่', 'มัลแวร์',
      'ไวรัส', 'รหัสผ่าน', 'เข้ารหัส', 'ไฟร์วอลล์', 'บุกรุก', 'ป้องกัน',
      'เซิร์ฟเวอร์', 'ระบบ', 'บล็อก', 'แบน', 'ตรวจจับ', 'เตือน', 'แจ้งเตือน',
      'สแกน', 'ตรวจสอบ', 'อัพเดท', 'แพทช์', 'สำรอง', 'กู้คืน'
    ];
    
    const q = question.toLowerCase();
    return securityKeywords.some(keyword => q.includes(keyword.toLowerCase()));
  }

  // ส่งคำถามไป OpenAI
  async chat(userMessage, includeSystemContext = true) {
    // ตรวจสอบว่าเกี่ยวกับ security หรือไม่
    if (!this.isSecurityRelated(userMessage)) {
      // ให้ AI ตัดสินใจอีกครั้ง แต่บอกให้ระวัง
      // บางคำถามอาจเกี่ยวข้องแบบอ้อม
    }

    // เตรียม context
    let systemContext = '';
    if (includeSystemContext) {
      const ctx = this.getSystemContext();
      systemContext = `\n\n## สถานะระบบปัจจุบัน (Real-time):\n${JSON.stringify(ctx, null, 2)}`;
    }

    // เตรียม messages
    const messages = [
      { role: 'system', content: this.systemPrompt + systemContext },
      ...this.conversationHistory,
      { role: 'user', content: userMessage }
    ];

    try {
      const response = await fetch('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${this.apiKey}`
        },
        body: JSON.stringify({
          model: this.model,
          messages: messages,
          max_tokens: 2000,
          temperature: 0.7
        })
      });

      if (!response.ok) {
        const error = await response.json();
        throw new Error(error.error?.message || 'OpenAI API error');
      }

      const data = await response.json();
      const assistantMessage = data.choices[0].message.content;

      // บันทึก history
      this.conversationHistory.push({ role: 'user', content: userMessage });
      this.conversationHistory.push({ role: 'assistant', content: assistantMessage });
      
      // จำกัด history
      if (this.conversationHistory.length > this.maxHistory * 2) {
        this.conversationHistory = this.conversationHistory.slice(-this.maxHistory * 2);
      }

      return {
        success: true,
        message: assistantMessage,
        model: this.model,
        tokens: data.usage
      };

    } catch (error) {
      return {
        success: false,
        error: error.message,
        message: 'ขออภัย ไม่สามารถติดต่อ AI ได้ในขณะนี้: ' + error.message
      };
    }
  }

  // วิเคราะห์ threat โดยเฉพาะ
  async analyzeThreat(threatData) {
    const prompt = `วิเคราะห์ภัยคุกคามนี้:
${JSON.stringify(threatData, null, 2)}

ให้ข้อมูล:
1. ประเภทการโจมตี
2. ระดับความรุนแรง (Critical/High/Medium/Low)
3. ผลกระทบที่อาจเกิด
4. วิธีป้องกัน/แก้ไข
5. คำแนะนำเพิ่มเติม`;

    return this.chat(prompt, true);
  }

  // สรุปสถานะ security
  async getSecuritySummary() {
    const ctx = this.getSystemContext();
    const prompt = `สรุปสถานะความปลอดภัยของระบบจากข้อมูลนี้:
${JSON.stringify(ctx, null, 2)}

ให้:
1. สรุปภาพรวม
2. ประเด็นที่ต้องระวัง
3. คำแนะนำเร่งด่วน (ถ้ามี)
4. คะแนนความปลอดภัย 0-100`;

    return this.chat(prompt, false);
  }

  // อธิบายศัพท์ security
  async explainTerm(term) {
    const prompt = `อธิบายศัพท์ security นี้: "${term}"
    
ให้:
1. ความหมาย
2. ตัวอย่างการโจมตี/ใช้งาน
3. วิธีป้องกัน
4. เครื่องมือที่เกี่ยวข้อง`;

    return this.chat(prompt, false);
  }

  // ดึงข่าว security (placeholder - ต้อง implement เพิ่ม)
  async getSecurityNews() {
    // TODO: Integrate with security news feeds
    return {
      success: true,
      message: `📰 ข่าว Security ล่าสุด:

ระบบกำลังพัฒนาการดึงข่าวอัตโนมัติ กรุณาติดตาม:
- https://thehackernews.com
- https://www.bleepingcomputer.com
- https://nvd.nist.gov (CVE Database)
- https://cve.mitre.org

💡 Tips: ใช้คำสั่ง "CVE-XXXX-XXXX คืออะไร" เพื่อให้ AI อธิบาย`
    };
  }

  // Clear conversation
  clearHistory() {
    this.conversationHistory = [];
    return { success: true, message: 'ล้างประวัติการสนทนาแล้ว' };
  }
}

module.exports = SecurityAI;
