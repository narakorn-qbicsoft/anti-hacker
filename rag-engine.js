// ==================== RAG ENGINE for Security AI ====================
// Retrieval Augmented Generation with Local LLM

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

const KNOWLEDGE_DIR = '/home/tom/anti-hacker/knowledge';
const OLLAMA_URL = 'http://localhost:11434/api/generate';
const MODEL = 'llama3.2:3b';

class RAGEngine {
    constructor() {
        this.documents = [];
        this.index = {};
        this.loadKnowledge();
    }

    // โหลด Knowledge Base ทั้งหมด
    loadKnowledge() {
        try {
            const files = fs.readdirSync(KNOWLEDGE_DIR).filter(f => f.endsWith('.md'));
            for (const file of files) {
                const content = fs.readFileSync(path.join(KNOWLEDGE_DIR, file), 'utf-8');
                const topic = file.replace('.md', '');
                this.documents.push({ topic, content, file });
                
                // สร้าง index จาก keywords
                const words = content.toLowerCase().split(/[\s\n]+/);
                for (const word of words) {
                    if (word.length > 3) {
                        if (!this.index[word]) this.index[word] = [];
                        if (!this.index[word].includes(topic)) {
                            this.index[word].push(topic);
                        }
                    }
                }
            }
            console.log(`📚 Loaded ${this.documents.length} knowledge documents`);
        } catch (e) {
            console.error('Error loading knowledge:', e.message);
        }
    }

    // ค้นหาเอกสารที่เกี่ยวข้อง
    search(query, maxResults = 3) {
        const queryLower = query.toLowerCase();
        const scores = {};
        
        // Thai keyword mapping
        const keywordMap = {
            'ssh': ['ssh', 'brute', 'force', 'login', 'password'],
            'firewall': ['firewall', 'ufw', 'port', 'block', 'allow', 'deny'],
            'fail2ban': ['fail2ban', 'ban', 'jail', 'brute'],
            'malware': ['malware', 'virus', 'xmrig', 'miner', 'rootkit', 'hack'],
            'ddos': ['ddos', 'flood', 'traffic', 'attack', 'slow'],
            'security_basics': ['สวัสดี', 'hello', 'help', 'ช่วย', 'ปลอดภัย', 'safe', 'protect']
        };
        
        // ค้นหาจาก keyword mapping
        for (const [topic, keywords] of Object.entries(keywordMap)) {
            for (const kw of keywords) {
                if (queryLower.includes(kw)) {
                    scores[topic] = (scores[topic] || 0) + 10;
                }
            }
        }
        
        // ค้นหาจาก index
        const queryWords = queryLower.split(/[\s\n]+/);
        for (const word of queryWords) {
            if (this.index[word]) {
                for (const topic of this.index[word]) {
                    scores[topic] = (scores[topic] || 0) + 1;
                }
            }
        }
        
        // เรียงลำดับตาม score
        const sorted = Object.entries(scores)
            .sort((a, b) => b[1] - a[1])
            .slice(0, maxResults)
            .map(([topic]) => topic);
        
        // ถ้าไม่เจอเลย ให้ใช้ security_basics
        if (sorted.length === 0) {
            sorted.push('security_basics');
        }
        
        return sorted.map(topic => this.documents.find(d => d.topic === topic)).filter(Boolean);
    }

    // ดึงข้อความจากเอกสาร
    getContext(docs, maxLength = 2000) {
        let context = '';
        for (const doc of docs) {
            const excerpt = doc.content.substring(0, maxLength / docs.length);
            context += `\n### ${doc.topic}\n${excerpt}\n`;
        }
        return context;
    }

    // สร้าง prompt สำหรับ LLM
    buildPrompt(query, context, systemInfo) {
        return `คุณคือ Security AI Assistant ผู้เชี่ยวชาญด้านความปลอดภัยไซเบอร์
ตอบเป็นภาษาไทย กระชับ ชัดเจน ให้คำแนะนำที่ปฏิบัติได้จริง

สถานะระบบปัจจุบัน:
${systemInfo}

ความรู้ที่เกี่ยวข้อง:
${context}

คำถาม: ${query}

คำตอบ:`;
    }

    // เรียก LLM
    async askLLM(prompt, timeout = 60000) {
        try {
            const body = JSON.stringify({
                model: MODEL,
                prompt: prompt,
                stream: false,
                options: {
                    temperature: 0.7,
                    top_p: 0.9,
                    num_predict: 500
                }
            });
            
            const result = execSync(`curl -s --max-time 60 ${OLLAMA_URL} -d '${body.replace(/'/g, "\\'")}' 2>/dev/null`, {
                encoding: 'utf-8',
                timeout: timeout
            });
            
            const data = JSON.parse(result);
            return data.response || 'ไม่สามารถตอบได้';
        } catch (e) {
            console.error('LLM Error:', e.message);
            return null;
        }
    }

    // ตอบแบบ Pattern (ไม่ใช้ LLM)
    patternResponse(query, docs, systemInfo) {
        const lower = query.toLowerCase();
        
        // ทักทาย
        if (lower.match(/สวัสดี|hello|hi|หวัดดี/)) {
            return '👋 สวัสดีครับ! ผมคือ Security AI Assistant พร้อมช่วยเหลือเรื่องความปลอดภัยระบบครับ\n\nถามได้เช่น:\n• "ระบบปลอดภัยไหม"\n• "วิธีป้องกัน SSH"\n• "มีการโจมตีไหม"\n• "วิธีใช้ Fail2Ban"';
        }
        
        // สถานะระบบ
        if (lower.match(/สถานะ|status|ปลอดภัย|safe|เป็นยังไง|ยังไง|overview/)) {
            return `📊 ${systemInfo}\n\n💡 ต้องการข้อมูลเพิ่มเติมเรื่องอะไรครับ?`;
        }
        
        // ถ้ามีเอกสารที่เกี่ยวข้อง ให้ตอบจากเอกสาร
        if (docs.length > 0) {
            const doc = docs[0];
            // หา section ที่เกี่ยวข้องที่สุด
            const sections = doc.content.split(/^## /m).filter(s => s.trim());
            
            for (const section of sections) {
                const sectionLower = section.toLowerCase();
                const queryWords = lower.split(/\s+/);
                
                // หา section ที่มี keyword ตรงกัน
                for (const word of queryWords) {
                    if (word.length > 2 && sectionLower.includes(word)) {
                        // ตัดเอาส่วนที่เกี่ยวข้อง
                        const lines = section.split('\n').slice(0, 15);
                        return `📚 **${doc.topic.replace(/_/g, ' ').toUpperCase()}**\n\n${lines.join('\n')}\n\n💡 ต้องการข้อมูลเพิ่มเติมไหมครับ?`;
                    }
                }
            }
            
            // ถ้าไม่เจอ section ที่ตรง ให้แสดงส่วนแรก
            const firstSection = doc.content.split('\n').slice(0, 20).join('\n');
            return `📚 **${doc.topic.replace(/_/g, ' ').toUpperCase()}**\n\n${firstSection}\n\n💡 มีคำถามเพิ่มเติมไหมครับ?`;
        }
        
        return null;
    }

    // Main chat function
    async chat(query, systemInfo = '') {
        console.log(`\n🔍 Query: ${query}`);
        
        // 1. ค้นหาเอกสารที่เกี่ยวข้อง
        const docs = this.search(query);
        console.log(`📚 Found ${docs.length} relevant documents:`, docs.map(d => d.topic));
        
        // 2. ลอง pattern response ก่อน (เร็ว)
        const patternResp = this.patternResponse(query, docs, systemInfo);
        if (patternResp) {
            console.log('✅ Pattern response');
            return { response: patternResp, source: 'pattern', docs: docs.map(d => d.topic) };
        }
        
        // 3. ถ้าไม่ได้ ใช้ LLM
        const context = this.getContext(docs);
        const prompt = this.buildPrompt(query, context, systemInfo);
        
        console.log('🤖 Asking LLM...');
        const llmResp = await this.askLLM(prompt);
        
        if (llmResp) {
            console.log('✅ LLM response');
            return { response: llmResp, source: 'llm', docs: docs.map(d => d.topic) };
        }
        
        // 4. Fallback ถ้า LLM ไม่ตอบ
        console.log('⚠️ Fallback response');
        if (docs.length > 0) {
            return { 
                response: `📚 จากความรู้เรื่อง **${docs[0].topic}**:\n\n${docs[0].content.substring(0, 500)}...\n\n💡 LLM ไม่พร้อม แต่ผมหาข้อมูลที่เกี่ยวข้องมาให้ครับ`,
                source: 'fallback',
                docs: docs.map(d => d.topic)
            };
        }
        
        return { 
            response: '❓ ไม่พบข้อมูลที่เกี่ยวข้อง ลองถามเรื่อง SSH, Firewall, Fail2Ban, Malware, หรือ DDoS ครับ',
            source: 'none',
            docs: []
        };
    }
}

// Export
module.exports = { RAGEngine };

// Test
if (require.main === module) {
    const rag = new RAGEngine();
    
    async function test() {
        const tests = [
            'สวัสดี',
            'ระบบปลอดภัยไหม',
            'วิธีป้องกัน SSH brute force',
            'วิธีใช้ Fail2Ban',
            'มีมัลแวร์ไหม',
            'ป้องกัน DDoS ยังไง'
        ];
        
        for (const q of tests) {
            console.log('\n' + '='.repeat(50));
            const result = await rag.chat(q, 'CPU: 45%, RAM: 62%, Firewall: ON');
            console.log('\n📝 Response:', result.response.substring(0, 200) + '...');
            console.log('Source:', result.source);
        }
    }
    
    test();
}
