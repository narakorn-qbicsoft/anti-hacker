<div align="center">

# 🛡️ Anti-Hacker: Enterprise AI Security Agent

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Node.js](https://img.shields.io/badge/Node.js-18+-339933?logo=node.js)](https://nodejs.org)
[![AI Powered](https://img.shields.io/badge/AI-GPT--4o-blue?logo=openai)](https://openai.com)
[![Docker Ready](https://img.shields.io/badge/Docker-Ready-2496ED?logo=docker)](https://docker.com)

**The most comprehensive open-source security monitoring agent for Linux servers**

[Features](#-features) • [Installation](#-installation) • [API Reference](#-api-reference) • [Architecture](#-architecture) • [Contributing](#-contributing)

---

<img src="docs/banner.svg" alt="Anti-Hacker Banner" width="800">

</div>

## 🌟 Why Anti-Hacker?

Anti-Hacker is an **enterprise-grade, AI-powered security agent** that provides real-time threat detection, automated incident response, and comprehensive forensic capabilities. Built from real-world incident response experience, it's designed to catch the threats that other tools miss.

### 🏆 Key Differentiators

| Feature | Traditional Tools | Anti-Hacker |
|---------|------------------|-------------|
| AI Analysis | ❌ | ✅ GPT-4o Integration |
| Honeypot System | ❌ | ✅ 6 Protocol Support |
| Rootkit Detection | Basic | ✅ Advanced (Hidden Processes, Kernel Modules) |
| Container Security | ❌ | ✅ Docker + Kubernetes |
| Forensics | Manual | ✅ Automated Chain of Custody |
| Real-time Alerts | Limited | ✅ WebSocket + Multi-channel |

---

---

## 🌐 Self-Hosted Download Portal

แอปนี้มาพร้อม **landing/download server** ในตัว — เปิดเว็บให้คนอื่นเข้ามาดู preview ของแอป และ download source code ไปติดตั้งเองได้เลย โดยไม่ต้องพึ่ง GitHub

### เริ่มใช้งาน

```bash
# วิธีที่ 1: รันตรงๆ
npm run landing

# วิธีที่ 2: ติดตั้งเป็น systemd service
sudo cp systemd/anti-hacker-landing.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now anti-hacker-landing
```

จากนั้นเปิด `http://210.1.58.138:7777` — ผู้ใช้คนอื่นจะเห็นหน้า landing page พร้อม:

| Endpoint | คำอธิบาย |
|----------|----------|
| `/` | Landing page (HTML) |
| `/install.sh` | One-line installer script |
| `/download/source.zip` | Source code (zip, สร้างสด) |
| `/download/source.tar.gz` | Source code (tarball) |
| `/readme` | README.md (raw) |
| `/health` | Health check JSON |

### เปลี่ยน port

```bash
LANDING_PORT=8080 node landing-server.js
```

### One-line install สำหรับผู้ใช้

ผู้ใช้คนอื่นรันคำสั่งเดียวเพื่อติดตั้งจาก server ของคุณ:

```bash
curl -fsSL http://210.1.58.138:7777/install.sh | sudo bash
```

### Security ที่จัดการให้แล้ว
- ❌ ไฟล์ที่ **ไม่** ถูกใส่ใน zip: `node_modules/`, `.env`, `.git/`, `data/`, `logs/`, `cache/`, `*.backup`, `.claude/`, `.vscode/`
- ✅ Source อย่างเดียว ~650KB / ~184 ไฟล์


## ✨ Features

### 🔍 **Threat Detection Engine**
- **Process Analysis**: Detect crypto miners, reverse shells, suspicious binaries
- **Network Monitoring**: Connection tracking, bandwidth analysis, port scanning detection
- **File Integrity**: SHA256 hash monitoring with automatic baselining
- **User Activity**: Unauthorized access, privilege escalation, suspicious sudo usage
- **Log Analysis**: SSH brute force, authentication failures, system anomalies

### 🤖 **AI-Powered Analysis**
- **GPT-4o Integration**: Natural language threat analysis
- **Anomaly Detection**: ML-based behavioral analysis
- **Smart Recommendations**: Contextual security suggestions
- **Interactive Chat**: Ask questions about your security posture

### 🍯 **Honeypot System** (NEW!)
- **Multi-Protocol Support**: SSH, MySQL, HTTP, Redis, FTP, Telnet
- **Credential Harvesting**: Capture attacker passwords
- **Auto-blocking**: Automatic IP blocking via iptables/fail2ban
- **Threat Intelligence**: Feed data to TI platforms

### 🔬 **Rootkit Scanner** (NEW!)
- **Hidden Process Detection**: Compare /proc vs ps output
- **Kernel Module Analysis**: Detect malicious LKMs
- **LD_PRELOAD Detection**: Identify library injection
- **Hidden Port Detection**: Find backdoor listeners
- **Binary Integrity**: Verify system binaries against packages
- **SUID Analysis**: Find privilege escalation vectors

### 🐳 **Container Security** (NEW!)
- **Docker Monitoring**: Privileged container detection
- **Image Scanning**: Identify vulnerable or malicious images
- **Kubernetes RBAC**: Analyze cluster permissions
- **Container Escape**: Detect breakout attempts
- **Crypto Mining Detection**: Identify miners in containers

### 📁 **Digital Forensics** (NEW!)
- **Evidence Collection**: Processes, network, files, logs
- **Chain of Custody**: Cryptographic integrity verification
- **Timeline Analysis**: Reconstruct attack sequence
- **SSH Key Collection**: Gather all authentication keys
- **Shell History**: Capture attacker commands

### �� **Automated Response**
- **Playbook System**: Predefined response actions
- **Process Termination**: Auto-kill malicious processes
- **Network Blocking**: iptables and fail2ban integration
- **User Lockout**: Disable compromised accounts
- **Evidence Preservation**: Auto-backup before cleanup

### 📊 **SIEM Engine**
- **Log Aggregation**: Centralized log collection
- **Correlation Rules**: Detect multi-stage attacks
- **Alert Management**: Priority-based alerting
- **Compliance Reporting**: SOC2, PCI-DSS, HIPAA templates

### 🌐 **Multi-Server Management**
- **Fleet Overview**: Monitor all servers from one dashboard
- **Health Checks**: Automatic connectivity verification
- **Command Distribution**: Push actions to multiple servers
- **Centralized Alerts**: Aggregate alerts from all nodes

---

## 🚀 Installation

### Quick Start (One-liner — interactive)

ติดตั้งแบบมีเมนูถาม install path / port / เปิด landing หรือไม่:

```bash
curl -fsSL https://raw.githubusercontent.com/narakorn-qbicsoft/anti-hacker/main/install.sh | sudo bash
```

### Quick Start (NONINTERACTIVE — สำหรับ automation)

ใช้ค่า default ทั้งหมด ไม่มีคำถาม (เหมาะกับ Ansible/cloud-init):

```bash
curl -fsSL https://raw.githubusercontent.com/narakorn-qbicsoft/anti-hacker/main/install.sh | sudo NONINTERACTIVE=1 bash
```

### Custom Port (ผ่าน env var)

```bash
# เปลี่ยน API port + เปิด landing page
curl -fsSL https://raw.githubusercontent.com/narakorn-qbicsoft/anti-hacker/main/install.sh \
  | sudo API_PORT=8080 LANDING_PORT=9000 ENABLE_LANDING=yes NONINTERACTIVE=1 bash
```

หลังติดตั้งเสร็จ:
- 🌐 Dashboard: `http://YOUR_SERVER_IP:3002` (หรือ port ที่เลือก)
- 📥 Landing: `http://YOUR_SERVER_IP:7777` (ถ้าเปิด)
- ⚙️ Config: `/opt/anti-hacker/.env` ← ใส่ AI key, Telegram token, ฯลฯ

### Service Management

```bash
sudo systemctl status   anti-hacker anti-hacker-api
sudo systemctl restart  anti-hacker anti-hacker-api
sudo journalctl -u anti-hacker -f          # log แบบ real-time
```

### Manual Installation

```bash
# Clone repository
git clone https://github.com/narakorn-qbicsoft/anti-hacker.git
cd anti-hacker

# Install dependencies
npm install

# Configure (optional)
cp config/default.json config/local.json
nano config/local.json

# Start the agent
npm start
```

### Docker Installation

```bash
docker run -d \
  --name anti-hacker \
  --privileged \
  --network host \
  -v /var/log:/var/log:ro \
  -v /proc:/host/proc:ro \
  -v /sys:/host/sys:ro \
  aiwebfaz/anti-hacker:latest
```

### Kubernetes Deployment

```yaml
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: anti-hacker
spec:
  selector:
    matchLabels:
      app: anti-hacker
  template:
    spec:
      hostPID: true
      hostNetwork: true
      containers:
      - name: anti-hacker
        image: aiwebfaz/anti-hacker:latest
        securityContext:
          privileged: true
```

---

## 📡 API Reference

### Core Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/status` | System status and health |
| GET | `/api/scan` | Run full security scan |
| GET | `/api/threats` | List detected threats |
| GET | `/api/security/full-scan` | Master scan (all modules) |

### Honeypot

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/honeypot/status` | Honeypot status and stats |
| POST | `/api/honeypot/start` | Start honeypot services |
| POST | `/api/honeypot/stop` | Stop honeypot services |

### Rootkit Scanner

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/rootkit/scan` | Full rootkit scan |
| GET | `/api/rootkit/quick` | Quick rootkit check |

### Container Security

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/container/status` | Container environment status |
| GET | `/api/container/scan` | Scan all containers |

### Forensics

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/forensics/collect` | Collect evidence |
| GET | `/api/forensics/collections` | List all collections |
| GET | `/api/forensics/:id` | Get collection details |

### AI Copilot

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/ai/chat` | Chat with AI copilot |
| POST | `/api/ai/analyze` | Analyze specific threat |
| GET | `/api/ai/suggestions` | Get AI recommendations |

### WebSocket Events

```javascript
const ws = new WebSocket('ws://localhost:3001/ws');

ws.onmessage = (event) => {
  const { type, data } = JSON.parse(event.data);
  // Events: scan:complete, threats:detected, alert:critical,
  // honeypot:intrusion, rootkit:alert, container:alert
};
```

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        Anti-Hacker Agent                        │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐            │
│  │   Threat    │  │  Honeypot   │  │  Rootkit    │            │
│  │   Engine    │  │   System    │  │  Scanner    │            │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘            │
│         │                │                │                    │
│  ┌──────┴────────────────┴────────────────┴──────┐            │
│  │              Event Aggregator                 │            │
│  └──────────────────────┬────────────────────────┘            │
│                         │                                      │
│  ┌──────────────────────┴────────────────────────┐            │
│  │              SIEM Engine                       │            │
│  │  • Log Correlation  • Alert Generation        │            │
│  └──────────────────────┬────────────────────────┘            │
│                         │                                      │
│  ┌──────────────────────┴────────────────────────┐            │
│  │           AI Copilot (GPT-4o)                 │            │
│  │  • Threat Analysis  • Recommendations          │            │
│  └──────────────────────┬────────────────────────┘            │
│                         │                                      │
│  ┌──────────────────────┴────────────────────────┐            │
│  │           Auto Response Engine                │            │
│  │  • Playbooks  • Remediation  • Forensics      │            │
│  └───────────────────────────────────────────────┘            │
│                                                                 │
├─────────────────────────────────────────────────────────────────┤
│  REST API (Express)  │  WebSocket  │  Dashboard (React)        │
└─────────────────────────────────────────────────────────────────┘
```

---

## 📁 Project Structure

```
anti-hacker/
├── src/
│   ├── core/
│   │   ├── ThreatEngine.js        # Main detection engine
│   │   ├── ThreatIntelligence.js  # IP reputation & feeds
│   │   ├── AutoResponse.js        # Automated remediation
│   │   ├── AnomalyDetector.js     # ML-based detection
│   │   ├── FileIntegrityMonitor.js
│   │   ├── NetworkMonitor.js
│   │   ├── VulnerabilityScanner.js
│   │   ├── SIEMEngine.js          # Log aggregation
│   │   ├── AICopilot.js           # GPT-4o integration
│   │   ├── HoneypotSystem.js      # Multi-protocol honeypot
│   │   ├── RootkitScanner.js      # Deep rootkit detection
│   │   ├── ContainerSecurity.js   # Docker/K8s security
│   │   ├── ForensicsCollector.js  # Evidence collection
│   │   └── MultiServerManager.js  # Fleet management
│   ├── api/
│   │   └── server.js              # REST & WebSocket API
│   └── dashboard/
│       └── public/                # Web dashboard
├── config/
│   ├── default.json
│   └── playbooks/                 # Response playbooks
├── data/
│   ├── threats/
│   ├── forensics/
│   └── baselines/
└── package.json
```

---

## 🔧 Configuration

### Environment Variables

```bash
# API Configuration
PORT=3001
API_KEY=your-secret-key

# AI Configuration
OPENAI_API_KEY=sk-your-api-key

# Notification Channels
SLACK_WEBHOOK=https://hooks.slack.com/...
TELEGRAM_BOT_TOKEN=...
TELEGRAM_CHAT_ID=...

# Threat Intelligence
ABUSEIPDB_KEY=...
VIRUSTOTAL_KEY=...
```

### Playbook Configuration

```json
{
  "name": "crypto_miner_response",
  "triggers": ["process:crypto_miner"],
  "actions": [
    { "type": "kill_process", "signal": "SIGKILL" },
    { "type": "block_ip", "duration": 86400 },
    { "type": "collect_forensics" },
    { "type": "notify", "channels": ["slack", "email"] }
  ]
}
```

---

## �� Dashboard

<div align="center">
<img src="docs/dashboard-preview.png" alt="Dashboard Preview" width="800">
</div>

Access the dashboard at `http://your-server:3001`

### Features
- Real-time threat visualization
- Security score trending
- Active alerts management
- AI chat interface
- Forensics browser
- Multi-server overview

---

## 🤝 Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md).

### Development Setup

```bash
# Fork and clone
git clone https://github.com/narakorn-qbicsoft/anti-hacker.git
cd anti-hacker

# Install dependencies
npm install

# Run in development mode
npm run dev

# Run tests
npm test
```

---

## 📜 License

MIT License - see [LICENSE](LICENSE) for details.

---

## 🙏 Acknowledgments

- OpenAI for GPT-4o API
- The Linux security community
- All contributors and testers

---

<div align="center">

**Built with ❤️ by [narakorn-qbicsoft](https://github.com/narakorn-qbicsoft)**

⭐ Star this repo if you find it useful!

</div>
