# ��️ Anti-Hacker AI Security Agent

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js](https://img.shields.io/badge/Node.js-14%2B-green.svg)](https://nodejs.org/)
[![Platform](https://img.shields.io/badge/Platform-Linux-blue.svg)](https://www.linux.org/)

> **AI-Powered Real-time Threat Detection & Auto-Response for Linux Servers**

ระบบตรวจจับและป้องกันภัยคุกคามแบบ Real-time พร้อม AI วิเคราะห์และตอบโต้อัตโนมัติ

## 🚀 Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/AIWebFAZ/anti-hacker/main/install.sh | sudo bash
```

## ✨ Features

### 🔍 Real-time Threat Detection
- **Crypto Miner Detection** - ตรวจจับและ Kill ขุดเหรียญอัตโนมัติ
- **Process Monitoring** - ตรวจสอบ Process ที่น่าสงสัย
- **Network Monitoring** - ตรวจจับการเชื่อมต่อไปยัง Mining Pool
- **File Integrity** - ตรวจสอบไฟล์ระบบที่ถูกแก้ไข
- **Auth Log Analysis** - วิเคราะห์ความพยายาม Login

### 🤖 AI Threat Analysis
- **Behavioral Analysis** - วิเคราะห์พฤติกรรมที่ผิดปกติ
- **Pattern Recognition** - จดจำรูปแบบการโจมตี
- **Threat Scoring** - คำนวณระดับความเสี่ยง 0-100
- **Auto-Learning** - เรียนรู้และปรับปรุงตลอดเวลา

### ⚡ Auto-Response
- **Auto-Kill Miners** - ฆ่า Process ขุดเหรียญทันที
- **Suspicious Process Kill** - ฆ่า Process จาก /tmp, /dev/shm
- **Alert Notifications** - แจ้งเตือนทันทีผ่านหลายช่องทาง

### 📱 Multi-Channel Notifications
- ✅ **LINE Notify** - แจ้งเตือนผ่าน LINE
- ✅ **Telegram** - แจ้งเตือนผ่าน Telegram Bot
- ✅ **Discord** - แจ้งเตือนผ่าน Discord Webhook
- ✅ **Slack** - แจ้งเตือนผ่าน Slack Webhook
- ✅ **Custom Webhook** - ส่งไปยัง API ของคุณเอง

## 📋 Requirements

- Linux (Ubuntu 18.04+, Debian 10+, CentOS 7+)
- Node.js 14+
- Root access

## 🛠️ Manual Installation

```bash
# Clone repository
git clone https://github.com/AIWebFAZ/anti-hacker.git
cd anti-hacker

# Install dependencies
npm install

# Run agent
sudo node src/agent/index.js
```

## ⚙️ Configuration

Edit `config/agent.json`:

```json
{
  "interval": 30000,
  "notifications": {
    "enabled": true,
    "channels": ["console", "line", "telegram"],
    "line": {
      "enabled": true,
      "notifyToken": "YOUR_LINE_NOTIFY_TOKEN"
    },
    "telegram": {
      "enabled": true,
      "botToken": "YOUR_BOT_TOKEN",
      "chatId": "YOUR_CHAT_ID"
    }
  },
  "autoResponse": {
    "enabled": true,
    "killMiners": true,
    "killSuspiciousProcesses": true
  }
}
```

### Environment Variables

```bash
export LINE_NOTIFY_TOKEN="xxx"
export TELEGRAM_BOT_TOKEN="xxx"
export TELEGRAM_CHAT_ID="xxx"
```

## 📱 Setup Notifications

### LINE Notify
1. ไปที่ https://notify-bot.line.me/
2. สร้าง Token ใหม่
3. ใส่ Token ใน config

### Telegram Bot
1. สร้าง Bot ผ่าน @BotFather
2. รับ Bot Token
3. รับ Chat ID จาก @userinfobot
4. ใส่ค่าใน config

## 🖥️ Service Management

```bash
# View status
sudo systemctl status anti-hacker

# View logs
sudo journalctl -u anti-hacker -f

# Restart
sudo systemctl restart anti-hacker

# Stop
sudo systemctl stop anti-hacker
```

## 🔒 What It Detects

| Threat Type | Detection Method | Auto-Response |
|------------|------------------|---------------|
| Crypto Miners | Process name + CPU usage | Kill process ✅ |
| Reverse Shells | Network connections | Alert ⚠️ |
| Suspicious /tmp binaries | File monitoring | Kill + Alert ✅ |
| SSH Brute Force | Auth log analysis | Alert ⚠️ |
| Root Privilege Escalation | User monitoring | Alert ⚠️ |
| Malicious Cron Jobs | Cron analysis | Alert ⚠️ |
| Mining Pool Connections | Network analysis | Alert ⚠️ |

## 📊 Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Anti-Hacker Agent                        │
├─────────────────────────────────────────────────────────────┤
│  ┌──────────────────────────────────────────────────────┐  │
│  │                Signal Collectors                      │  │
│  │  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐    │  │
│  │  │ Process │ │ Network │ │  Files  │ │  Auth   │    │  │
│  │  └────┬────┘ └────┬────┘ └────┬────┘ └────┬────┘    │  │
│  └───────┼──────────┼──────────┼──────────┼──────────┘  │
│          └──────────┴──────────┴──────────┘               │
│                           │                                │
│  ┌──────────────────────────────────────────────────────┐  │
│  │               AI Threat Analyzer                      │  │
│  │   • Pattern Recognition • Behavioral Analysis         │  │
│  │   • Threat Scoring • Auto-Response Decisions          │  │
│  └───────────────────────┬──────────────────────────────┘  │
│                           │                                │
│  ┌──────────────────────────────────────────────────────┐  │
│  │              Notification Service                     │  │
│  │  ┌──────┐ ┌────────┐ ┌─────────┐ ┌───────┐          │  │
│  │  │ LINE │ │Telegram│ │ Discord │ │ Slack │          │  │
│  │  └──────┘ └────────┘ └─────────┘ └───────┘          │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

## 🤝 Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## 📄 License

MIT License - see [LICENSE](LICENSE) file

## 🙏 Credits

- Developed by [AIWebFAZ](https://github.com/AIWebFAZ)
- Inspired by real-world server security incidents

---

**⭐ Star this repo if it helped protect your server!**

🛡️ **Stay Secure!**
