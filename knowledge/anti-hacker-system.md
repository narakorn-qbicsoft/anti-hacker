# Anti-Hacker System Documentation

## ภาพรวมระบบ
Anti-Hacker เป็นระบบป้องกันและตรวจจับการโจมตี server แบบ real-time

## Components

### 1. Dashboard (Port 3001)
- Web interface สำหรับดูสถานะความปลอดภัย
- Real-time monitoring
- Charts และ Statistics

### 2. Agent
- ทำงานเบื้องหลังตรวจจับภัยคุกคาม
- Monitor log files
- Alert เมื่อพบปัญหา

### 3. API Server
- REST API สำหรับเชื่อมต่อระบบอื่น
- WebSocket สำหรับ real-time updates

## Features

### Security Score (0-100)
คะแนนความปลอดภัยของระบบ คำนวณจาก:
- Failed login attempts
- Banned IPs
- System vulnerabilities
- Service status

### Threat Detection
- SSH Brute Force Detection
- Port Scanning Detection
- Suspicious Process Detection
- File Integrity Monitoring

### Fail2Ban Integration
- Auto-ban malicious IPs
- Configurable ban time
- Whitelist support

### AI Security Insights
- วิเคราะห์ patterns ของการโจมตี
- Predict potential threats
- Recommendations

## Commands

### Service Management
```bash
# Start/Stop/Restart
sudo systemctl start anti-hacker
sudo systemctl stop anti-hacker
sudo systemctl restart anti-hacker

# Check status
sudo systemctl status anti-hacker
```

### View Logs
```bash
# Application logs
journalctl -u anti-hacker -f

# Security logs
tail -f /var/log/auth.log
```

## Configuration
- Config file: /home/moo/anti-hacker/.env
- Dashboard: http://localhost:3001

## API Endpoints
- GET /api/status - System status
- GET /api/security/scan - Run security scan
- GET /api/alerts - Get alerts
- GET /api/ai/insights - AI insights
- POST /api/ai/chat - Chat with AI
