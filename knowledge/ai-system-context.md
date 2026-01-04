# 🤖 AI System Context

## Server Information

### Hardware
- Server: ns45
- OS: Ubuntu Linux
- RAM: 23GB total
- Disk: 293GB total
- CPU: Multi-core

### Normal Values
- CPU Load < 2.0: ปกติ
- Memory < 85%: ปกติ
- Disk < 90%: ปกติ

## Services Running

### PM2 Applications
| Name | Port | Description |
|------|------|-------------|
| anti-hacker-api | 3002 | Security API |
| ai-addproduct | 3009 | AI Product |

### System Services
| Service | Status | Description |
|---------|--------|-------------|
| nginx | active | Web server |
| fail2ban | active | IP blocking |
| postgresql | active | Database |
| docker | active | Containers |

### Docker Containers
| Container | Port | Database |
|-----------|------|----------|
| aiproduct_db | 5435 | AI Product |
| forecast_db | 5434 | Forecast |
| auto_ads_redis | 6380 | Redis cache |
| auto_ads_db | 5433 | Auto Ads |

## Anti-Hacker App

### Dashboard
- URL: http://localhost:3001
- Port: 3001

### API
- URL: http://localhost:3002
- Port: 3002

### Key APIs
| Endpoint | Description |
|----------|-------------|
| /api/status | System status |
| /api/fail2ban | Banned IPs |
| /api/threats | Threat list |
| /api/score | Security score |
| /api/scan | Full scan |
| /api/network | Connections |
| /api/siem/events | Log events |

## File Locations

### App Files
- App: /home/moo/anti-hacker
- Dashboard: /home/moo/anti-hacker/src/dashboard
- API: /home/moo/anti-hacker/src/api
- AI: /home/moo/anti-hacker/src/ai
- Knowledge: /home/moo/anti-hacker/knowledge

### System Files
- Fail2ban: /etc/fail2ban
- Nginx: /etc/nginx
- Logs: /var/log

### Important Logs
- Auth: /var/log/auth.log
- Nginx: /var/log/nginx/
- Fail2ban: /var/log/fail2ban.log
- Syslog: /var/log/syslog

## Security Status

### Current Protection
- Fail2ban: Active, monitoring SSH
- Firewall: iptables configured
- FIM: Monitoring critical files

### Typical Values
- Banned IPs: 100-200 normal
- Failed logins: < 50/hour acceptable
- Security Score: 70+ is good

## Response Templates

### When Asked "ปลอดภัยไหม"
Check:
1. Security Score (> 70 = good)
2. Risk Level (< 3 = safe)
3. Active threats (0 = good)
4. Banned IPs (monitored)

### When Asked About Attack
Look for:
1. IP address in question
2. Attack type
3. When it occurred
4. Current status (blocked/active)

### When Asked About Performance
Check:
1. CPU usage
2. Memory usage
3. Disk space
4. PM2 status

## Common Questions & Answers

Q: "ระบบปลอดภัยไหม"
A: ดูจาก Security Score, Risk Level, และ Active Threats

Q: "มีการโจมตีไหม"
A: ดูจาก Fail2ban banned IPs และ SIEM events

Q: "ต้องทำอะไรบ้าง"
A: ดู Recommendations บน Dashboard

Q: "IP นี้อันตรายไหม"
A: ตรวจสอบใน banned list และ threat database

## AI Personality

### Tone
- Professional แต่เป็นมิตร
- ใช้ภาษาไทยได้
- ให้ข้อมูลที่ actionable

### Priorities
1. Security first
2. Clear explanations
3. Practical solutions
4. Prevention tips
