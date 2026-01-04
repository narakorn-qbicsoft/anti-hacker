# 🖥️ Anti-Hacker App - User Guide

## Dashboard หน้าหลัก

### Risk Level Card
แสดงระดับความเสี่ยง:
- 🟢 Low (0-2): ปลอดภัย
- 🟡 Medium (3-5): ควรตรวจสอบ
- 🟠 High (6-7): มีภัยคุกคาม
- 🔴 Critical (8+): อันตราย!

### System Health
- CPU: การใช้งาน processor (ควร < 80%)
- Memory: การใช้ RAM (ควร < 85%)
- Disk: พื้นที่จัดเก็บ (ควร < 90%)

### Attack Origins
แสดง IP ที่พยายามโจมตีระบบ
- จุดแดง = IP ที่ถูกตรวจจับ
- ข้อมูลจาก Fail2ban

### Fail2ban Protection
- Currently Banned: IP ที่ถูกบล็อกอยู่ตอนนี้
- Total Banned: IP ที่เคยถูกบล็อกทั้งหมด
- Failed Attempts: การพยายามเข้าระบบที่ล้มเหลว

### Security Score (0-100)
- A (90-100): ยอดเยี่ยม
- B (75-89): ดี
- C (60-74): พอใช้
- D (40-59): ต้องปรับปรุง
- F (0-39): อันตราย

## Threats หน้าภัยคุกคาม

### Threat Types
- SSH_BRUTE_FORCE: พยายาม login SSH หลายครั้ง
- PORT_SCAN: สแกนหา port
- SUSPICIOUS_PROCESS: process น่าสงสัย
- CRYPTO_MINER: ตรวจพบการขุด crypto
- FILE_CHANGED: ไฟล์สำคัญถูกแก้ไข

### Actions
- Kill: หยุด process อันตราย
- Block: บล็อก IP
- Ignore: ข้าม (whitelist)

## Network หน้าเครือข่าย

### Active Connections
- Local Address: IP:Port ของเครื่อง
- Foreign Address: IP:Port ปลายทาง
- State: สถานะ connection

### Listening Ports
- 0.0.0.0 = รับจากทุก IP (ระวัง!)
- 127.0.0.1 = รับเฉพาะ local (ปลอดภัยกว่า)

## AI Analysis หน้า AI

### AI Chat
ถามเกี่ยวกับ security ได้:
- "ระบบปลอดภัยไหม?"
- "อธิบาย Brute Force Attack"
- "วิเคราะห์ IP 1.2.3.4"

## FIM หน้า File Integrity

### Monitored Files
- /etc/passwd - ไฟล์ user
- /etc/shadow - ไฟล์ password
- /bin/, /sbin/ - system binaries

### Alert Types
- Created: ไฟล์ใหม่
- Modified: ไฟล์ถูกแก้ไข
- Deleted: ไฟล์ถูกลบ

## SIEM หน้า Log Analysis

### Event Types
- ip_banned: IP ถูก ban
- failed_login: login ล้มเหลว
- successful_login: login สำเร็จ

## คำสั่งที่ใช้บ่อย

### PM2 Commands
```bash
pm2 status
pm2 logs anti-hacker-api
pm2 restart anti-hacker-api
```

### Fail2ban Commands
```bash
fail2ban-client status sshd
fail2ban-client set sshd unbanip 1.2.3.4
fail2ban-client set sshd banip 1.2.3.4
```

### API Calls
```bash
curl http://localhost:3002/api/status
curl http://localhost:3002/api/threats
curl http://localhost:3002/api/score
```

## Troubleshooting

### Dashboard ไม่แสดงข้อมูล
1. ตรวจสอบ API: pm2 status
2. ดู logs: pm2 logs anti-hacker-api

### Fail2ban ไม่ ban
1. ตรวจสอบ service: systemctl status fail2ban
2. ดู logs: tail -f /var/log/fail2ban.log

## Best Practices

### Daily
- เช็ค Dashboard
- ดู Security Score
- Review threats ใหม่

### Weekly
- ตรวจสอบ Banned IPs
- Review SIEM logs
- Update packages

### Monthly
- Full security scan
- Review access logs
- Backup configurations
