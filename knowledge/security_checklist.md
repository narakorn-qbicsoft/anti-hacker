# Security Checklist - รายการตรวจสอบความปลอดภัย

## ✅ Daily Checks
- [ ] ตรวจสอบ failed login attempts
- [ ] ดู system resource usage
- [ ] ตรวจสอบ disk space
- [ ] Review alerts และ notifications

## ✅ Weekly Checks
- [ ] Update system packages
- [ ] Review firewall rules
- [ ] ตรวจสอบ user accounts
- [ ] Scan for malware
- [ ] Review logs

## ✅ Monthly Checks
- [ ] ทดสอบ backup restore
- [ ] Review และ rotate passwords
- [ ] Security vulnerability scan
- [ ] Update SSL certificates (ถ้าใกล้หมดอายุ)
- [ ] Review access permissions

## ✅ Initial Server Setup
1. Update system: sudo apt update && sudo apt upgrade -y
2. Create non-root user: adduser admin && usermod -aG sudo admin
3. Setup SSH key: ssh-copy-id user@server
4. Disable root login: PermitRootLogin no
5. Change SSH port: Port 2222
6. Setup firewall: ufw enable
7. Install fail2ban: apt install fail2ban -y
8. Setup automatic updates

## ✅ Web Server Security
- [ ] ใช้ HTTPS (Let's Encrypt)
- [ ] ตั้ง security headers
- [ ] ปิด directory listing
- [ ] Limit upload size
- [ ] ใช้ WAF (ModSecurity)

## คำสั่ง Quick Security Audit
# ดู users ที่มี shell
cat /etc/passwd | grep -v nologin | grep -v false

# ดู sudoers
cat /etc/group | grep sudo

# ดู ports ที่เปิด
ss -tlnp

# ดู failed logins
grep "Failed" /var/log/auth.log | wc -l
