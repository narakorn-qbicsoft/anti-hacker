# Log Analysis - การวิเคราะห์ Log

## Log สำคัญที่ต้องดู
- /var/log/auth.log - การ login, SSH attempts
- /var/log/syslog - system events ทั่วไป
- /var/log/apache2/access.log - web server access
- /var/log/apache2/error.log - web server errors
- /var/log/fail2ban.log - fail2ban actions
- /var/log/ufw.log - firewall logs

## คำสั่งดู Log

### ดู Login ล่าสุด
sudo tail -50 /var/log/auth.log

### ดู Failed SSH Login
sudo grep "Failed password" /var/log/auth.log | tail -20

### นับจำนวน Failed Login ต่อ IP
sudo grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -10

### ดู Log แบบ Real-time
sudo tail -f /var/log/auth.log

### ดู Fail2Ban bans
sudo grep "Ban" /var/log/fail2ban.log | tail -20

## เครื่องมือวิเคราะห์ Log
- logwatch - สรุป log รายวัน
- goaccess - วิเคราะห์ web log
- journalctl - ดู systemd logs

## คำสั่ง journalctl
ดู log วันนี้: journalctl --since today
ดู log SSH: journalctl -u sshd
ดู log errors: journalctl -p err
