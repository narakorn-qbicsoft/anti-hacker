# AI Terminal Commands - คำสั่งที่ AI สามารถรันได้

## คำสั่งที่อนุญาต (Whitelist)

### System Info
- hostname: ดูชื่อเครื่อง
- uptime: ดูเวลาที่เครื่องทำงาน
- df -h: ดู disk space
- free -h: ดู RAM
- top -bn1 | head -20: ดู processes

### Network
- ip a: ดู IP address
- ss -tlnp: ดู ports ที่เปิด
- netstat -an | head -20: ดู connections
- ping -c 3 [host]: ทดสอบ network

### Security
- sudo ufw status: ดูสถานะ firewall
- sudo fail2ban-client status: ดูสถานะ fail2ban
- sudo fail2ban-client status sshd: ดู banned IPs
- last -10: ดู login history
- who: ดูใครกำลัง login

### Logs
- tail -20 /var/log/auth.log: ดู auth log
- tail -20 /var/log/syslog: ดู system log
- journalctl -n 20: ดู journal log

### Package Management
- sudo apt update: อัพเดท package list
- sudo apt install -y [package]: ติดตั้งโปรแกรม
- apt list --installed | grep [name]: ดูโปรแกรมที่ติดตั้ง

## คำสั่งที่ห้าม (Blacklist)
- rm -rf: ลบไฟล์อันตราย
- dd: เขียน disk โดยตรง
- mkfs: format disk
- shutdown/reboot: ปิด/restart เครื่อง
- passwd: เปลี่ยน password
