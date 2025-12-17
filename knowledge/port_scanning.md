# Port Scanning - การสแกน Port

## Port Scanning คืออะไร?
Port Scanning คือเทคนิคที่แฮกเกอร์ใช้ตรวจสอบว่า Server เปิด port อะไรบ้าง
เพื่อหาช่องโหว่ในการโจมตี

## เครื่องมือที่แฮกเกอร์ใช้
- nmap - เครื่องมือยอดนิยมสำหรับ scan port
- masscan - สแกนเร็วมาก ใช้สแกนทั้ง internet
- zmap - สแกน port เดียวแต่เร็วมาก

## อาการที่บ่งบอกว่าถูก Port Scan
- มี connection จาก IP เดียวกันมาหลาย port ในเวลาสั้นๆ
- Log แสดง connection attempts ที่ ports ที่ไม่ได้เปิด
- Firewall log แสดง dropped packets จำนวนมาก

## วิธีป้องกัน Port Scanning

### 1. ปิด Port ที่ไม่จำเป็น
ตรวจสอบ port ที่เปิด: sudo netstat -tlnp
ปิด port ด้วย UFW: sudo ufw deny [port]

### 2. ใช้ Fail2Ban สำหรับ Port Scan
สร้างไฟล์ /etc/fail2ban/jail.d/portscan.conf:
[portscan]
enabled = true
filter = portscan
action = iptables-allports[name=portscan]
logpath = /var/log/syslog
maxretry = 10
findtime = 60
bantime = 3600

### 3. Rate Limiting ด้วย iptables
sudo iptables -A INPUT -p tcp --syn -m limit --limit 1/s -j ACCEPT
sudo iptables -A INPUT -p tcp --syn -j DROP

## คำสั่งตรวจสอบ
ดู port ที่เปิด: sudo ss -tlnp
ดู firewall rules: sudo ufw status verbose
ดู connection ล่าสุด: sudo netstat -an | head -20
