# SSH Security - การรักษาความปลอดภัย SSH

## SSH Brute Force Attack คืออะไร?
SSH Brute Force Attack คือการโจมตีที่แฮกเกอร์พยายามเดารหัสผ่าน SSH ซ้ำๆ หลายพันหรือหลายล้านครั้ง โดยใช้ dictionary หรือ wordlist ที่รวบรวมรหัสผ่านที่คนนิยมใช้

## อาการที่บ่งบอกว่าถูก Brute Force
- มี Failed login attempts จำนวนมากใน /var/log/auth.log
- IP เดียวกันพยายาม login หลายร้อยครั้ง
- พยายาม login ด้วย username ที่ไม่มีในระบบ เช่น root, admin, test
- การโจมตีเกิดขึ้นตลอด 24 ชั่วโมง

## วิธีป้องกัน SSH Brute Force

### 1. ใช้ Fail2Ban
ติดตั้ง: sudo apt install fail2ban -y
เปิดใช้งาน: sudo systemctl enable fail2ban && sudo systemctl start fail2ban
ตรวจสอบสถานะ: sudo fail2ban-client status sshd

Fail2Ban จะ ban IP ที่พยายาม login ผิดเกิน 5 ครั้งโดยอัตโนมัติ

### 2. เปลี่ยน SSH Port
แก้ไฟล์: sudo nano /etc/ssh/sshd_config
เปลี่ยน Port 22 เป็น port อื่น เช่น Port 2222
restart: sudo systemctl restart sshd

### 3. ปิด Root Login
แก้ไฟล์ /etc/ssh/sshd_config: PermitRootLogin no
restart: sudo systemctl restart sshd

### 4. ใช้ SSH Key แทน Password
สร้าง key: ssh-keygen -t ed25519
copy public key: ssh-copy-id user@server
ปิด password: PasswordAuthentication no

### 5. ใช้ UFW Firewall
อนุญาตเฉพาะ IP: sudo ufw allow from 192.168.1.0/24 to any port 22
limit connection: sudo ufw limit ssh

## คำสั่งตรวจสอบการโจมตี
ดู failed login: grep "Failed password" /var/log/auth.log | tail -50
นับจำนวนต่อ IP: grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head -20
ดู IP ที่ถูก ban: sudo fail2ban-client status sshd

## การ Block IP ด้วยมือ
UFW: sudo ufw deny from IP_ADDRESS
Fail2Ban: sudo fail2ban-client set sshd banip IP_ADDRESS
iptables: sudo iptables -A INPUT -s IP_ADDRESS -j DROP
