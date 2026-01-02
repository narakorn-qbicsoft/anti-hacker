# Security Terms Knowledge Base

## การโจมตีทั่วไป (Common Attacks)

### Brute Force Attack
การโจมตีแบบลองรหัสผ่านซ้ำๆ จนกว่าจะถูก
- **วิธีป้องกัน**: ใช้ Fail2Ban, จำกัดการ login, ใช้ MFA

### DDoS (Distributed Denial of Service)
การโจมตีด้วยการส่ง traffic มหาศาลให้ server ล่ม
- **วิธีป้องกัน**: ใช้ CDN, Rate limiting, Cloudflare

### SQL Injection
การใส่คำสั่ง SQL เข้าไปใน input เพื่อโจมตี database
- **วิธีป้องกัน**: ใช้ Prepared statements, Input validation

### XSS (Cross-Site Scripting)
การใส่ script ลงใน web page เพื่อขโมยข้อมูล
- **วิธีป้องกัน**: Escape output, CSP headers

### Phishing
การหลอกให้เปิดเผยข้อมูลสำคัญผ่าน email หรือ website ปลอม
- **วิธีป้องกัน**: Security awareness, Email filtering

### Man-in-the-Middle (MITM)
การดักจับ traffic ระหว่างทาง
- **วิธีป้องกัน**: ใช้ HTTPS, VPN, Certificate pinning

### Ransomware
มัลแวร์ที่เข้ารหัสไฟล์แล้วเรียกค่าไถ่
- **วิธีป้องกัน**: Backup, Patch updates, Email security

## เครื่องมือ Security

### Fail2Ban
ป้องกัน brute force โดยแบน IP ที่ login ผิดหลายครั้ง
- Config: /etc/fail2ban/jail.local
- ดู status: fail2ban-client status sshd

### iptables/nftables
Firewall ระดับ kernel ของ Linux
- ดู rules: iptables -L -n

### UFW (Uncomplicated Firewall)
Firewall ที่ใช้งานง่ายบน Ubuntu
- เปิด: ufw enable
- Allow port: ufw allow 22

### ClamAV
Antivirus สำหรับ Linux
- สแกน: clamscan -r /path

## Best Practices

1. **ใช้ SSH Key แทน Password**
2. **เปลี่ยน SSH Port** จาก 22
3. **ปิด Root Login** ผ่าน SSH
4. **Update ระบบสม่ำเสมอ**
5. **ใช้ Firewall** จำกัด ports
6. **เปิด 2FA/MFA**
7. **Backup ข้อมูลเป็นประจำ**
8. **Monitor Logs** ตลอดเวลา
9. **ใช้ Strong Passwords**
10. **Principle of Least Privilege**
