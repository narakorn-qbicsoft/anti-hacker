# 📚 Complete Security Glossary

## A

### APT (Advanced Persistent Threat)
การโจมตีที่มีเป้าหมายชัดเจน ซับซ้อน ยาวนาน มักมาจากกลุ่มที่ได้รับการสนับสนุนจากรัฐ

### Authentication
การยืนยันตัวตนว่าเป็นใคร (Who are you?)

### Authorization
การตรวจสอบสิทธิ์ว่าทำอะไรได้ (What can you do?)

## B

### Backdoor
ประตูหลังที่แฮกเกอร์สร้างไว้เพื่อเข้าระบบอีกครั้งโดยไม่ต้อง authenticate

### Botnet
เครือข่ายคอมพิวเตอร์ที่ถูก malware ควบคุม ใช้โจมตี DDoS

### Brute Force
พยายามเดา password ทุกรูปแบบจนกว่าจะถูก

## C

### C2 (Command and Control)
เซิร์ฟเวอร์ที่แฮกเกอร์ใช้ควบคุม malware

### CIA Triad
- **C**onfidentiality: ความลับ
- **I**ntegrity: ความถูกต้อง
- **A**vailability: ความพร้อมใช้งาน

### CVE (Common Vulnerabilities and Exposures)
รหัสมาตรฐานสำหรับช่องโหว่ เช่น CVE-2021-44228 (Log4j)

### Cryptojacking
ใช้ทรัพยากรเครื่องเหยื่อขุด cryptocurrency โดยไม่ได้รับอนุญาต

## D

### DDoS (Distributed Denial of Service)
โจมตีด้วย traffic จากหลายแหล่งทำให้ระบบล่ม

### Defense in Depth
หลายชั้นของการป้องกัน ไม่พึ่งพาอันเดียว

## E

### Exploit
โค้ดหรือเทคนิคที่ใช้โจมตีช่องโหว่

### Exfiltration
การขโมยข้อมูลออกจากระบบ

## F

### Fail2ban
เครื่องมือ ban IP ที่พยายาม brute force

### Firewall
กำแพงกรอง traffic เข้า-ออกระบบ

### FIM (File Integrity Monitoring)
ตรวจสอบการเปลี่ยนแปลงไฟล์สำคัญ

## H

### Honeypot
กับดักล่อแฮกเกอร์เพื่อเก็บข้อมูลการโจมตี

### Hash
ฟังก์ชันแปลงข้อมูลเป็นค่าคงที่ เช่น SHA256, MD5

## I

### IDS (Intrusion Detection System)
ตรวจจับการบุกรุก

### IPS (Intrusion Prevention System)
ตรวจจับและป้องกันการบุกรุก

### IoC (Indicator of Compromise)
หลักฐานที่แสดงว่าระบบถูกโจมตี

## J

### Jail
สภาพแวดล้อมที่จำกัดสิทธิ์ เช่น fail2ban jail

## K

### Keylogger
มัลแวร์บันทึกการกดแป้นพิมพ์

## L

### Lateral Movement
การเคลื่อนที่ไปยังเครื่องอื่นในเครือข่ายหลังเข้าเครื่องแรกได้

### Log
บันทึกเหตุการณ์ในระบบ

## M

### Malware
ซอฟต์แวร์ที่เป็นอันตราย (Virus, Trojan, Worm, Ransomware)

### MITRE ATT&CK
Framework แยกประเภทเทคนิคการโจมตี

### MFA (Multi-Factor Authentication)
ยืนยันตัวตนหลายขั้นตอน

## N

### NAT (Network Address Translation)
แปลง IP address ระหว่าง public และ private

### NIST
National Institute of Standards and Technology (มาตรฐาน security)

## O

### OWASP
Open Web Application Security Project (รายการช่องโหว่เว็บยอดนิยม)

## P

### Payload
ส่วนของ malware ที่ทำงานจริง

### Penetration Testing (Pentest)
ทดสอบเจาะระบบหาช่องโหว่

### Phishing
หลอกลวงให้เปิดเผยข้อมูล

### Port Scanning
สแกนหา port ที่เปิดอยู่

## R

### Ransomware
เข้ารหัสไฟล์แล้วเรียกค่าไถ่

### Rootkit
ซ่อน malware ในระดับ OS

### RCE (Remote Code Execution)
รันโค้ดจากระยะไกล (ช่องโหว่ร้ายแรงมาก)

## S

### SIEM (Security Information and Event Management)
รวบรวมและวิเคราะห์ log จากหลายแหล่ง

### SOC (Security Operations Center)
ศูนย์ปฏิบัติการความปลอดภัย

### SQL Injection
โจมตีโดยส่ง SQL command ผ่าน input

### SSH (Secure Shell)
โปรโตคอลเข้าถึงระบบระยะไกลแบบเข้ารหัส (port 22)

## T

### Threat
ภัยคุกคามที่อาจเกิดขึ้น

### TLS/SSL
เข้ารหัสการสื่อสาร (HTTPS)

### Trojan
มัลแวร์ปลอมตัวเป็นโปรแกรมปกติ

## V

### VPN (Virtual Private Network)
เครือข่ายส่วนตัวเสมือน

### Vulnerability
ช่องโหว่ในระบบ

## W

### Worm
มัลแวร์ที่แพร่กระจายเองได้

### Whitelist
รายการที่อนุญาต

## X

### XSS (Cross-Site Scripting)
โจมตีโดยฝัง script ในเว็บ

## Z

### Zero-Day
ช่องโหว่ที่ยังไม่มี patch

---

## Common Ports

| Port | Service | Risk |
|------|---------|------|
| 21 | FTP | ⚠️ ไม่เข้ารหัส |
| 22 | SSH | ✅ เข้ารหัส |
| 23 | Telnet | ❌ อันตราย |
| 25 | SMTP | ⚠️ Email |
| 53 | DNS | ⚠️ DNS |
| 80 | HTTP | ⚠️ ไม่เข้ารหัส |
| 443 | HTTPS | ✅ เข้ารหัส |
| 3306 | MySQL | ⚠️ Database |
| 3389 | RDP | ⚠️ Remote Desktop |
| 5432 | PostgreSQL | ⚠️ Database |
| 6379 | Redis | ⚠️ Cache |

## Severity Levels

| Level | CVSS | Action |
|-------|------|--------|
| Critical | 9.0-10.0 | แก้ทันที |
| High | 7.0-8.9 | แก้ภายใน 24 ชม. |
| Medium | 4.0-6.9 | แก้ภายใน 7 วัน |
| Low | 0.1-3.9 | แก้ตามแผน |
