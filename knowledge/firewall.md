# UFW Firewall - การใช้งาน Firewall บน Ubuntu

## UFW คืออะไร?
UFW (Uncomplicated Firewall) คือ firewall ที่ใช้งานง่ายบน Ubuntu/Debian

## การเปิดใช้งาน
เปิด: sudo ufw enable
ปิด: sudo ufw disable
สถานะ: sudo ufw status verbose

## กฎพื้นฐาน

### อนุญาต (Allow)
sudo ufw allow 22
sudo ufw allow 80
sudo ufw allow 443
sudo ufw allow from 192.168.1.100
sudo ufw allow from 192.168.1.100 to any port 22

### บล็อค (Deny)
sudo ufw deny 23
sudo ufw deny from 192.168.1.100

### ลบกฎ
sudo ufw status numbered
sudo ufw delete 3
sudo ufw delete allow 80

## Port ที่ควรเปิด
- 22 SSH (จำเป็น)
- 80 HTTP (ถ้ามี web)
- 443 HTTPS (แนะนำ)

## Port ที่ควรปิด (อันตราย)
- 21 FTP (ไม่เข้ารหัส)
- 23 Telnet (ไม่เข้ารหัส)
- 135,139,445 SMB/NetBIOS (Windows worms)
- 3389 RDP (เป้า ransomware)
- 5900 VNC (ไม่ปลอดภัย)

บล็อค port อันตราย:
sudo ufw deny 21
sudo ufw deny 23
sudo ufw deny 135
sudo ufw deny 139
sudo ufw deny 445
sudo ufw deny 3389
sudo ufw deny 5900

## Rate Limiting
sudo ufw limit ssh
sudo ufw limit 22/tcp

## Best Practices
1. เปิด Firewall เสมอ
2. Default deny incoming
3. อนุญาตเฉพาะ port ที่จำเป็น
4. ใช้ rate limiting สำหรับ SSH
