# SSL/TLS Security - การรักษาความปลอดภัย HTTPS

## SSL/TLS คืออะไร?
SSL/TLS เป็นโปรโตคอลเข้ารหัสข้อมูลระหว่าง client และ server
ทำให้ข้อมูลที่ส่งผ่านเน็ตเวิร์คไม่ถูกดักจับได้

## ทำไมต้องใช้ HTTPS?
- เข้ารหัสข้อมูล password, credit card
- ป้องกัน Man-in-the-Middle attack
- SEO ดีขึ้น (Google ให้ความสำคัญ)
- แสดงว่าเว็บน่าเชื่อถือ (แม่กุญแจเขียว)

## วิธีติดตั้ง Let's Encrypt (ฟรี)

### ติดตั้ง Certbot
sudo apt update
sudo apt install certbot python3-certbot-nginx -y

### ขอ Certificate
sudo certbot --nginx -d yourdomain.com

### Auto-renew
sudo certbot renew --dry-run

## ตรวจสอบ SSL Certificate
openssl s_client -connect yourdomain.com:443 -servername yourdomain.com

## ดูวันหมดอายุ Certificate
echo | openssl s_client -connect yourdomain.com:443 2>/dev/null | openssl x509 -noout -dates

## Best Practices
- ใช้ TLS 1.2 ขึ้นไป (ปิด TLS 1.0, 1.1)
- ใช้ strong cipher suites
- เปิด HSTS header
- ตั้ง auto-renew certificate
