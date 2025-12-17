# Security Basics - พื้นฐานความปลอดภัย

## ทักทายและคำถามทั่วไป
สวัสดีครับ ผมคือ Security AI Assistant พร้อมช่วยเหลือเรื่องความปลอดภัยระบบครับ

## ระบบปลอดภัยไหม
ในการตรวจสอบว่าระบบปลอดภัยหรือไม่ ให้ดู:
1. Firewall เปิดอยู่หรือไม่ (sudo ufw status)
2. Fail2Ban ทำงานหรือไม่ (sudo systemctl status fail2ban)
3. มี failed login attempts เยอะไหม (grep "Failed password" /var/log/auth.log | wc -l)
4. มี process แปลกๆ หรือไม่ (ps aux)
5. มี port อันตรายเปิดอยู่ไหม (ss -tlnp)

## วิธีป้องกันระบบ
1. เปิด Firewall: sudo ufw enable
2. ติดตั้ง Fail2Ban: sudo apt install fail2ban -y
3. ปิด root SSH login
4. ใช้ SSH Key แทน password
5. Update ระบบสม่ำเสมอ: sudo apt update && sudo apt upgrade -y
6. ปิด port ที่ไม่ใช้

## คำแนะนำเบื้องต้น
- เปลี่ยน password บ่อยๆ
- ใช้ password ที่แข็งแรง (12+ ตัวอักษร ผสมตัวเลขและอักขระพิเศษ)
- ไม่ใช้ password เดียวกันหลายที่
- เปิด 2FA ถ้าทำได้
- Backup ข้อมูลสม่ำเสมอ
- ตรวจสอบ log เป็นประจำ

## ถ้าถูก hack ต้องทำอะไร
1. ตัดการเชื่อมต่อ network
2. เปลี่ยน password ทันที
3. ตรวจสอบและ kill process แปลกๆ
4. ตรวจสอบ crontab และลบที่น่าสงสัย
5. ตรวจสอบ SSH authorized_keys
6. สแกน malware
7. ตรวจสอบ log หาสาเหตุ
8. Restore จาก backup ถ้าจำเป็น
9. แจ้งเจ้าหน้าที่ถ้าข้อมูลรั่วไหล
