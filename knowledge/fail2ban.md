# Fail2Ban - ระบบป้องกัน Brute Force อัตโนมัติ

## Fail2Ban คืออะไร?
Fail2Ban เป็นซอฟต์แวร์ที่คอยตรวจสอบ log files และ ban IP ที่พยายามโจมตีระบบโดยอัตโนมัติ

## การติดตั้ง
sudo apt update
sudo apt install fail2ban -y

## การเปิดใช้งาน
sudo systemctl enable fail2ban
sudo systemctl start fail2ban
sudo systemctl status fail2ban

## ตั้งค่า
สร้างไฟล์ local config: sudo cp /etc/fail2ban/jail.conf /etc/fail2ban/jail.local
แก้ไข: sudo nano /etc/fail2ban/jail.local

ตัวอย่าง:
[DEFAULT]
bantime = 10m
findtime = 10m
maxretry = 5
banaction = ufw

[sshd]
enabled = true
port = ssh
maxretry = 3
bantime = 1h

## คำสั่งที่ใช้บ่อย

### ดูสถานะ
sudo fail2ban-client status
sudo fail2ban-client status sshd
sudo fail2ban-client get sshd banned

### Ban/Unban IP
sudo fail2ban-client set sshd banip 192.168.1.100
sudo fail2ban-client set sshd unbanip 192.168.1.100
sudo fail2ban-client unban --all

### Reload Config
sudo fail2ban-client reload
sudo systemctl restart fail2ban

## ดู Log
sudo tail -f /var/log/fail2ban.log
sudo grep "Ban" /var/log/fail2ban.log

## Whitelist IP
ใน jail.local:
[DEFAULT]
ignoreip = 127.0.0.1/8 ::1 192.168.1.0/24

## Best Practices
1. ใช้ jail.local ไม่แก้ jail.conf
2. เริ่มจาก maxretry = 5 ค่อยๆ ลด
3. Whitelist IP ของตัวเอง
4. ตั้ง bantime 1h - 1d
