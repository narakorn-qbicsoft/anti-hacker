# User & Permission - การจัดการ User และสิทธิ์

## หลักการ Least Privilege
ให้สิทธิ์เท่าที่จำเป็นเท่านั้น ไม่มากไปกว่านี้

## คำสั่งจัดการ User

### สร้าง User ใหม่
sudo adduser username
sudo useradd -m -s /bin/bash username

### ลบ User
sudo userdel -r username

### เพิ่ม User เข้า Group
sudo usermod -aG groupname username
sudo usermod -aG sudo username  # ให้สิทธิ์ sudo

### ดู Groups ของ User
groups username
id username

## File Permissions

### อ่าน Permission
ls -la filename
# -rw-r--r-- = owner:rw, group:r, others:r

### chmod
chmod 755 file    # rwxr-xr-x
chmod 644 file    # rw-r--r--
chmod 600 file    # rw------- (private)
chmod +x script   # เพิ่ม execute

### chown
chown user:group file
chown -R user:group directory/

## Sudoers
sudo visudo
# เพิ่ม: username ALL=(ALL) NOPASSWD: ALL

## ตรวจสอบ SUID files (อันตราย)
find / -perm -4000 2>/dev/null

## Best Practices
- ไม่ใช้ root โดยตรง ใช้ sudo
- ตั้ง password policy ที่เข้มงวด
- ลบ user ที่ไม่ใช้แล้ว
- Review permissions เป็นประจำ
