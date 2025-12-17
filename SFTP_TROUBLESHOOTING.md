# แก้ไขปัญหา SFTP Directory Listing

## อาการ
- เชื่อมต่อ SFTP ได้
- pwd ทำงานได้
- ls ไม่ทำงาน (Failed to retrieve directory listing)

## สาเหตุที่เป็นไปได้
1. SFTP subsystem ไม่ถูกต้อง
2. Permissions ของ home directory ไม่ถูกต้อง
3. SELinux/AppArmor blocking
4. Client และ Server ใช้ protocol version ไม่ตรงกัน

## การแก้ไขที่ทำแล้ว

### 1. อัพเดท SFTP Subsystem
```bash
sudo nano /etc/ssh/sshd_config.d/99-sftp.conf
```

เปลี่ยนเป็น:
```
# SFTP Configuration with detailed logging
Subsystem sftp /usr/lib/openssh/sftp-server -l INFO

# Additional settings for better compatibility
UsePAM yes
X11Forwarding yes
PrintMotd no
AcceptEnv LANG LC_*
LogLevel VERBOSE
```

### 2. ตรวจสอบ Permissions
```bash
ls -ld /home/tom
# ควรได้: drwxr-xr-x tom tom
```

### 3. รีสตาร์ท SSH
```bash
sudo systemctl restart ssh
```

## วิธีทดสอบ

### ทดสอบจาก Command Line
```bash
sftp tom@210.1.58.138
> pwd
> ls -la
> cd /
> ls
```

### ดู Log แบบ Real-time
```bash
# Terminal 1: ดู log
sudo tail -f /var/log/auth.log

# Terminal 2: เชื่อมต่อ SFTP
sftp tom@210.1.58.138
```

### ดู SFTP Log เฉพาะ
```bash
sudo grep -i "sftp\|subsystem" /var/log/auth.log | tail -20
```

## หากยังมีปัญหา

### ทางเลือก 1: ใช้ SCP แทน
```bash
# ดาวน์โหลด
scp tom@210.1.58.138:/path/to/file ./

# อัพโหลด
scp ./file tom@210.1.58.138:/path/to/destination/
```

### ทางเลือก 2: Mount เป็น Network Drive
```bash
# Linux
sudo apt-get install sshfs
mkdir ~/remote
sshfs tom@210.1.58.138:/home/tom ~/remote

# Windows: ใช้ SSHFS-Win หรือ WinSCP
```

### ทางเลือก 3: ใช้ rsync
```bash
# Sync ไฟล์
rsync -avz -e ssh tom@210.1.58.138:/home/tom/ ./local_backup/
```

## Client Settings (FileZilla)

ถ้าใช้ FileZilla ลองเปลี่ยนการตั้งค่า:

1. **Edit > Settings > Connection > SFTP**
   - เพิ่ม key file (ถ้ามี)

2. **Edit > Settings > Connection > FTP > Transfer Mode**
   - เปลี่ยนเป็น "Passive"

3. **Edit > Settings > Connection > FTP > Active Mode**
   - ปิด "Limit local ports"

4. **Site Manager > Advanced**
   - Default remote directory: `/home/tom`
   - Transfer mode: Default

## ตรวจสอบเพิ่มเติม

### ตรวจสอบว่า SFTP Server กำลังใช้ binary ไหน
```bash
ps aux | grep sftp
```

### ทดสอบ SSH connection
```bash
ssh tom@210.1.58.138 "ls -la /home/tom"
```

### ตรวจสอบ Firewall
```bash
sudo ufw status
sudo iptables -L -n | grep 22
```

### ตรวจสอบ SELinux (ถ้ามี)
```bash
getenforce
# ถ้าเป็น Enforcing ให้ลอง:
sudo setenforce 0
# ทดสอบ SFTP อีกครั้ง
```

## Contact Support
หากทำทุกอย่างแล้วยังไม่ได้ ให้ส่ง log มาที่:
```bash
sudo journalctl -u ssh -n 100 > ssh_debug.log
sudo tail -100 /var/log/auth.log > auth_debug.log
```
