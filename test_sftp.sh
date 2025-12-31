#!/bin/bash

echo "🔐 ทดสอบ SFTP การเชื่อมต่อและ list directory"
echo "=============================================="
echo ""

# ทดสอบว่า user tom สามารถ SFTP ได้หรือไม่
echo "📝 วิธีทดสอบ SFTP (port 22):"
echo ""
echo "1. เชื่อมต่อ SFTP:"
echo "   sftp tom@localhost"
echo ""
echo "2. คำสั่ง SFTP ที่ใช้ได้:"
echo "   pwd              - แสดง directory ปัจจุบัน"
echo "   ls               - list ไฟล์"
echo "   cd /             - ไปที่ root directory"
echo "   cd /home         - ไปที่ /home"
echo "   cd /etc          - ไปที่ /etc"
echo "   get filename     - ดาวน์โหลดไฟล์"
echo "   put filename     - อัพโหลดไฟล์"
echo "   exit             - ออกจาก SFTP"
echo ""
echo "3. ทดสอบแบบอัตโนมัติ (ต้องใส่รหัสผ่าน):"
echo "   sftp tom@localhost << EOF"
echo "   pwd"
echo "   ls"
echo "   cd /"
echo "   ls"
echo "   cd /home"
echo "   ls"
echo "   exit"
echo "   EOF"
echo ""
echo "=============================================="
echo ""

# ตรวจสอบว่า SSH/SFTP ทำงานหรือไม่
if sudo systemctl is-active --quiet ssh; then
    echo "✅ SSH/SFTP Service: กำลังทำงาน"
else
    echo "❌ SSH/SFTP Service: ไม่ทำงาน"
    exit 1
fi

# ตรวจสอบ port 22
if sudo netstat -tulpn | grep -q ":22.*LISTEN"; then
    echo "✅ Port 22: เปิดอยู่"
    sudo netstat -tulpn | grep ":22.*LISTEN"
else
    echo "❌ Port 22: ปิดอยู่"
    exit 1
fi

echo ""
echo "=============================================="
echo "✅ SFTP พร้อมใช้งานที่ port 22"
echo "=============================================="
