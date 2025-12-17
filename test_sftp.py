#!/usr/bin/env python3
import paramiko
import sys
import os

def test_sftp(host, port, username, password):
    try:
        print(f"🔐 กำลังเชื่อมต่อ SFTP ไปยัง {host}:{port} ด้วย user {username}...")
        
        # สร้าง SSH client
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        # เชื่อมต่อ
        ssh.connect(host, port=port, username=username, password=password, timeout=10)
        print("✅ เชื่อมต่อสำเร็จ!")
        
        # เปิด SFTP session
        sftp = ssh.open_sftp()
        print("✅ SFTP session เปิดสำเร็จ!")
        
        # ทดสอบ list directory ปัจจุบัน
        print(f"\n📁 Current directory: {sftp.getcwd() or '~'}")
        print("ไฟล์ใน home directory:")
        for item in sftp.listdir('.'):
            print(f"  - {item}")
        
        # ทดสอบไปที่ root directory
        print("\n📁 ทดสอบเปลี่ยนไปที่ /")
        sftp.chdir('/')
        print(f"Current directory: {sftp.getcwd()}")
        print("ไฟล์ใน / :")
        for item in sftp.listdir('.'):
            print(f"  - {item}")
        
        # ทดสอบไปที่ /home
        print("\n📁 ทดสอบเปลี่ยนไปที่ /home")
        sftp.chdir('/home')
        print(f"Current directory: {sftp.getcwd()}")
        print("ไฟล์ใน /home :")
        for item in sftp.listdir('.'):
            print(f"  - {item}")
        
        # ทดสอบไปที่ /etc
        print("\n📁 ทดสอบเปลี่ยนไปที่ /etc")
        sftp.chdir('/etc')
        print(f"Current directory: {sftp.getcwd()}")
        print("ไฟล์ใน /etc (แสดง 10 ไฟล์แรก):")
        for i, item in enumerate(sftp.listdir('.')):
            if i >= 10:
                break
            print(f"  - {item}")
        
        print("\n✅ SFTP ทำงานได้ปกติ! สามารถ list และเข้าถึงได้ทุก directory")
        
        sftp.close()
        ssh.close()
        return True
        
    except Exception as e:
        print(f"\n❌ Error: {e}")
        import traceback
        traceback.print_exc()
        return False

if __name__ == "__main__":
    host = "localhost"
    port = 22
    username = "tom"
    
    if len(sys.argv) > 1:
        password = sys.argv[1]
    else:
        password = input(f"กรุณาใส่ password สำหรับ user {username}: ")
    
    test_sftp(host, port, username, password)
