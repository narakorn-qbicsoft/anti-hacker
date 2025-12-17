#!/usr/bin/env python3
import ftplib
import sys

def test_ftp():
    try:
        print("กำลังเชื่อมต่อ FTP...")
        ftp = ftplib.FTP('localhost', timeout=10)
        print("✅ เชื่อมต่อสำเร็จ")
        
        # ใช้ user tom กับ password ของ system
        print("\nกำลัง login ด้วย user tom...")
        # คุณต้องใส่ password ของ user tom ตรงนี้
        password = input("กรุณาใส่ password สำหรับ user tom: ")
        ftp.login('tom', password)
        print("✅ Login สำเร็จ")
        
        print("\n--- Current directory ---")
        ftp.retrlines('LIST')
        
        print("\n--- ทดสอบไปที่ / ---")
        ftp.cwd('/')
        ftp.retrlines('LIST')
        
        print("\n✅ FTP ทำงานได้ปกติ")
        ftp.quit()
        
    except Exception as e:
        print(f"❌ Error: {e}")

if __name__ == "__main__":
    test_ftp()
