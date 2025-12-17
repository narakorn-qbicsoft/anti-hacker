# Backup & Recovery - การสำรองและกู้คืนข้อมูล

## ทำไมต้อง Backup?
- ป้องกัน Ransomware เข้ารหัสข้อมูล
- กู้คืนเมื่อ disk เสีย
- ย้อนกลับเมื่อ config ผิดพลาด
- Disaster Recovery

## กฎ 3-2-1 Backup
- 3 copies ของข้อมูล
- 2 storage types ต่างกัน
- 1 copy offsite (cloud/remote)

## คำสั่ง Backup พื้นฐาน

### rsync (แนะนำ)
rsync -avz --progress /source/ /backup/
rsync -avz -e ssh /local/ user@remote:/backup/

### tar.gz
tar -czvf backup-$(date +%Y%m%d).tar.gz /path/to/backup

### Database Backup
mysqldump -u root -p database > backup.sql
pg_dump database > backup.sql

## Automated Backup Script
#!/bin/bash
BACKUP_DIR="/backup/$(date +%Y%m%d)"
mkdir -p $BACKUP_DIR
rsync -avz /var/www/ $BACKUP_DIR/www/
rsync -avz /etc/ $BACKUP_DIR/etc/
mysqldump --all-databases > $BACKUP_DIR/db.sql

## ตั้ง Cron Job
crontab -e
# ทุกวัน 2:00 AM
0 2 * * * /home/user/backup.sh

## ทดสอบ Restore
- ทดสอบ restore ทุกเดือน
- ตรวจสอบว่าไฟล์ครบถ้วน
- ทดสอบบน test server ก่อน
