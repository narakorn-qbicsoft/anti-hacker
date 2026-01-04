# 🎯 Security Scenarios & Solutions

## Scenario 1: SSH Brute Force Attack

### สัญญาณ
- Failed login attempts เพิ่มขึ้นมาก
- IP หลายตัวพยายาม login
- SSH logs แสดง "authentication failure"

### วิเคราะห์
```bash
grep "Failed password" /var/log/auth.log | tail -20
fail2ban-client status sshd
```

### แก้ไข
```bash
# Ban IP ทันที
fail2ban-client set sshd banip <IP>

# หรือ block ผ่าน iptables
iptables -A INPUT -s <IP> -j DROP
```

### ป้องกัน
- ใช้ key-based authentication
- เปลี่ยน SSH port
- ติดตั้ง fail2ban

---

## Scenario 2: Port Scanning

### สัญญาณ
- หลาย connections จาก IP เดียวกัน
- เข้า ports ต่างๆ รวดเร็ว
- Network card ทำงานหนัก

### วิเคราะห์
```bash
netstat -an | grep <IP>
tcpdump -i eth0 src host <IP>
```

### แก้ไข
```bash
# Block IP
iptables -A INPUT -s <IP> -j DROP

# Block และ log
iptables -A INPUT -s <IP> -j LOG --log-prefix "SCAN: "
iptables -A INPUT -s <IP> -j DROP
```

### ป้องกัน
- Firewall rules
- Port knocking
- IDS/IPS

---

## Scenario 3: Crypto Mining

### สัญญาณ
- CPU usage 100% ตลอด
- Process แปลกๆ เช่น xmrig, cpuminer
- Network ไปยัง mining pool

### วิเคราะห์
```bash
ps aux | grep -E "xmrig|miner|cryptonight"
top -c
netstat -an | grep :3333
```

### แก้ไข
```bash
# Kill process
killall xmrig
pkill -f miner

# ลบไฟล์
find / -name "*miner*" -exec rm -f {} \;

# Block mining pools
iptables -A OUTPUT -p tcp --dport 3333 -j DROP
```

### ป้องกัน
- Monitor CPU usage
- Block mining ports
- Regular scans

---

## Scenario 4: Suspicious File Changes

### สัญญาณ
- FIM alerts
- /etc/passwd หรือ /etc/shadow ถูกแก้ไข
- New executables in /tmp

### วิเคราะห์
```bash
# ดูการเปลี่ยนแปลง
diff /etc/passwd /etc/passwd.bak

# หา files ที่แก้ไขล่าสุด
find /etc -mtime -1 -ls

# ดู recently modified executables
find /tmp /var/tmp -type f -executable -mtime -1
```

### แก้ไข
```bash
# Restore from backup
cp /etc/passwd.bak /etc/passwd

# Remove suspicious files
rm /tmp/suspicious_file

# Check for backdoors
grep ":0:" /etc/passwd
```

---

## Scenario 5: DDoS Attack

### สัญญาณ
- Bandwidth เต็ม
- Response time ช้ามาก
- Connections เยอะผิดปกติ

### วิเคราะห์
```bash
netstat -an | wc -l
ss -s
iftop
```

### แก้ไข
```bash
# Rate limiting
iptables -A INPUT -p tcp --dport 80 -m limit --limit 25/minute -j ACCEPT

# Drop invalid packets
iptables -A INPUT -m state --state INVALID -j DROP

# SYN flood protection
echo 1 > /proc/sys/net/ipv4/tcp_syncookies
```

---

## Scenario 6: Rootkit Detection

### สัญญาณ
- rkhunter/chkrootkit alerts
- Hidden processes
- System behaving strangely

### วิเคราะห์
```bash
rkhunter --check
chkrootkit
```

### แก้ไข
- Isolate system
- Boot from clean media
- Reinstall if confirmed

---

## Scenario 7: Web Shell Upload

### สัญญาณ
- New PHP/shell files in web directory
- Outbound connections from web server
- Strange web logs

### วิเคราะห์
```bash
find /var/www -name "*.php" -mtime -1
grep -r "eval(" /var/www/
grep -r "base64_decode" /var/www/
```

### แก้ไข
```bash
# Remove web shells
find /var/www -name "*.php" -mtime -1 -exec rm {} \;

# Fix permissions
chown -R www-data:www-data /var/www
chmod -R 755 /var/www
```

---

## Scenario 8: Container Escape

### สัญญาณ
- Docker container accessing host filesystem
- Unusual network from container
- Container running as root

### วิเคราะห์
```bash
docker inspect <container>
docker logs <container>
docker top <container>
```

### แก้ไข
```bash
docker stop <container>
docker rm <container>
```

---

## Quick Reference

| Scenario | First Action | Tool |
|----------|--------------|------|
| Brute Force | Ban IP | fail2ban |
| Port Scan | Block IP | iptables |
| Crypto Mining | Kill process | kill/pkill |
| File Changes | Restore backup | cp |
| DDoS | Rate limit | iptables |
| Rootkit | Isolate | rkhunter |
| Web Shell | Remove file | rm |
| Container | Stop container | docker |

## Emergency Commands

```bash
# Kill all connections from IP
ss -K dst <IP>

# Block all incoming (emergency)
iptables -P INPUT DROP

# List all users
cat /etc/passwd

# Check listening ports
ss -tulpn
```
