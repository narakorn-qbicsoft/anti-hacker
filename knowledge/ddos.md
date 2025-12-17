# DDoS Protection - การป้องกัน DDoS

## DDoS คืออะไร?
DDoS (Distributed Denial of Service) คือการโจมตีที่ส่ง traffic จำนวนมหาศาลมายังเซิร์ฟเวอร์ เพื่อทำให้ระบบล่ม

## ประเภทของ DDoS
- UDP Flood - ส่ง UDP packets จำนวนมาก
- ICMP Flood - ส่ง ping จำนวนมาก
- SYN Flood - ส่ง TCP SYN ไม่ทำ handshake
- HTTP Flood - ส่ง HTTP requests จำนวนมาก
- Slowloris - เปิด connection ค้างไว้

## สัญญาณว่าถูก DDoS
- Website โหลดช้ามากหรือไม่ได้
- CPU/RAM/Bandwidth สูงผิดปกติ
- มี requests จาก IP เดียวกันมหาศาล
- Error 503 Service Unavailable

## การป้องกัน

### IPTables Rate Limiting
จำกัด connection: iptables -A INPUT -p tcp --dport 80 -m connlimit --connlimit-above 50 -j DROP
จำกัด SYN: iptables -A INPUT -p tcp --syn -m limit --limit 1/s --limit-burst 3 -j ACCEPT
Block invalid: iptables -A INPUT -m state --state INVALID -j DROP

### UFW Rate Limiting
sudo ufw limit 80/tcp
sudo ufw limit 443/tcp

### Sysctl Tuning
แก้ไข /etc/sysctl.conf:
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.ipv4.tcp_synack_retries = 1
net.ipv4.tcp_fin_timeout = 15

Apply: sudo sysctl -p

### Nginx Rate Limiting
limit_req_zone $binary_remote_addr zone=one:10m rate=10r/s;
limit_conn_zone $binary_remote_addr zone=addr:10m;

server {
    limit_req zone=one burst=20 nodelay;
    limit_conn addr 10;
}

## การตรวจจับ
ดู connections: netstat -an | grep :80 | wc -l
Top IPs: netstat -ntu | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -rn | head -20
Bandwidth: iftop -n

## การตอบสนอง
1. Block IP ที่โจมตี: sudo ufw deny from ATTACKER_IP
2. ติดต่อ ISP ขอความช่วยเหลือ
3. ใช้ CloudFlare หรือ CDN

## Best Practices
1. ใช้ CDN/CloudFlare
2. ซ่อน IP จริง
3. Rate limiting ทุก layer
4. Monitor traffic
