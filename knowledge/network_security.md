# Network Security - การรักษาความปลอดภัยเครือข่าย

## พื้นฐาน Network Security
- ปิด ports ที่ไม่จำเป็น
- ใช้ firewall
- แยก network segments
- Monitor traffic

## คำสั่งตรวจสอบ Network

### ดู ports ที่เปิด
sudo netstat -tlnp
sudo ss -tlnp
sudo lsof -i -P -n | grep LISTEN

### ดู connections ปัจจุบัน
netstat -an | grep ESTABLISHED
ss -s  # summary

### ดู routing table
ip route
route -n

### ตรวจสอบ DNS
nslookup domain.com
dig domain.com

## Network Monitoring Tools
- iftop - ดู bandwidth แบบ real-time
- nethogs - ดู bandwidth ต่อ process
- tcpdump - capture packets
- wireshark - analyze packets (GUI)

## tcpdump Examples
# ดู traffic บน port 80
sudo tcpdump -i eth0 port 80

# ดู traffic จาก IP เฉพาะ
sudo tcpdump -i eth0 src 192.168.1.100

# บันทึกลงไฟล์
sudo tcpdump -i eth0 -w capture.pcap

## ป้องกัน Network Attacks
- ใช้ private IP สำหรับ internal
- ตั้ง rate limiting
- ใช้ IDS/IPS (Snort, Suricata)
- Enable SYN cookies
