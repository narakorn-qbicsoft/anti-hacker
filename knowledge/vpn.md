# VPN Security - การรักษาความปลอดภัยด้วย VPN

## VPN คืออะไร?
VPN (Virtual Private Network) สร้าง tunnel เข้ารหัส
ระหว่างคุณกับ server ทำให้ traffic ปลอดภัย

## ประโยชน์ของ VPN
- เข้ารหัส traffic ทั้งหมด
- ซ่อน IP address จริง
- เข้าถึง server ภายในจากภายนอก
- Bypass geo-restrictions

## ติดตั้ง WireGuard (แนะนำ)

### Server Side
sudo apt install wireguard -y
wg genkey | tee privatekey | wg pubkey > publickey
sudo nano /etc/wireguard/wg0.conf

### Config Server
[Interface]
PrivateKey = <server-private-key>
Address = 10.0.0.1/24
ListenPort = 51820

[Peer]
PublicKey = <client-public-key>
AllowedIPs = 10.0.0.2/32

### เปิดใช้งาน
sudo wg-quick up wg0
sudo systemctl enable wg-quick@wg0

## ติดตั้ง OpenVPN
sudo apt install openvpn -y
wget https://git.io/vpn -O openvpn-install.sh
sudo bash openvpn-install.sh

## Best Practices
- ใช้ strong encryption (AES-256)
- เปลี่ยน default port
- ใช้ certificate authentication
- Enable kill switch
