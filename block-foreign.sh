#!/bin/bash
###############################################################################
# block-foreign.sh - Block ALL foreign IPs, allow ONLY Thai IPs
# 
# Usage:
#   sudo bash block-foreign.sh enable    # เปิด block ต่างประเทศ
#   sudo bash block-foreign.sh disable   # ปิด block (กลับเป็นปกติ)
#   sudo bash block-foreign.sh status    # ดูสถานะ
#   sudo bash block-foreign.sh update    # อัพเดท Thai IP ranges ใหม่
###############################################################################

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
THAI_IP_FILE="$SCRIPT_DIR/thai-ip-ranges.txt"
IPSET_NAME="thai_allowed"
CHAIN_NAME="THAI_ONLY"
WHITELIST_FILE="$SCRIPT_DIR/whitelist-ips.txt"
LOG_FILE="$SCRIPT_DIR/logs/block-foreign.log"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $1"
    echo -e "$msg"
    mkdir -p "$(dirname "$LOG_FILE")"
    echo "$msg" >> "$LOG_FILE"
}

check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo -e "${RED}ERROR: ต้องรันด้วย sudo หรือ root${NC}"
        exit 1
    fi
}

install_ipset() {
    if ! command -v ipset &>/dev/null; then
        log "${YELLOW}กำลังติดตั้ง ipset...${NC}"
        apt-get update -qq && apt-get install -y -qq ipset
        log "${GREEN}ติดตั้ง ipset สำเร็จ${NC}"
    fi
}

download_thai_ips() {
    log "${CYAN}กำลังดาวน์โหลด Thai IP ranges จาก RIPE NCC...${NC}"
    local tmp_file="/tmp/thai_ips_$$.txt"
    curl -s "https://stat.ripe.net/data/country-resource-list/data.json?resource=TH&v4_format=prefix" | \
    python3 -c "
import json, sys
data = json.load(sys.stdin)
ipv4 = data['data']['resources']['ipv4']
for ip in ipv4:
    print(ip)
" > "$tmp_file" 2>/dev/null
    local count=$(wc -l < "$tmp_file")
    if [ "$count" -gt 100 ]; then
        mv "$tmp_file" "$THAI_IP_FILE"
        log "${GREEN}ดาวน์โหลด Thai IP ranges สำเร็จ: $count prefixes${NC}"
    else
        rm -f "$tmp_file"
        if [ ! -f "$THAI_IP_FILE" ]; then
            log "${RED}ไม่มีไฟล์ Thai IP ranges! ยกเลิก${NC}"
            exit 1
        fi
        log "${YELLOW}ใช้ไฟล์เก่าแทน${NC}"
    fi
}

get_current_ssh_ips() {
    ss -tnp state established 2>/dev/null | grep -i ssh | awk '{print $5}' | grep -oP '[\d]+\.[\d]+\.[\d]+\.[\d]+' | sort -u
}

init_whitelist() {
    if [ ! -f "$WHITELIST_FILE" ]; then
        cat > "$WHITELIST_FILE" << 'WLEOF'
# Whitelist IPs - อนุญาตเสมอ (แม้ไม่ใช่ไทย)
127.0.0.1
10.0.0.0/8
172.16.0.0/12
192.168.0.0/16
210.1.58.138
# Cloudflare
173.245.48.0/20
103.21.244.0/22
103.22.200.0/22
103.31.4.0/22
141.101.64.0/18
108.162.192.0/18
190.93.240.0/20
188.114.96.0/20
197.234.240.0/22
198.41.128.0/17
162.158.0.0/15
104.16.0.0/13
104.24.0.0/14
172.64.0.0/13
131.0.72.0/22
WLEOF
        log "${GREEN}สร้างไฟล์ whitelist: $WHITELIST_FILE${NC}"
    fi
}

create_ipset() {
    log "${CYAN}กำลังสร้าง ipset สำหรับ Thai IPs...${NC}"
    ipset destroy "$IPSET_NAME" 2>/dev/null || true
    ipset destroy "${IPSET_NAME}_whitelist" 2>/dev/null || true
    ipset create "$IPSET_NAME" hash:net maxelem 65536 hashsize 4096
    ipset create "${IPSET_NAME}_whitelist" hash:net maxelem 1024 hashsize 1024
    
    local count=0
    while IFS= read -r cidr; do
        [ -z "$cidr" ] && continue
        [[ "$cidr" =~ ^# ]] && continue
        ipset add "$IPSET_NAME" "$cidr" 2>/dev/null && ((count++)) || true
    done < "$THAI_IP_FILE"
    log "${GREEN}เพิ่ม Thai IP ranges: $count prefixes${NC}"
    
    local wl_count=0
    while IFS= read -r ip; do
        [ -z "$ip" ] && continue
        [[ "$ip" =~ ^# ]] && continue
        ip=$(echo "$ip" | tr -d '[:space:]')
        [ -z "$ip" ] && continue
        ipset add "${IPSET_NAME}_whitelist" "$ip" 2>/dev/null && ((wl_count++)) || true
    done < "$WHITELIST_FILE"
    
    local ssh_ips=$(get_current_ssh_ips)
    for sip in $ssh_ips; do
        ipset add "${IPSET_NAME}_whitelist" "$sip" 2>/dev/null || true
        log "${GREEN}เพิ่ม SSH IP ปัจจุบัน: $sip${NC}"
        ((wl_count++)) || true
    done
    log "${GREEN}เพิ่ม whitelist IPs: $wl_count entries${NC}"
}

disable_blocking_quiet() {
    iptables -D INPUT -j "$CHAIN_NAME" 2>/dev/null || true
    iptables -F "$CHAIN_NAME" 2>/dev/null || true
    iptables -X "$CHAIN_NAME" 2>/dev/null || true
    ipset destroy "$IPSET_NAME" 2>/dev/null || true
    ipset destroy "${IPSET_NAME}_whitelist" 2>/dev/null || true
}

enable_blocking() {
    log "${YELLOW}กำลังเปิด Thai-Only mode...${NC}"
    if iptables -L "$CHAIN_NAME" -n &>/dev/null; then
        log "${YELLOW}Thai-Only mode เปิดอยู่แล้ว กำลังรีเซ็ต...${NC}"
        disable_blocking_quiet
    fi
    install_ipset
    init_whitelist
    if [ ! -f "$THAI_IP_FILE" ]; then
        download_thai_ips
    fi
    create_ipset
    
    iptables -N "$CHAIN_NAME" 2>/dev/null || true
    iptables -F "$CHAIN_NAME"
    iptables -A "$CHAIN_NAME" -i lo -j RETURN
    iptables -A "$CHAIN_NAME" -m state --state ESTABLISHED,RELATED -j RETURN
    iptables -A "$CHAIN_NAME" -m set --match-set "${IPSET_NAME}_whitelist" src -j RETURN
    iptables -A "$CHAIN_NAME" -m set --match-set "$IPSET_NAME" src -j RETURN
    iptables -A "$CHAIN_NAME" -m limit --limit 10/min -j LOG --log-prefix "[BLOCKED-FOREIGN] " --log-level 4
    iptables -A "$CHAIN_NAME" -j DROP
    
    local f2b_pos=$(iptables -L INPUT -n --line-numbers | grep f2b | tail -1 | awk '{print $1}')
    local insert_pos=$((f2b_pos + 1))
    [ -z "$f2b_pos" ] && insert_pos=1
    iptables -I INPUT "$insert_pos" -j "$CHAIN_NAME"
    
    ipset save > /etc/ipset.rules 2>/dev/null || true
    create_restore_service
    
    echo ""
    log "${GREEN}======================================================${NC}"
    log "${GREEN}  THAI-ONLY MODE: ENABLED${NC}"
    log "${GREEN}  อนุญาตเฉพาะ IP ไทยเท่านั้น${NC}"
    log "${GREEN}  IP ต่างประเทศทั้งหมดถูก BLOCK แล้ว${NC}"
    log "${GREEN}  SSH ปัจจุบันไม่ถูกตัด${NC}"
    log "${GREEN}======================================================${NC}"
    echo ""
    log "Thai IP ranges: $(wc -l < "$THAI_IP_FILE") prefixes"
    log "ปิด blocking: sudo bash $0 disable"
}

disable_blocking() {
    log "${YELLOW}กำลังปิด Thai-Only mode...${NC}"
    disable_blocking_quiet
    systemctl disable thai-firewall.service 2>/dev/null || true
    rm -f /etc/systemd/system/thai-firewall.service
    systemctl daemon-reload 2>/dev/null || true
    echo ""
    log "${GREEN}======================================================${NC}"
    log "${GREEN}  THAI-ONLY MODE: DISABLED${NC}"
    log "${GREEN}  ทุก IP สามารถเข้าถึงได้ตามปกติแล้ว${NC}"
    log "${GREEN}======================================================${NC}"
}

show_status() {
    echo -e "${CYAN}=== Thai-Only Firewall Status ===${NC}"
    if iptables -L "$CHAIN_NAME" -n &>/dev/null 2>&1; then
        echo -e "${GREEN}  Status: ENABLED (เปิดอยู่)${NC}"
        local thai_count=$(ipset list "$IPSET_NAME" 2>/dev/null | grep -c '^[0-9]' || echo 0)
        local wl_count=$(ipset list "${IPSET_NAME}_whitelist" 2>/dev/null | grep -c '^[0-9]' || echo 0)
        echo -e "  Thai IP ranges: ${GREEN}$thai_count${NC} prefixes"
        echo -e "  Whitelist IPs:  ${GREEN}$wl_count${NC} entries"
        local blocked=$(iptables -L "$CHAIN_NAME" -n -v 2>/dev/null | grep DROP | awk '{print $1}')
        echo -e "  Blocked packets: ${RED}${blocked:-0}${NC}"
        echo ""
        echo -e "  ${YELLOW}Recent blocked IPs:${NC}"
        grep "BLOCKED-FOREIGN" /var/log/syslog 2>/dev/null | tail -20 | grep -oP 'SRC=\K[\d.]+' | sort | uniq -c | sort -rn | head -10 | while read count bip; do
            echo -e "     $bip (${RED}$count${NC} attempts)"
        done
    else
        echo -e "${RED}  Status: DISABLED (ปิดอยู่)${NC}"
    fi
}

update_ips() {
    log "${CYAN}กำลังอัพเดท Thai IP ranges...${NC}"
    download_thai_ips
    if iptables -L "$CHAIN_NAME" -n &>/dev/null 2>&1; then
        create_ipset
        log "${GREEN}อัพเดทสำเร็จ!${NC}"
    else
        log "${GREEN}ดาวน์โหลด Thai IP ranges สำเร็จ${NC}"
    fi
}

create_restore_service() {
    cat > /etc/systemd/system/thai-firewall.service << SVCEOF
[Unit]
Description=Thai-Only Firewall
After=network.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash $SCRIPT_DIR/block-foreign.sh enable
ExecStop=/bin/bash $SCRIPT_DIR/block-foreign.sh disable

[Install]
WantedBy=multi-user.target
SVCEOF
    systemctl daemon-reload
    systemctl enable thai-firewall.service 2>/dev/null
    log "${GREEN}สร้าง systemd service สำหรับ auto-restore หลัง reboot${NC}"
}

check_root

case "${1:-}" in
    enable|on|start) enable_blocking ;;
    disable|off|stop) disable_blocking ;;
    status) show_status ;;
    update|refresh) update_ips ;;
    *)
        echo "Usage: sudo bash $0 {enable|disable|status|update}"
        echo "  enable  - เปิด block ต่างประเทศ (อนุญาตเฉพาะไทย)"
        echo "  disable - ปิด block (กลับเป็นปกติ)"
        echo "  status  - ดูสถานะ"
        echo "  update  - อัพเดท Thai IP ranges"
        ;;
esac
