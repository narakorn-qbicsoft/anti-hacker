#!/bin/bash
# ============================================
# 🇹🇭 Geo-Blocking: Allow Thailand Only
# ============================================
# Block all foreign IPs from accessing web ports (80/443)
# Keep SSH (22) open from anywhere for admin access
# Whitelist LINE webhook IPs, Cloudflare, etc.
#
# Usage: bash /home/moo/anti-hacker/scripts/geo-block.sh [apply|remove|status|test]
# ============================================

set -e

THAI_IP_FILE="/home/moo/anti-hacker/thai-ip-ranges.txt"
IPSET_NAME="thai_ips"
IPSET_WHITELIST="geo_whitelist"
LOG_FILE="/home/moo/anti-hacker/logs/geo-block.log"

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $1"
    echo -e "$msg"
    echo "$msg" >> "$LOG_FILE" 2>/dev/null
}

# ============================================
# Whitelist IPs (ต้องเข้าถึงได้เสมอ)
# ============================================
WHITELIST_IPS=(
    # === Server itself ===
    "210.1.58.138/32"
    "127.0.0.0/8"
    "10.0.0.0/8"
    "172.16.0.0/12"
    "192.168.0.0/16"

    # === LINE Platform (Webhook from JP) ===
    "147.92.128.0/17"
    "119.235.232.0/24"
    "119.235.235.0/24"
    "119.235.236.0/23"
    "203.104.128.0/20"
    "125.209.208.0/20"
    "203.174.64.0/18"

    # === TikTok API ===
    "161.117.0.0/16"
    "16.162.0.0/16"
    "136.228.128.0/17"

    # === Cloudflare ===
    "173.245.48.0/20"
    "103.21.244.0/22"
    "103.22.200.0/22"
    "103.31.4.0/22"
    "141.101.64.0/18"
    "108.162.192.0/18"
    "190.93.240.0/20"
    "188.114.96.0/20"
    "197.234.240.0/22"
    "198.41.128.0/17"
    "162.158.0.0/15"
    "104.16.0.0/13"
    "104.24.0.0/14"
    "172.64.0.0/13"
    "131.0.72.0/22"

    # === Google (OAuth, TTS, APIs) ===
    "142.250.0.0/15"
    "172.217.0.0/16"
    "216.58.192.0/19"
    "209.85.128.0/17"
    "64.233.160.0/19"
    "66.102.0.0/20"
    "74.125.0.0/16"
    "108.177.8.0/21"
    "108.177.96.0/19"
    "35.190.0.0/17"
    "35.191.0.0/16"

    # === AWS AP-Southeast (Omise, various) ===
    "52.76.0.0/14"
    "13.228.0.0/14"
    "13.212.0.0/15"
    "18.136.0.0/13"
)

create_ipsets() {
    log "🔧 Creating ipsets..."
    ipset destroy "$IPSET_NAME" 2>/dev/null || true
    ipset destroy "$IPSET_WHITELIST" 2>/dev/null || true
    ipset create "$IPSET_NAME" hash:net maxelem 65536 -exist
    ipset create "$IPSET_WHITELIST" hash:net maxelem 1024 -exist

    if [ ! -f "$THAI_IP_FILE" ]; then
        log "❌ ไม่พบ $THAI_IP_FILE"
        exit 1
    fi

    local count=0
    while IFS= read -r cidr; do
        cidr=$(echo "$cidr" | tr -d '[:space:]')
        [ -z "$cidr" ] && continue
        [[ "$cidr" == \#* ]] && continue
        ipset add "$IPSET_NAME" "$cidr" -exist 2>/dev/null && ((count++)) || true
    done < "$THAI_IP_FILE"
    log "   ✅ Thai IP ranges: ${count} entries"

    local wcount=0
    for ip in "${WHITELIST_IPS[@]}"; do
        ipset add "$IPSET_WHITELIST" "$ip" -exist 2>/dev/null && ((wcount++)) || true
    done
    log "   ✅ Whitelist IPs: ${wcount} entries"
}

apply_iptables() {
    log "🔒 Applying iptables geo-block..."
    remove_iptables 2>/dev/null || true

    iptables -N GEO_BLOCK 2>/dev/null || true
    iptables -A GEO_BLOCK -m state --state ESTABLISHED,RELATED -j RETURN
    iptables -A GEO_BLOCK -i lo -j RETURN
    iptables -A GEO_BLOCK -i docker0 -j RETURN
    iptables -A GEO_BLOCK -i br-+ -j RETURN
    iptables -A GEO_BLOCK -m set --match-set "$IPSET_WHITELIST" src -j RETURN
    iptables -A GEO_BLOCK -m set --match-set "$IPSET_NAME" src -j RETURN
    iptables -A GEO_BLOCK -j DROP

    iptables -I INPUT 1 -p tcp --dport 80 -j GEO_BLOCK
    iptables -I INPUT 2 -p tcp --dport 443 -j GEO_BLOCK
    iptables -I INPUT 3 -p tcp --dport 3333 -j GEO_BLOCK
    iptables -I INPUT 4 -p tcp --dport 3003 -j GEO_BLOCK
    iptables -I INPUT 5 -p tcp --dport 8888 -j GEO_BLOCK
    iptables -I INPUT 6 -p tcp --dport 38455 -j GEO_BLOCK
    iptables -D INPUT -p tcp --dport 3003 -j GEO_BLOCK 2>/dev/null || true
    iptables -D INPUT -p tcp --dport 8888 -j GEO_BLOCK 2>/dev/null || true
    iptables -D INPUT -p tcp --dport 38455 -j GEO_BLOCK 2>/dev/null || true

    log "   ✅ Rules applied"
    log "   📌 Blocked: 80, 443, 3333, 3003, 8888, 38455 (foreign IPs)"
    log "   📌 Open: 22 (SSH - all IPs)"
    log "   📌 Whitelisted: LINE, Google, Cloudflare, TikTok, AWS"
}

remove_iptables() {
    log "🔓 Removing geo-block rules..."
    iptables -D INPUT -p tcp --dport 80 -j GEO_BLOCK 2>/dev/null || true
    iptables -D INPUT -p tcp --dport 443 -j GEO_BLOCK 2>/dev/null || true
    iptables -D INPUT -p tcp --dport 3333 -j GEO_BLOCK 2>/dev/null || true
    iptables -F GEO_BLOCK 2>/dev/null || true
    iptables -X GEO_BLOCK 2>/dev/null || true
    log "   ✅ Geo-block removed"
}

show_status() {
    echo ""
    echo "=== 🇹🇭 Geo-Block Status ==="
    echo ""
    if ipset list "$IPSET_NAME" > /dev/null 2>&1; then
        local thai_count=$(ipset list "$IPSET_NAME" | grep -c "^[0-9]" 2>/dev/null || echo 0)
        echo "  Thai IP set:     ✅ Active ($thai_count ranges)"
    else
        echo "  Thai IP set:     ❌ Not loaded"
    fi
    if ipset list "$IPSET_WHITELIST" > /dev/null 2>&1; then
        local wl_count=$(ipset list "$IPSET_WHITELIST" | grep -c "^[0-9]" 2>/dev/null || echo 0)
        echo "  Whitelist set:   ✅ Active ($wl_count entries)"
    else
        echo "  Whitelist set:   ❌ Not loaded"
    fi
    if iptables -L GEO_BLOCK -n > /dev/null 2>&1; then
        echo "  iptables chain:  ✅ Active"
        echo ""
        echo "  Rules in INPUT chain:"
        iptables -L INPUT -n --line-numbers 2>/dev/null | grep GEO_BLOCK | while read line; do
            echo "    $line"
        done
    else
        echo "  iptables chain:  ❌ Not active"
    fi
    echo ""
}

test_ip() {
    local test_ip="${1:-8.8.8.8}"
    echo ""
    echo "🧪 Testing IP: $test_ip"
    echo ""
    if ipset test "$IPSET_NAME" "$test_ip" 2>/dev/null; then
        echo "  Thai IP set:   ✅ MATCH → ALLOWED (Thai IP)"
    else
        echo "  Thai IP set:   ❌ NO MATCH (Foreign)"
    fi
    if ipset test "$IPSET_WHITELIST" "$test_ip" 2>/dev/null; then
        echo "  Whitelist:     ✅ WHITELISTED → ALLOWED"
    else
        echo "  Whitelist:     ⚪ Not whitelisted"
    fi
    echo ""
}

# ============================================
# Main
# ============================================
mkdir -p "$(dirname "$LOG_FILE")"

case "${1:-apply}" in
    apply)
        log ""
        log "🇹🇭 === Geo-Block: Thailand Only ==="
        create_ipsets
        apply_iptables
        log ""
        log "✅ Geo-blocking ACTIVE!"
        show_status
        ;;
    remove)
        remove_iptables
        ipset destroy "$IPSET_NAME" 2>/dev/null || true
        ipset destroy "$IPSET_WHITELIST" 2>/dev/null || true
        log "✅ Geo-blocking REMOVED"
        ;;
    status)
        show_status
        ;;
    test)
        test_ip "$2"
        ;;
    *)
        echo "Usage: $0 {apply|remove|status|test <ip>}"
        exit 1
        ;;
esac
