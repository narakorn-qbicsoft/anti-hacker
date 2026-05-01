#!/bin/bash
#
# Anti-Hacker AI Security Agent - Interactive Installer v2
# https://github.com/narakorn-qbicsoft/anti-hacker
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/narakorn-qbicsoft/anti-hacker/main/install.sh | sudo bash
#   curl -fsSL .../install.sh | sudo API_PORT=8080 LANDING_PORT=9000 bash
#   curl -fsSL .../install.sh | sudo NONINTERACTIVE=1 bash
#

set -e

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'
CYAN='\033[0;36m'; BOLD='\033[1m'; NC='\033[0m'

echo -e "${BLUE}${BOLD}"
cat << 'BANNER'
╔═══════════════════════════════════════════════════════════════╗
║   🛡️  ANTI-HACKER  ·  Enterprise Security Suite v5.3          ║
║   EDR + SIEM + Firewall + Honeypot + Compliance + AI          ║
║   https://github.com/narakorn-qbicsoft/anti-hacker            ║
╚═══════════════════════════════════════════════════════════════╝
BANNER
echo -e "${NC}"

# ─── Root check ─────────────────────────────────────────────────
[ "$EUID" -ne 0 ] && { echo -e "${RED}❌ ต้องรันด้วย sudo${NC}"; exit 1; }

# ─── OS detect ──────────────────────────────────────────────────
[ -f /etc/os-release ] || { echo -e "${RED}❌ Cannot detect OS${NC}"; exit 1; }
. /etc/os-release
OS=$ID
echo -e "${GREEN}✅ OS: $PRETTY_NAME${NC}"

# ─── Detect public IP ───────────────────────────────────────────
PUBLIC_IP=$(curl -s --max-time 3 ifconfig.me 2>/dev/null || curl -s --max-time 3 ipinfo.io/ip 2>/dev/null || hostname -I | awk '{print $1}')
echo -e "${GREEN}✅ Server IP: ${PUBLIC_IP}${NC}"

# ─── Interactive port config ────────────────────────────────────
INSTALL_DIR="${INSTALL_DIR:-/opt/anti-hacker}"
API_PORT="${API_PORT:-3002}"
LANDING_PORT="${LANDING_PORT:-7777}"
ENABLE_LANDING="${ENABLE_LANDING:-no}"

if [ -z "$NONINTERACTIVE" ] && [ -t 0 ]; then
  echo -e "\n${CYAN}${BOLD}━━━ ตั้งค่าการติดตั้ง ━━━${NC}"
  read -rp "$(echo -e ${YELLOW})📂 Install path [${INSTALL_DIR}]:${NC} " _v && [ -n "$_v" ] && INSTALL_DIR="$_v"
  read -rp "$(echo -e ${YELLOW})🌐 API/Dashboard port [${API_PORT}]:${NC} " _v && [ -n "$_v" ] && API_PORT="$_v"
  read -rp "$(echo -e ${YELLOW})📥 เปิด landing/download server (port ${LANDING_PORT}) ด้วย? [y/N]:${NC} " _v
  case "$_v" in
    y|Y|yes) ENABLE_LANDING=yes ;;
    *) ENABLE_LANDING=no ;;
  esac
  if [ "$ENABLE_LANDING" = "yes" ]; then
    read -rp "$(echo -e ${YELLOW})   ↳ Landing port [${LANDING_PORT}]:${NC} " _v && [ -n "$_v" ] && LANDING_PORT="$_v"
  fi
elif [ -t 0 ]; then
  echo -e "${CYAN}(NONINTERACTIVE mode — ใช้ค่า default หรือ env vars)${NC}"
fi

echo -e "\n${BLUE}━━━ Configuration ━━━${NC}"
echo -e "  Install path  : ${BOLD}${INSTALL_DIR}${NC}"
echo -e "  API port      : ${BOLD}${API_PORT}${NC}"
echo -e "  Landing       : ${BOLD}${ENABLE_LANDING}${NC} ${ENABLE_LANDING:+(port $LANDING_PORT)}"
echo ""

# ─── Install dependencies ───────────────────────────────────────
echo -e "${YELLOW}📦 Installing dependencies (node, npm, git, curl)...${NC}"
case $OS in
  ubuntu|debian)
    apt-get update -qq
    apt-get install -y -qq nodejs npm git curl ca-certificates >/dev/null
    ;;
  centos|rhel|fedora|rocky|almalinux)
    if command -v dnf &>/dev/null; then dnf install -y -q nodejs npm git curl
    else yum install -y -q nodejs npm git curl; fi
    ;;
  *)
    echo -e "${YELLOW}⚠️ Unknown OS '$OS' — skip apt/yum, ต้อง install nodejs+git+curl เอง${NC}"
    ;;
esac

# ─── Node.js version check (need 14+) ───────────────────────────
NODE_V=$(node -v 2>/dev/null | sed 's/v//' | cut -d. -f1 || echo 0)
if [ "${NODE_V:-0}" -lt 14 ]; then
  echo -e "${YELLOW}📦 Installing Node.js 18 LTS...${NC}"
  curl -fsSL https://deb.nodesource.com/setup_18.x | bash - >/dev/null 2>&1
  apt-get install -y -qq nodejs >/dev/null
fi
echo -e "${GREEN}✅ Node $(node -v) · npm $(npm -v)${NC}"

# ─── Clone or update repo ───────────────────────────────────────
echo -e "\n${YELLOW}📂 Installing to ${INSTALL_DIR}...${NC}"
if [ -d "$INSTALL_DIR/.git" ]; then
  echo -e "${YELLOW}⚠️ พบ install เดิม → git pull${NC}"
  git -C "$INSTALL_DIR" pull --ff-only origin main 2>/dev/null || \
    echo -e "${YELLOW}   (pull ไม่ได้ ข้ามไป)${NC}"
else
  rm -rf "$INSTALL_DIR"
  git clone --depth 1 https://github.com/narakorn-qbicsoft/anti-hacker.git "$INSTALL_DIR"
fi
cd "$INSTALL_DIR"

# ─── npm install ────────────────────────────────────────────────
echo -e "\n${YELLOW}📦 npm install (อาจใช้เวลา 1-2 นาที)...${NC}"
npm install --omit=dev --no-audit --no-fund 2>&1 | tail -5

# ─── Create .env if missing ─────────────────────────────────────
if [ ! -f .env ]; then
  cp .env.example .env
  # Apply user-chosen ports
  sed -i "s|^API_PORT=.*|API_PORT=${API_PORT}|" .env
  sed -i "s|^LANDING_PORT=.*|LANDING_PORT=${LANDING_PORT}|" .env
  sed -i "s|^ENABLE_LANDING=.*|ENABLE_LANDING=${ENABLE_LANDING}|" .env
  echo -e "${GREEN}✅ Created .env (แก้ AI key/Telegram ภายหลังได้ที่: ${INSTALL_DIR}/.env)${NC}"
else
  echo -e "${YELLOW}⚠️ พบ .env เดิม → ไม่เขียนทับ${NC}"
fi

mkdir -p /var/log/anti-hacker data logs

# ─── systemd: anti-hacker (agent) ───────────────────────────────
echo -e "\n${YELLOW}⚙️ Creating systemd services...${NC}"
cat > /etc/systemd/system/anti-hacker.service << SERVICEFILE
[Unit]
Description=Anti-Hacker Security Agent
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=/usr/bin/node src/agent/index.js
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=anti-hacker

[Install]
WantedBy=multi-user.target
SERVICEFILE

# ─── systemd: anti-hacker-api (dashboard + REST API) ───────────
cat > /etc/systemd/system/anti-hacker-api.service << SERVICEFILE
[Unit]
Description=Anti-Hacker API + Dashboard (port ${API_PORT})
After=network.target anti-hacker.service

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=/usr/bin/node src/api/server.js
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=anti-hacker-api

[Install]
WantedBy=multi-user.target
SERVICEFILE

# ─── systemd: anti-hacker-landing (optional) ────────────────────
if [ "$ENABLE_LANDING" = "yes" ]; then
cat > /etc/systemd/system/anti-hacker-landing.service << SERVICEFILE
[Unit]
Description=Anti-Hacker Landing/Download Page (port ${LANDING_PORT})
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=/usr/bin/node landing-server.js
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=anti-hacker-landing

[Install]
WantedBy=multi-user.target
SERVICEFILE
fi

systemctl daemon-reload

# ─── Open firewall (ufw) if installed ───────────────────────────
if command -v ufw &>/dev/null && ufw status | grep -q "Status: active"; then
  echo -e "${YELLOW}🔓 Opening firewall ports...${NC}"
  ufw allow ${API_PORT}/tcp comment 'anti-hacker API' >/dev/null 2>&1 || true
  [ "$ENABLE_LANDING" = "yes" ] && ufw allow ${LANDING_PORT}/tcp comment 'anti-hacker landing' >/dev/null 2>&1 || true
fi

# ─── Start services ─────────────────────────────────────────────
echo -e "\n${YELLOW}🚀 Starting services...${NC}"
systemctl enable --now anti-hacker.service anti-hacker-api.service 2>&1 | grep -v "^Created" || true
[ "$ENABLE_LANDING" = "yes" ] && systemctl enable --now anti-hacker-landing.service 2>&1 | grep -v "^Created" || true

sleep 3

# ─── Status check ───────────────────────────────────────────────
echo -e "\n${BLUE}━━━ Service Status ━━━${NC}"
for svc in anti-hacker anti-hacker-api $([ "$ENABLE_LANDING" = "yes" ] && echo anti-hacker-landing); do
  if systemctl is-active --quiet "$svc"; then
    echo -e "  ${GREEN}●${NC} $svc       ${GREEN}running${NC}"
  else
    echo -e "  ${RED}●${NC} $svc       ${RED}failed${NC} → journalctl -u $svc -n 30"
  fi
done

# ─── Final summary ──────────────────────────────────────────────
cat << SUMMARY

${GREEN}${BOLD}╔═══════════════════════════════════════════════════════════════╗
║              🎉  Installation Complete!                       ║
╚═══════════════════════════════════════════════════════════════╝${NC}

${BOLD}🌐 เปิดใช้งาน Dashboard:${NC}
   ${CYAN}http://${PUBLIC_IP}:${API_PORT}${NC}
   (หรือ http://localhost:${API_PORT} ถ้าอยู่บนเครื่องเดียวกัน)
SUMMARY

if [ "$ENABLE_LANDING" = "yes" ]; then
  cat << SUMMARY
${BOLD}📥 Landing/Download page (ให้คนอื่นมาดาวน์โหลด):${NC}
   ${CYAN}http://${PUBLIC_IP}:${LANDING_PORT}${NC}
SUMMARY
fi

cat << SUMMARY

${BOLD}📂 ไฟล์สำคัญ:${NC}
   Config         : ${INSTALL_DIR}/.env       ← ใส่ AI key, Telegram token ที่นี่
   Agent config   : ${INSTALL_DIR}/config/agent.json
   Logs           : journalctl -u anti-hacker -f
   API Logs       : journalctl -u anti-hacker-api -f

${BOLD}🔧 คำสั่งที่ใช้บ่อย:${NC}
   sudo systemctl status   anti-hacker anti-hacker-api
   sudo systemctl restart  anti-hacker anti-hacker-api
   sudo systemctl stop     anti-hacker anti-hacker-api
   sudo nano ${INSTALL_DIR}/.env   ← แก้ config แล้ว restart

${YELLOW}📱 ขั้นตอนต่อไป (แนะนำ):${NC}
   1. แก้ AI key + Telegram ใน ${INSTALL_DIR}/.env
   2. sudo systemctl restart anti-hacker anti-hacker-api
   3. เปิด http://${PUBLIC_IP}:${API_PORT} ในเบราว์เซอร์

${GREEN}🛡️  Server ของคุณกำลังถูกปกป้องแล้ว!${NC}

SUMMARY
