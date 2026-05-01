#!/bin/bash
#
# Anti-Hacker AI Security Agent - One-Line Installer
# https://github.com/narakorn-qbicsoft/anti-hacker
#
# Usage: curl -fsSL https://raw.githubusercontent.com/narakorn-qbicsoft/anti-hacker/main/install.sh | sudo bash
#

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Banner
echo -e "${BLUE}"
cat << "BANNER"
╔═══════════════════════════════════════════════════════════════╗
║     🛡️  ANTI-HACKER AI SECURITY AGENT  🛡️                     ║
║     Automated Installation Script                             ║
║     https://github.com/narakorn-qbicsoft/anti-hacker                   ║
╚═══════════════════════════════════════════════════════════════╝
BANNER
echo -e "${NC}"

# Check root
if [ "$EUID" -ne 0 ]; then
  echo -e "${RED}❌ Please run as root (use sudo)${NC}"
  exit 1
fi

echo -e "${GREEN}✅ Running as root${NC}"

# Detect OS
if [ -f /etc/os-release ]; then
  . /etc/os-release
  OS=$ID
  VERSION=$VERSION_ID
else
  echo -e "${RED}❌ Cannot detect OS${NC}"
  exit 1
fi

echo -e "${GREEN}✅ Detected OS: $OS $VERSION${NC}"

# Install dependencies
echo -e "\n${YELLOW}📦 Installing dependencies...${NC}"

case $OS in
  ubuntu|debian)
    apt-get update -qq
    apt-get install -y -qq nodejs npm git curl
    ;;
  centos|rhel|fedora)
    if command -v dnf &> /dev/null; then
      dnf install -y nodejs npm git curl
    else
      yum install -y nodejs npm git curl
    fi
    ;;
  *)
    echo -e "${YELLOW}⚠️ Unknown OS, attempting generic install...${NC}"
    ;;
esac

# Check Node.js version
NODE_VERSION=$(node -v 2>/dev/null | cut -d'v' -f2 | cut -d'.' -f1)
if [ -z "$NODE_VERSION" ] || [ "$NODE_VERSION" -lt 14 ]; then
  echo -e "${YELLOW}📦 Installing Node.js 18...${NC}"
  curl -fsSL https://deb.nodesource.com/setup_18.x | bash -
  apt-get install -y nodejs
fi

echo -e "${GREEN}✅ Node.js $(node -v) installed${NC}"

# Create install directory
INSTALL_DIR="/opt/anti-hacker"
echo -e "\n${YELLOW}📂 Installing to $INSTALL_DIR...${NC}"

if [ -d "$INSTALL_DIR" ]; then
  echo -e "${YELLOW}⚠️ Existing installation found, updating...${NC}"
  cd "$INSTALL_DIR"
  git pull origin main 2>/dev/null || true
else
  git clone https://github.com/narakorn-qbicsoft/anti-hacker.git "$INSTALL_DIR"
  cd "$INSTALL_DIR"
fi

# Install npm dependencies
echo -e "\n${YELLOW}📦 Installing npm dependencies...${NC}"
npm install --production 2>/dev/null || npm install

# Create systemd service
echo -e "\n${YELLOW}⚙️ Creating systemd service...${NC}"

cat > /etc/systemd/system/anti-hacker.service << 'SERVICEFILE'
[Unit]
Description=Anti-Hacker AI Security Agent
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/anti-hacker
ExecStart=/usr/bin/node src/agent/index.js
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=anti-hacker

# Security hardening
NoNewPrivileges=false
ProtectSystem=false
ProtectHome=false

# Environment
Environment=NODE_ENV=production

[Install]
WantedBy=multi-user.target
SERVICEFILE

# Create log directory
mkdir -p /var/log/anti-hacker

# Reload systemd
systemctl daemon-reload

# Enable and start service
echo -e "\n${YELLOW}🚀 Starting Anti-Hacker Agent...${NC}"
systemctl enable anti-hacker
systemctl start anti-hacker

# Check status
sleep 2
if systemctl is-active --quiet anti-hacker; then
  echo -e "${GREEN}✅ Anti-Hacker Agent is running!${NC}"
else
  echo -e "${RED}❌ Failed to start agent. Check: journalctl -u anti-hacker${NC}"
fi

# Summary
echo -e "\n${BLUE}═══════════════════════════════════════════════════════════════${NC}"
echo -e "${GREEN}🎉 Installation Complete!${NC}"
echo -e "${BLUE}═══════════════════════════════════════════════════════════════${NC}"
echo -e "
📂 Install Location: $INSTALL_DIR
�� Config File: $INSTALL_DIR/config/agent.json
📊 View Logs: journalctl -u anti-hacker -f
🔄 Restart: systemctl restart anti-hacker
⏹️ Stop: systemctl stop anti-hacker

${YELLOW}📱 To enable notifications, edit config:${NC}
   nano $INSTALL_DIR/config/agent.json

${YELLOW}🔑 Or use environment variables:${NC}
   LINE_NOTIFY_TOKEN=xxx
   TELEGRAM_BOT_TOKEN=xxx
   TELEGRAM_CHAT_ID=xxx

${GREEN}🛡️ Your server is now protected!${NC}
"
