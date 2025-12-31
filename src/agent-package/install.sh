#!/bin/bash
#
# Anti-Hacker Agent Installer
# One-liner: curl -sSL https://your-server/install.sh | bash
#

set -e

CONSOLE_URL="${CONSOLE_URL:-http://103.253.73.34:3001}"
API_KEY="${API_KEY:-}"

echo "🛡️ Anti-Hacker Agent Installer"
echo "================================"

# Check if running as root
if [ "$EUID" -ne 0 ]; then
  echo "❌ Please run as root (sudo)"
  exit 1
fi

# Check OS
if [ ! -f /etc/os-release ]; then
  echo "❌ Unsupported OS"
  exit 1
fi

source /etc/os-release
echo "📋 OS: $PRETTY_NAME"

# Install Node.js if not present
if ! command -v node &> /dev/null; then
  echo "📦 Installing Node.js..."
  if [ "$ID" = "ubuntu" ] || [ "$ID" = "debian" ]; then
    curl -fsSL https://deb.nodesource.com/setup_18.x | bash -
    apt-get install -y nodejs
  elif [ "$ID" = "centos" ] || [ "$ID" = "rhel" ] || [ "$ID" = "fedora" ]; then
    curl -fsSL https://rpm.nodesource.com/setup_18.x | bash -
    yum install -y nodejs
  else
    echo "❌ Please install Node.js 18+ manually"
    exit 1
  fi
fi

echo "✅ Node.js $(node -v)"

# Create directory
INSTALL_DIR="/opt/anti-hacker-agent"
mkdir -p $INSTALL_DIR
cd $INSTALL_DIR

# Download agent
echo "📥 Downloading agent..."
curl -sSL ${CONSOLE_URL}/agent/download -o agent.js

# Create config
cat > config.json << EOFCFG
{
  "consoleUrl": "${CONSOLE_URL}",
  "apiKey": "${API_KEY}",
  "heartbeatInterval": 30000,
  "scanInterval": 60000
}
EOFCFG

# Create systemd service
cat > /etc/systemd/system/anti-hacker-agent.service << EOFSVC
[Unit]
Description=Anti-Hacker Security Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/anti-hacker-agent
ExecStart=/usr/bin/node agent.js
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOFSVC

# Enable and start service
systemctl daemon-reload
systemctl enable anti-hacker-agent
systemctl start anti-hacker-agent

echo ""
echo "✅ Anti-Hacker Agent installed successfully!"
echo "📍 Location: $INSTALL_DIR"
echo "🔧 Service: anti-hacker-agent"
echo ""
echo "Commands:"
echo "  systemctl status anti-hacker-agent"
echo "  journalctl -u anti-hacker-agent -f"
