/**
 * AutoUpdater - Automatic Agent Update System
 * Push updates to remote agents
 * @version 5.1.0
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

class AutoUpdater {
  constructor() {
    this.currentVersion = '5.0.0';
    this.updateDir = path.join(__dirname, '../../data/updates');
    this.ensureDir();
  }

  ensureDir() {
    if (!fs.existsSync(this.updateDir)) {
      fs.mkdirSync(this.updateDir, { recursive: true });
    }
  }

  // Get current agent version
  getCurrentVersion() {
    try {
      const pkg = JSON.parse(fs.readFileSync(
        path.join(__dirname, '../../package.json'), 'utf8'
      ));
      this.currentVersion = pkg.version;
      return pkg.version;
    } catch (e) {
      return this.currentVersion;
    }
  }

  // Get agent code with hash
  getAgentPackage() {
    const agentPath = path.join(__dirname, '../agent-package/agent.js');
    const code = fs.readFileSync(agentPath, 'utf8');
    const hash = crypto.createHash('sha256').update(code).digest('hex');
    
    return {
      version: this.getCurrentVersion(),
      code,
      hash,
      size: code.length,
      updatedAt: new Date().toISOString()
    };
  }

  // Check if agent needs update
  checkUpdate(agentVersion) {
    const currentVersion = this.getCurrentVersion();
    const needsUpdate = this.compareVersions(currentVersion, agentVersion) > 0;
    
    return {
      needsUpdate,
      currentVersion,
      agentVersion,
      downloadUrl: needsUpdate ? '/agent/download' : null
    };
  }

  // Compare semantic versions
  compareVersions(v1, v2) {
    const parts1 = v1.split('.').map(Number);
    const parts2 = v2.split('.').map(Number);
    
    for (let i = 0; i < 3; i++) {
      const p1 = parts1[i] || 0;
      const p2 = parts2[i] || 0;
      if (p1 > p2) return 1;
      if (p1 < p2) return -1;
    }
    return 0;
  }

  // Create update manifest
  createManifest() {
    const pkg = this.getAgentPackage();
    
    const manifest = {
      version: pkg.version,
      hash: pkg.hash,
      size: pkg.size,
      releaseDate: pkg.updatedAt,
      changelog: this.getChangelog(),
      requirements: {
        nodeVersion: '>=18.0.0',
        platform: ['linux', 'darwin']
      }
    };

    // Save manifest
    fs.writeFileSync(
      path.join(this.updateDir, 'manifest.json'),
      JSON.stringify(manifest, null, 2)
    );

    return manifest;
  }

  // Get changelog
  getChangelog() {
    return [
      { version: '5.1.0', changes: ['Auto-update support', 'Improved threat detection'] },
      { version: '5.0.0', changes: ['Multi-agent support', 'Fleet management'] },
      { version: '4.0.0', changes: ['EDR features', 'Memory scanning'] }
    ];
  }

  // Generate update script for agent
  generateUpdateScript(newVersion) {
    return `#!/bin/bash
# Anti-Hacker Agent Auto-Update Script
# Version: ${newVersion}

set -e

INSTALL_DIR="/opt/anti-hacker-agent"
BACKUP_DIR="/opt/anti-hacker-agent-backup"
CONSOLE_URL="\${CONSOLE_URL:-http://103.253.73.34:3001}"

echo "🔄 Updating Anti-Hacker Agent to v${newVersion}..."

# Backup current agent
if [ -d "$INSTALL_DIR" ]; then
  echo "📦 Backing up current agent..."
  rm -rf "$BACKUP_DIR"
  cp -r "$INSTALL_DIR" "$BACKUP_DIR"
fi

# Download new agent
echo "📥 Downloading new agent..."
curl -sSL "\${CONSOLE_URL}/agent/download" -o "$INSTALL_DIR/agent.js.new"

# Verify download
if [ ! -s "$INSTALL_DIR/agent.js.new" ]; then
  echo "❌ Download failed!"
  exit 1
fi

# Replace agent
mv "$INSTALL_DIR/agent.js.new" "$INSTALL_DIR/agent.js"

# Restart service
echo "🔄 Restarting agent..."
systemctl restart anti-hacker-agent

echo "✅ Update complete! Agent is now running v${newVersion}"
`;
  }

  // Get update status
  getStatus() {
    return {
      serverVersion: this.getCurrentVersion(),
      manifest: this.createManifest(),
      updateEndpoints: {
        check: '/api/update/check',
        download: '/agent/download',
        manifest: '/api/update/manifest'
      }
    };
  }
}

module.exports = AutoUpdater;
