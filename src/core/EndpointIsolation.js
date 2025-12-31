/**
 * Endpoint Isolation System
 * ตัดเครื่องออกจาก network เมื่อตรวจพบภัยคุกคาม
 * 
 * @version 1.0.0
 * @author Anti-Hacker Team
 */

const { execSync, exec } = require('child_process');
const EventEmitter = require('events');
const fs = require('fs');
const path = require('path');

class EndpointIsolation extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/isolation');
    this.isIsolated = false;
    this.isolationRules = [];
    this.allowedIPs = new Set();
    this.allowedPorts = new Set([22]); // Always allow SSH for recovery
    this.originalRules = null;
    
    // Ensure data directory exists
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    // Load state
    this.loadState();
    
    console.log('[EndpointIsolation] 🔒 Endpoint Isolation System initialized');
  }

  /**
   * Add allowed IP (whitelist)
   */
  addAllowedIP(ip) {
    this.allowedIPs.add(ip);
    this.saveState();
    console.log(`[EndpointIsolation] ✅ Added ${ip} to whitelist`);
  }

  /**
   * Add allowed port
   */
  addAllowedPort(port) {
    this.allowedPorts.add(parseInt(port));
    this.saveState();
    console.log(`[EndpointIsolation] ✅ Added port ${port} to whitelist`);
  }

  /**
   * Get current network interfaces
   */
  getNetworkInterfaces() {
    try {
      const result = execSync('ip link show | grep -E "^[0-9]+" | awk -F: \'{print $2}\' | tr -d " "', { encoding: 'utf8' });
      return result.trim().split('\n').filter(i => i !== 'lo');
    } catch (e) {
      return ['eth0', 'ens33'];
    }
  }

  /**
   * Save current iptables rules before isolation
   */
  backupRules() {
    try {
      this.originalRules = execSync('iptables-save', { encoding: 'utf8' });
      fs.writeFileSync(path.join(this.dataDir, 'iptables_backup.rules'), this.originalRules);
      console.log('[EndpointIsolation] 📦 Backed up iptables rules');
      return true;
    } catch (e) {
      console.error('[EndpointIsolation] Failed to backup rules:', e.message);
      return false;
    }
  }

  /**
   * ISOLATE - ตัดเครื่องออกจาก network
   * อนุญาตเฉพาะ:
   * - SSH (port 22) สำหรับ recovery
   * - Whitelisted IPs
   * - Localhost
   */
  async isolate(reason = 'Threat detected') {
    if (this.isIsolated) {
      console.log('[EndpointIsolation] Already isolated');
      return { success: false, message: 'Already isolated' };
    }

    console.log(`[EndpointIsolation] 🚨 ISOLATING ENDPOINT - Reason: ${reason}`);
    
    // Backup current rules
    this.backupRules();
    
    try {
      // Flush existing rules
      execSync('iptables -F INPUT');
      execSync('iptables -F OUTPUT');
      
      // Allow loopback
      execSync('iptables -A INPUT -i lo -j ACCEPT');
      execSync('iptables -A OUTPUT -o lo -j ACCEPT');
      
      // Allow established connections (for current SSH session)
      execSync('iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT');
      execSync('iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT');
      
      // Allow SSH (port 22) for recovery
      execSync('iptables -A INPUT -p tcp --dport 22 -j ACCEPT');
      execSync('iptables -A OUTPUT -p tcp --sport 22 -j ACCEPT');
      
      // Allow whitelisted ports
      for (const port of this.allowedPorts) {
        if (port !== 22) {
          execSync(`iptables -A INPUT -p tcp --dport ${port} -j ACCEPT`);
          execSync(`iptables -A OUTPUT -p tcp --sport ${port} -j ACCEPT`);
        }
      }
      
      // Allow whitelisted IPs
      for (const ip of this.allowedIPs) {
        execSync(`iptables -A INPUT -s ${ip} -j ACCEPT`);
        execSync(`iptables -A OUTPUT -d ${ip} -j ACCEPT`);
      }
      
      // Allow DNS (for essential lookups)
      execSync('iptables -A OUTPUT -p udp --dport 53 -j ACCEPT');
      execSync('iptables -A INPUT -p udp --sport 53 -j ACCEPT');
      
      // DROP all other traffic
      execSync('iptables -A INPUT -j DROP');
      execSync('iptables -A OUTPUT -j DROP');
      
      this.isIsolated = true;
      this.saveState();
      
      const result = {
        success: true,
        message: 'Endpoint isolated successfully',
        reason,
        timestamp: new Date().toISOString(),
        allowedPorts: Array.from(this.allowedPorts),
        allowedIPs: Array.from(this.allowedIPs)
      };
      
      this.emit('isolated', result);
      console.log('[EndpointIsolation] ✅ Endpoint ISOLATED - Only SSH allowed');
      
      // Log isolation event
      this.logEvent('ISOLATE', reason);
      
      return result;
      
    } catch (e) {
      console.error('[EndpointIsolation] Failed to isolate:', e.message);
      return { success: false, error: e.message };
    }
  }

  /**
   * RESTORE - คืนค่า network กลับปกติ
   */
  async restore() {
    if (!this.isIsolated) {
      console.log('[EndpointIsolation] Not currently isolated');
      return { success: false, message: 'Not isolated' };
    }

    console.log('[EndpointIsolation] 🔓 RESTORING NETWORK...');
    
    try {
      // Try to restore from backup
      const backupFile = path.join(this.dataDir, 'iptables_backup.rules');
      
      if (fs.existsSync(backupFile)) {
        execSync(`iptables-restore < ${backupFile}`);
        console.log('[EndpointIsolation] Restored from backup');
      } else {
        // Default: flush all rules and set ACCEPT policy
        execSync('iptables -F');
        execSync('iptables -P INPUT ACCEPT');
        execSync('iptables -P OUTPUT ACCEPT');
        execSync('iptables -P FORWARD ACCEPT');
        console.log('[EndpointIsolation] Reset to default (ACCEPT all)');
      }
      
      this.isIsolated = false;
      this.saveState();
      
      const result = {
        success: true,
        message: 'Network restored successfully',
        timestamp: new Date().toISOString()
      };
      
      this.emit('restored', result);
      console.log('[EndpointIsolation] ✅ Network RESTORED');
      
      this.logEvent('RESTORE', 'Manual restore');
      
      return result;
      
    } catch (e) {
      console.error('[EndpointIsolation] Failed to restore:', e.message);
      return { success: false, error: e.message };
    }
  }

  /**
   * Block specific IP
   */
  blockIP(ip, reason = 'Malicious activity') {
    try {
      execSync(`iptables -I INPUT -s ${ip} -j DROP`);
      execSync(`iptables -I OUTPUT -d ${ip} -j DROP`);
      
      this.logEvent('BLOCK_IP', `${ip} - ${reason}`);
      this.emit('ip_blocked', { ip, reason });
      
      console.log(`[EndpointIsolation] �� Blocked IP: ${ip}`);
      return { success: true, ip, reason };
    } catch (e) {
      return { success: false, error: e.message };
    }
  }

  /**
   * Unblock specific IP
   */
  unblockIP(ip) {
    try {
      execSync(`iptables -D INPUT -s ${ip} -j DROP 2>/dev/null || true`);
      execSync(`iptables -D OUTPUT -d ${ip} -j DROP 2>/dev/null || true`);
      
      console.log(`[EndpointIsolation] ✅ Unblocked IP: ${ip}`);
      return { success: true, ip };
    } catch (e) {
      return { success: false, error: e.message };
    }
  }

  /**
   * Get current status
   */
  getStatus() {
    let currentRules = [];
    try {
      const rules = execSync('iptables -L -n --line-numbers 2>/dev/null', { encoding: 'utf8' });
      currentRules = rules.split('\n').slice(0, 20);
    } catch (e) {}

    return {
      isIsolated: this.isIsolated,
      allowedPorts: Array.from(this.allowedPorts),
      allowedIPs: Array.from(this.allowedIPs),
      currentRules: currentRules,
      timestamp: new Date().toISOString()
    };
  }

  /**
   * Log events
   */
  logEvent(action, details) {
    const logFile = path.join(this.dataDir, 'isolation.log');
    const entry = `${new Date().toISOString()} | ${action} | ${details}\n`;
    fs.appendFileSync(logFile, entry);
  }

  /**
   * Save state
   */
  saveState() {
    const state = {
      isIsolated: this.isIsolated,
      allowedPorts: Array.from(this.allowedPorts),
      allowedIPs: Array.from(this.allowedIPs)
    };
    fs.writeFileSync(path.join(this.dataDir, 'state.json'), JSON.stringify(state, null, 2));
  }

  /**
   * Load state
   */
  loadState() {
    try {
      const stateFile = path.join(this.dataDir, 'state.json');
      if (fs.existsSync(stateFile)) {
        const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
        this.isIsolated = state.isIsolated || false;
        this.allowedPorts = new Set(state.allowedPorts || [22]);
        this.allowedIPs = new Set(state.allowedIPs || []);
      }
    } catch (e) {}
  }
}

module.exports = EndpointIsolation;
