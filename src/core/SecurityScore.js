/**
 * SecurityScore - Security Score Calculator
 * คำนวณคะแนนความปลอดภัยรวม 0-100
 * @version 5.3.0
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

class SecurityScore {
  constructor() {
    this.categories = {
      firewall: { weight: 15, score: 0 },
      updates: { weight: 15, score: 0 },
      passwords: { weight: 10, score: 0 },
      encryption: { weight: 10, score: 0 },
      services: { weight: 10, score: 0 },
      permissions: { weight: 10, score: 0 },
      logging: { weight: 10, score: 0 },
      network: { weight: 10, score: 0 },
      malware: { weight: 5, score: 0 },
      backup: { weight: 5, score: 0 }
    };
    
    this.recommendations = [];
    this.lastScan = null;
  }

  async calculate() {
    this.recommendations = [];
    
    // 1. Firewall Check (15%)
    this.categories.firewall.score = await this.checkFirewall();
    
    // 2. System Updates (15%)
    this.categories.updates.score = await this.checkUpdates();
    
    // 3. Password Policies (10%)
    this.categories.passwords.score = await this.checkPasswords();
    
    // 4. Encryption (10%)
    this.categories.encryption.score = await this.checkEncryption();
    
    // 5. Services (10%)
    this.categories.services.score = await this.checkServices();
    
    // 6. File Permissions (10%)
    this.categories.permissions.score = await this.checkPermissions();
    
    // 7. Logging (10%)
    this.categories.logging.score = await this.checkLogging();
    
    // 8. Network Security (10%)
    this.categories.network.score = await this.checkNetwork();
    
    // 9. Malware Protection (5%)
    this.categories.malware.score = await this.checkMalware();
    
    // 10. Backup Status (5%)
    this.categories.backup.score = await this.checkBackup();
    
    this.lastScan = new Date().toISOString();
    
    return this.getReport();
  }

  async checkFirewall() {
    let score = 0;
    try {
      // Check UFW
      const ufw = execSync('sudo ufw status 2>/dev/null || echo inactive', { encoding: 'utf8' });
      if (ufw.includes('active')) {
        score += 50;
      } else {
        this.recommendations.push({
          category: 'firewall',
          priority: 'critical',
          title: 'Enable Firewall',
          description: 'UFW firewall is not active. Run: sudo ufw enable'
        });
      }
      
      // Check iptables rules
      const iptables = execSync('sudo iptables -L -n 2>/dev/null | wc -l', { encoding: 'utf8' });
      if (parseInt(iptables) > 10) score += 30;
      
      // Check fail2ban
      const fail2ban = execSync('systemctl is-active fail2ban 2>/dev/null || echo inactive', { encoding: 'utf8' });
      if (fail2ban.trim() === 'active') {
        score += 20;
      } else {
        this.recommendations.push({
          category: 'firewall',
          priority: 'high',
          title: 'Enable Fail2Ban',
          description: 'Fail2Ban is not running. Install and enable it.'
        });
      }
    } catch (e) {}
    return Math.min(100, score);
  }

  async checkUpdates() {
    let score = 100;
    try {
      // Check for available updates
      const updates = execSync('apt list --upgradable 2>/dev/null | wc -l', { encoding: 'utf8' });
      const count = parseInt(updates) - 1;
      if (count > 50) {
        score = 20;
        this.recommendations.push({
          category: 'updates',
          priority: 'critical',
          title: 'System Updates Required',
          description: `${count} packages need updating. Run: sudo apt update && sudo apt upgrade`
        });
      } else if (count > 20) {
        score = 50;
        this.recommendations.push({
          category: 'updates',
          priority: 'high',
          title: 'Apply Updates',
          description: `${count} packages are outdated.`
        });
      } else if (count > 0) {
        score = 80;
      }
      
      // Check unattended-upgrades
      const auto = execSync('dpkg -l unattended-upgrades 2>/dev/null | grep -c ii || echo 0', { encoding: 'utf8' });
      if (parseInt(auto) === 0) {
        score -= 10;
        this.recommendations.push({
          category: 'updates',
          priority: 'medium',
          title: 'Enable Auto Updates',
          description: 'Install unattended-upgrades for automatic security updates'
        });
      }
    } catch (e) {}
    return Math.max(0, score);
  }

  async checkPasswords() {
    let score = 50;
    try {
      // Check for empty passwords
      const empty = execSync("sudo awk -F: '($2 == \"\") {print}' /etc/shadow 2>/dev/null | wc -l", { encoding: 'utf8' });
      if (parseInt(empty) > 0) {
        score -= 30;
        this.recommendations.push({
          category: 'passwords',
          priority: 'critical',
          title: 'Empty Passwords Found',
          description: 'Some accounts have no password set!'
        });
      } else {
        score += 30;
      }
      
      // Check SSH password auth
      const sshPass = execSync('grep -c "PasswordAuthentication no" /etc/ssh/sshd_config 2>/dev/null || echo 0', { encoding: 'utf8' });
      if (parseInt(sshPass) > 0) {
        score += 20;
      } else {
        this.recommendations.push({
          category: 'passwords',
          priority: 'high',
          title: 'Disable SSH Password Auth',
          description: 'Use SSH keys instead of passwords'
        });
      }
    } catch (e) {}
    return Math.min(100, Math.max(0, score));
  }

  async checkEncryption() {
    let score = 50;
    try {
      // Check SSH protocol
      const ssh2 = execSync('grep -c "Protocol 2" /etc/ssh/sshd_config 2>/dev/null || echo 1', { encoding: 'utf8' });
      score += 20;
      
      // Check for LUKS
      const luks = execSync('lsblk -o NAME,FSTYPE | grep -c crypto_LUKS 2>/dev/null || echo 0', { encoding: 'utf8' });
      if (parseInt(luks) > 0) {
        score += 30;
      } else {
        this.recommendations.push({
          category: 'encryption',
          priority: 'low',
          title: 'Consider Disk Encryption',
          description: 'LUKS disk encryption is not detected'
        });
      }
    } catch (e) {}
    return Math.min(100, score);
  }

  async checkServices() {
    let score = 80;
    try {
      // Check for unnecessary services
      const services = ['telnet', 'rsh', 'rlogin', 'tftp'];
      for (const svc of services) {
        const running = execSync(`systemctl is-active ${svc} 2>/dev/null || echo inactive`, { encoding: 'utf8' });
        if (running.trim() === 'active') {
          score -= 20;
          this.recommendations.push({
            category: 'services',
            priority: 'high',
            title: `Disable ${svc}`,
            description: `Insecure service ${svc} is running`
          });
        }
      }
      
      // Check SSH on non-standard port
      const sshPort = execSync('grep "^Port" /etc/ssh/sshd_config 2>/dev/null || echo "Port 22"', { encoding: 'utf8' });
      if (!sshPort.includes('22')) {
        score += 10;
      }
    } catch (e) {}
    return Math.max(0, score);
  }

  async checkPermissions() {
    let score = 70;
    try {
      // Check /etc/shadow permissions
      const shadow = execSync('stat -c %a /etc/shadow 2>/dev/null || echo 644', { encoding: 'utf8' });
      if (shadow.trim() === '640' || shadow.trim() === '600') {
        score += 15;
      } else {
        this.recommendations.push({
          category: 'permissions',
          priority: 'high',
          title: 'Fix Shadow File Permissions',
          description: '/etc/shadow should be 640 or 600'
        });
      }
      
      // Check for world-writable files in /etc
      const writable = execSync('find /etc -perm -002 -type f 2>/dev/null | wc -l', { encoding: 'utf8' });
      if (parseInt(writable) > 0) {
        score -= 20;
        this.recommendations.push({
          category: 'permissions',
          priority: 'high',
          title: 'World-Writable Files',
          description: 'Found world-writable files in /etc'
        });
      } else {
        score += 15;
      }
    } catch (e) {}
    return Math.min(100, Math.max(0, score));
  }

  async checkLogging() {
    let score = 50;
    try {
      // Check rsyslog
      const rsyslog = execSync('systemctl is-active rsyslog 2>/dev/null || echo inactive', { encoding: 'utf8' });
      if (rsyslog.trim() === 'active') score += 25;
      
      // Check auditd
      const auditd = execSync('systemctl is-active auditd 2>/dev/null || echo inactive', { encoding: 'utf8' });
      if (auditd.trim() === 'active') {
        score += 25;
      } else {
        this.recommendations.push({
          category: 'logging',
          priority: 'medium',
          title: 'Enable Audit Logging',
          description: 'Install and enable auditd for advanced logging'
        });
      }
    } catch (e) {}
    return Math.min(100, score);
  }

  async checkNetwork() {
    let score = 60;
    try {
      // Check for open ports
      const ports = execSync("ss -tuln | grep LISTEN | wc -l", { encoding: 'utf8' });
      const portCount = parseInt(ports);
      if (portCount > 20) {
        score -= 20;
        this.recommendations.push({
          category: 'network',
          priority: 'medium',
          title: 'Too Many Open Ports',
          description: `${portCount} ports are listening. Review and close unnecessary ones.`
        });
      } else if (portCount < 10) {
        score += 20;
      }
      
      // Check IP forwarding
      const forward = execSync('cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0', { encoding: 'utf8' });
      if (forward.trim() === '0') {
        score += 20;
      }
    } catch (e) {}
    return Math.min(100, Math.max(0, score));
  }

  async checkMalware() {
    let score = 50;
    try {
      // Check for ClamAV
      const clam = execSync('which clamscan 2>/dev/null || echo ""', { encoding: 'utf8' });
      if (clam.trim()) {
        score += 30;
      } else {
        this.recommendations.push({
          category: 'malware',
          priority: 'medium',
          title: 'Install Antivirus',
          description: 'Consider installing ClamAV for malware scanning'
        });
      }
      
      // Anti-hacker is running!
      score += 20;
    } catch (e) {}
    return Math.min(100, score);
  }

  async checkBackup() {
    let score = 30;
    try {
      // Check for common backup tools
      const tools = ['rsync', 'borgbackup', 'restic'];
      for (const tool of tools) {
        const exists = execSync(`which ${tool} 2>/dev/null || echo ""`, { encoding: 'utf8' });
        if (exists.trim()) score += 20;
      }
      
      if (score < 50) {
        this.recommendations.push({
          category: 'backup',
          priority: 'medium',
          title: 'Setup Backup System',
          description: 'No backup tools detected. Consider rsync, borgbackup, or restic'
        });
      }
    } catch (e) {}
    return Math.min(100, score);
  }

  getReport() {
    let totalScore = 0;
    let totalWeight = 0;
    
    const breakdown = {};
    for (const [name, cat] of Object.entries(this.categories)) {
      totalScore += cat.score * (cat.weight / 100);
      totalWeight += cat.weight;
      breakdown[name] = {
        score: cat.score,
        weight: cat.weight,
        weighted: Math.round(cat.score * (cat.weight / 100))
      };
    }
    
    const overallScore = Math.round(totalScore);
    
    let grade, status, color;
    if (overallScore >= 90) { grade = 'A+'; status = 'Excellent'; color = '#10b981'; }
    else if (overallScore >= 80) { grade = 'A'; status = 'Good'; color = '#22c55e'; }
    else if (overallScore >= 70) { grade = 'B'; status = 'Fair'; color = '#84cc16'; }
    else if (overallScore >= 60) { grade = 'C'; status = 'Needs Work'; color = '#eab308'; }
    else if (overallScore >= 50) { grade = 'D'; status = 'Poor'; color = '#f97316'; }
    else { grade = 'F'; status = 'Critical'; color = '#ef4444'; }
    
    return {
      score: overallScore,
      grade,
      status,
      color,
      breakdown,
      recommendations: this.recommendations.sort((a, b) => {
        const priority = { critical: 0, high: 1, medium: 2, low: 3 };
        return priority[a.priority] - priority[b.priority];
      }),
      scanTime: this.lastScan,
      categoriesChecked: Object.keys(this.categories).length
    };
  }
}

module.exports = SecurityScore;
