/**
 * SecurityScore.js - Security Score & Benchmarking Engine
 * คำนวณคะแนนความปลอดภัยรวมและเปรียบเทียบกับมาตรฐานอุตสาหกรรม
 */

const { execSync } = require('child_process');
const fs = require('fs');
const os = require('os');

class SecurityScore {
  constructor() {
    this.scores = {
      firewall: 0,
      authentication: 0,
      encryption: 0,
      updates: 0,
      monitoring: 0,
      hardening: 0,
      network: 0,
      malware: 0
    };
    this.lastCheck = null;
    this.history = [];
    this.benchmarks = {
      enterprise: 85,
      government: 90,
      financial: 92,
      healthcare: 88,
      startup: 70
    };
  }

  /**
   * Calculate overall security score (0-100)
   */
  async calculateScore() {
    console.log('[SecurityScore] Calculating security score...');
    
    const checks = await Promise.all([
      this.checkFirewall(),
      this.checkAuthentication(),
      this.checkEncryption(),
      this.checkUpdates(),
      this.checkMonitoring(),
      this.checkHardening(),
      this.checkNetwork(),
      this.checkMalwareProtection()
    ]);

    this.scores = {
      firewall: checks[0],
      authentication: checks[1],
      encryption: checks[2],
      updates: checks[3],
      monitoring: checks[4],
      hardening: checks[5],
      network: checks[6],
      malware: checks[7]
    };

    const overall = Math.round(
      Object.values(this.scores).reduce((a, b) => a + b, 0) / Object.keys(this.scores).length
    );

    this.lastCheck = new Date();
    
    // Keep history
    this.history.push({
      timestamp: this.lastCheck,
      overall,
      scores: { ...this.scores }
    });
    
    if (this.history.length > 100) this.history.shift();

    console.log(`[SecurityScore] Overall score: ${overall}/100`);
    
    return {
      overall,
      scores: this.scores,
      grade: this.getGrade(overall),
      lastCheck: this.lastCheck
    };
  }

  /**
   * Check firewall status and rules
   */
  async checkFirewall() {
    let score = 0;
    
    try {
      // Check if UFW is active
      const ufwStatus = execSync('sudo ufw status 2>/dev/null || echo "inactive"', { encoding: 'utf8' });
      if (ufwStatus.includes('active')) score += 30;
      
      // Check iptables rules count
      const iptables = execSync('sudo iptables -L -n 2>/dev/null | wc -l', { encoding: 'utf8' });
      const ruleCount = parseInt(iptables.trim());
      if (ruleCount > 10) score += 20;
      if (ruleCount > 30) score += 10;
      
      // Check fail2ban
      const fail2ban = execSync('systemctl is-active fail2ban 2>/dev/null || echo "inactive"', { encoding: 'utf8' });
      if (fail2ban.trim() === 'active') score += 30;
      
      // Check banned IPs count
      const banned = execSync('sudo fail2ban-client status sshd 2>/dev/null | grep "Currently banned" || echo "0"', { encoding: 'utf8' });
      const bannedMatch = banned.match(/(\d+)/);
      if (bannedMatch && parseInt(bannedMatch[1]) > 0) score += 10;
      
    } catch (e) {
      score = 40; // Default if can't check
    }
    
    return Math.min(100, score);
  }

  /**
   * Check authentication security
   */
  async checkAuthentication() {
    let score = 0;
    
    try {
      // Check SSH config
      const sshConfig = fs.readFileSync('/etc/ssh/sshd_config', 'utf8');
      
      if (sshConfig.includes('PermitRootLogin no')) score += 25;
      if (sshConfig.includes('PasswordAuthentication no')) score += 25;
      if (sshConfig.includes('PubkeyAuthentication yes')) score += 20;
      if (sshConfig.includes('MaxAuthTries')) score += 10;
      
      // Check PAM config
      if (fs.existsSync('/etc/pam.d/common-password')) {
        const pam = fs.readFileSync('/etc/pam.d/common-password', 'utf8');
        if (pam.includes('pam_pwquality') || pam.includes('minlen')) score += 20;
      }
      
    } catch (e) {
      score = 50;
    }
    
    return Math.min(100, score);
  }

  /**
   * Check encryption status
   */
  async checkEncryption() {
    let score = 0;
    
    try {
      // Check HTTPS/TLS
      const sslCerts = execSync('ls /etc/ssl/certs/*.pem 2>/dev/null | wc -l', { encoding: 'utf8' });
      if (parseInt(sslCerts.trim()) > 0) score += 30;
      
      // Check disk encryption (LUKS)
      const luks = execSync('lsblk -o TYPE 2>/dev/null | grep -c crypt || echo 0', { encoding: 'utf8' });
      if (parseInt(luks.trim()) > 0) score += 30;
      else score += 10; // Partial credit
      
      // Check SSH key encryption
      const sshKeys = execSync('ls ~/.ssh/*.pub 2>/dev/null | wc -l || echo 0', { encoding: 'utf8' });
      if (parseInt(sshKeys.trim()) > 0) score += 20;
      
      // Check GPG keys
      const gpg = execSync('gpg --list-keys 2>/dev/null | wc -l || echo 0', { encoding: 'utf8' });
      if (parseInt(gpg.trim()) > 5) score += 20;
      
    } catch (e) {
      score = 40;
    }
    
    return Math.min(100, score);
  }

  /**
   * Check system updates
   */
  async checkUpdates() {
    let score = 100;
    
    try {
      // Check for security updates
      const updates = execSync('apt list --upgradable 2>/dev/null | grep -i security | wc -l || echo 0', { encoding: 'utf8' });
      const securityUpdates = parseInt(updates.trim());
      
      if (securityUpdates > 0) score -= securityUpdates * 5;
      if (securityUpdates > 10) score -= 20;
      
      // Check unattended-upgrades
      const unattended = execSync('systemctl is-active unattended-upgrades 2>/dev/null || echo inactive', { encoding: 'utf8' });
      if (unattended.trim() !== 'active') score -= 15;
      
      // Check last update
      const lastUpdate = execSync('stat -c %Y /var/lib/apt/lists 2>/dev/null || echo 0', { encoding: 'utf8' });
      const daysSinceUpdate = (Date.now() / 1000 - parseInt(lastUpdate.trim())) / 86400;
      if (daysSinceUpdate > 7) score -= 10;
      if (daysSinceUpdate > 30) score -= 20;
      
    } catch (e) {
      score = 60;
    }
    
    return Math.max(0, Math.min(100, score));
  }

  /**
   * Check monitoring status
   */
  async checkMonitoring() {
    let score = 0;
    
    try {
      // Check auditd
      const auditd = execSync('systemctl is-active auditd 2>/dev/null || echo inactive', { encoding: 'utf8' });
      if (auditd.trim() === 'active') score += 25;
      
      // Check rsyslog
      const rsyslog = execSync('systemctl is-active rsyslog 2>/dev/null || echo inactive', { encoding: 'utf8' });
      if (rsyslog.trim() === 'active') score += 15;
      
      // Check our anti-hacker service
      const antiHacker = execSync('pm2 list 2>/dev/null | grep -c anti-hacker || echo 0', { encoding: 'utf8' });
      if (parseInt(antiHacker.trim()) > 0) score += 30;
      
      // Check log rotation
      if (fs.existsSync('/etc/logrotate.d/')) score += 10;
      
      // Check cron monitoring
      const cron = execSync('crontab -l 2>/dev/null | wc -l || echo 0', { encoding: 'utf8' });
      if (parseInt(cron.trim()) > 0) score += 10;
      
      // Check process monitoring
      const procs = execSync('ps aux | grep -E "prometheus|grafana|nagios|zabbix" | grep -v grep | wc -l || echo 0', { encoding: 'utf8' });
      if (parseInt(procs.trim()) > 0) score += 10;
      
    } catch (e) {
      score = 50;
    }
    
    return Math.min(100, score);
  }

  /**
   * Check system hardening
   */
  async checkHardening() {
    let score = 0;
    
    try {
      // Check /tmp mount options
      const mounts = execSync('mount | grep /tmp 2>/dev/null || echo ""', { encoding: 'utf8' });
      if (mounts.includes('noexec')) score += 15;
      if (mounts.includes('nosuid')) score += 10;
      
      // Check /dev/shm
      const shm = execSync('mount | grep /dev/shm 2>/dev/null || echo ""', { encoding: 'utf8' });
      if (shm.includes('noexec')) score += 15;
      
      // Check ASLR
      const aslr = execSync('cat /proc/sys/kernel/randomize_va_space 2>/dev/null || echo 0', { encoding: 'utf8' });
      if (parseInt(aslr.trim()) >= 2) score += 15;
      
      // Check core dumps disabled
      const coredump = execSync('ulimit -c 2>/dev/null || echo 0', { encoding: 'utf8' });
      if (coredump.trim() === '0') score += 10;
      
      // Check SUID files (fewer is better)
      const suid = execSync('find /usr -perm -4000 2>/dev/null | wc -l || echo 100', { encoding: 'utf8' });
      const suidCount = parseInt(suid.trim());
      if (suidCount < 20) score += 15;
      else if (suidCount < 50) score += 10;
      
      // Check AppArmor/SELinux
      const apparmor = execSync('systemctl is-active apparmor 2>/dev/null || echo inactive', { encoding: 'utf8' });
      if (apparmor.trim() === 'active') score += 20;
      
    } catch (e) {
      score = 40;
    }
    
    return Math.min(100, score);
  }

  /**
   * Check network security
   */
  async checkNetwork() {
    let score = 0;
    
    try {
      // Check open ports (fewer is better)
      const ports = execSync('ss -tuln | grep LISTEN | wc -l', { encoding: 'utf8' });
      const portCount = parseInt(ports.trim());
      if (portCount < 5) score += 25;
      else if (portCount < 10) score += 20;
      else if (portCount < 20) score += 10;
      
      // Check for dangerous ports
      const dangerous = execSync('ss -tuln | grep -E ":23|:21|:111|:135" | wc -l', { encoding: 'utf8' });
      if (parseInt(dangerous.trim()) === 0) score += 20;
      
      // Check IP forwarding disabled
      const ipforward = execSync('cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 1', { encoding: 'utf8' });
      if (ipforward.trim() === '0') score += 15;
      
      // Check SYN cookies
      const syncookies = execSync('cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null || echo 0', { encoding: 'utf8' });
      if (syncookies.trim() === '1') score += 15;
      
      // Check ICMP redirects
      const icmp = execSync('cat /proc/sys/net/ipv4/conf/all/accept_redirects 2>/dev/null || echo 1', { encoding: 'utf8' });
      if (icmp.trim() === '0') score += 15;
      
      // Check network services
      const services = execSync('systemctl list-units --type=service --state=running | wc -l', { encoding: 'utf8' });
      if (parseInt(services.trim()) < 50) score += 10;
      
    } catch (e) {
      score = 50;
    }
    
    return Math.min(100, score);
  }

  /**
   * Check malware protection
   */
  async checkMalwareProtection() {
    let score = 0;
    
    try {
      // Check ClamAV
      const clamav = execSync('systemctl is-active clamav-daemon 2>/dev/null || which clamscan 2>/dev/null || echo "none"', { encoding: 'utf8' });
      if (!clamav.includes('none') && !clamav.includes('inactive')) score += 30;
      
      // Check rkhunter
      const rkhunter = execSync('which rkhunter 2>/dev/null || echo "none"', { encoding: 'utf8' });
      if (!rkhunter.includes('none')) score += 20;
      
      // Check chkrootkit
      const chkrootkit = execSync('which chkrootkit 2>/dev/null || echo "none"', { encoding: 'utf8' });
      if (!chkrootkit.includes('none')) score += 20;
      
      // Check for suspicious processes
      const miners = execSync('ps aux | grep -iE "miner|xmrig|crypto" | grep -v grep | wc -l', { encoding: 'utf8' });
      if (parseInt(miners.trim()) === 0) score += 20;
      
      // File integrity monitoring (our FIM)
      if (fs.existsSync('/home/tom/anti-hacker/data/fim-baseline.json')) score += 10;
      
    } catch (e) {
      score = 30;
    }
    
    return Math.min(100, score);
  }

  /**
   * Get letter grade from score
   */
  getGrade(score) {
    if (score >= 95) return { letter: 'A+', color: '#10b981', label: 'Excellent' };
    if (score >= 90) return { letter: 'A', color: '#10b981', label: 'Excellent' };
    if (score >= 85) return { letter: 'A-', color: '#22c55e', label: 'Very Good' };
    if (score >= 80) return { letter: 'B+', color: '#84cc16', label: 'Good' };
    if (score >= 75) return { letter: 'B', color: '#84cc16', label: 'Good' };
    if (score >= 70) return { letter: 'B-', color: '#eab308', label: 'Above Average' };
    if (score >= 65) return { letter: 'C+', color: '#f59e0b', label: 'Average' };
    if (score >= 60) return { letter: 'C', color: '#f59e0b', label: 'Average' };
    if (score >= 55) return { letter: 'C-', color: '#f97316', label: 'Below Average' };
    if (score >= 50) return { letter: 'D', color: '#ef4444', label: 'Poor' };
    return { letter: 'F', color: '#dc2626', label: 'Critical' };
  }

  /**
   * Compare with industry benchmarks
   */
  getBenchmarkComparison(score) {
    const comparisons = {};
    
    for (const [industry, benchmark] of Object.entries(this.benchmarks)) {
      const diff = score - benchmark;
      comparisons[industry] = {
        benchmark,
        difference: diff,
        status: diff >= 0 ? 'above' : 'below',
        percentile: Math.round((score / benchmark) * 100)
      };
    }
    
    return comparisons;
  }

  /**
   * Get recommendations based on scores
   */
  getRecommendations() {
    const recommendations = [];
    
    if (this.scores.firewall < 70) {
      recommendations.push({
        category: 'Firewall',
        priority: 'high',
        title: 'Strengthen Firewall Configuration',
        description: 'Enable UFW, configure fail2ban, and review iptables rules',
        impact: '+' + (70 - this.scores.firewall) + ' points'
      });
    }
    
    if (this.scores.authentication < 70) {
      recommendations.push({
        category: 'Authentication',
        priority: 'critical',
        title: 'Improve Authentication Security',
        description: 'Disable root login, use SSH keys only, enforce strong passwords',
        impact: '+' + (70 - this.scores.authentication) + ' points'
      });
    }
    
    if (this.scores.encryption < 70) {
      recommendations.push({
        category: 'Encryption',
        priority: 'medium',
        title: 'Enhance Encryption',
        description: 'Enable disk encryption, use TLS certificates, configure GPG',
        impact: '+' + (70 - this.scores.encryption) + ' points'
      });
    }
    
    if (this.scores.updates < 80) {
      recommendations.push({
        category: 'Updates',
        priority: 'high',
        title: 'Apply Security Updates',
        description: 'Install pending security updates and enable auto-updates',
        impact: '+' + (80 - this.scores.updates) + ' points'
      });
    }
    
    if (this.scores.monitoring < 70) {
      recommendations.push({
        category: 'Monitoring',
        priority: 'medium',
        title: 'Improve Security Monitoring',
        description: 'Enable auditd, configure log aggregation, set up alerts',
        impact: '+' + (70 - this.scores.monitoring) + ' points'
      });
    }
    
    if (this.scores.hardening < 70) {
      recommendations.push({
        category: 'Hardening',
        priority: 'medium',
        title: 'System Hardening Required',
        description: 'Mount /tmp with noexec, enable AppArmor, reduce SUID files',
        impact: '+' + (70 - this.scores.hardening) + ' points'
      });
    }
    
    if (this.scores.network < 70) {
      recommendations.push({
        category: 'Network',
        priority: 'high',
        title: 'Network Security Improvements',
        description: 'Close unnecessary ports, disable IP forwarding, enable SYN cookies',
        impact: '+' + (70 - this.scores.network) + ' points'
      });
    }
    
    if (this.scores.malware < 60) {
      recommendations.push({
        category: 'Malware Protection',
        priority: 'critical',
        title: 'Install Malware Protection',
        description: 'Install ClamAV, rkhunter, and enable file integrity monitoring',
        impact: '+' + (60 - this.scores.malware) + ' points'
      });
    }
    
    // Sort by priority
    const priorityOrder = { critical: 0, high: 1, medium: 2, low: 3 };
    recommendations.sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority]);
    
    return recommendations;
  }

  /**
   * Get full security report
   */
  async getFullReport() {
    const scoreData = await this.calculateScore();
    
    return {
      timestamp: new Date(),
      system: {
        hostname: os.hostname(),
        platform: os.platform(),
        arch: os.arch(),
        uptime: os.uptime(),
        cpus: os.cpus().length,
        memory: Math.round(os.totalmem() / 1024 / 1024 / 1024) + ' GB'
      },
      score: scoreData,
      benchmarks: this.getBenchmarkComparison(scoreData.overall),
      recommendations: this.getRecommendations(),
      history: this.history.slice(-30)
    };
  }

  /**
   * Get score history
   */
  getHistory() {
    return this.history;
  }
}

module.exports = SecurityScore;
