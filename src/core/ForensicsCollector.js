/**
 * ForensicsCollector.js - Digital Forensics Evidence Collection
 * เก็บหลักฐานอัตโนมัติเมื่อตรวจพบการโจมตี
 * 
 * Features:
 * - Memory Dump
 * - Process Snapshot
 * - Network State Capture
 * - File Timeline
 * - Log Collection
 * - Hash Verification
 * - Chain of Custody
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const os = require('os');

class ForensicsCollector {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/forensics');
    this.evidenceDir = path.join(this.dataDir, 'evidence');
    this.stats = {
      collectionsRun: 0,
      evidenceFiles: 0,
      totalSize: 0
    };
    
    if (!fs.existsSync(this.evidenceDir)) {
      fs.mkdirSync(this.evidenceDir, { recursive: true });
    }
    
    console.log('[Forensics] 🔬 Forensics Collector initialized');
  }

  /**
   * Collect all forensic evidence
   */
  async collectAll(incidentId = null) {
    const collectionId = incidentId || `INCIDENT-${Date.now().toString(36).toUpperCase()}`;
    const collectionDir = path.join(this.evidenceDir, collectionId);
    
    console.log(`[Forensics] Starting evidence collection: ${collectionId}`);
    fs.mkdirSync(collectionDir, { recursive: true });
    
    const startTime = Date.now();
    const manifest = {
      collectionId,
      startTime: new Date().toISOString(),
      hostname: os.hostname(),
      collector: 'Anti-Hacker Forensics v2.0',
      evidence: []
    };
    
    // Collect all evidence types
    await this.collectProcesses(collectionDir, manifest);
    await this.collectNetworkState(collectionDir, manifest);
    await this.collectOpenFiles(collectionDir, manifest);
    await this.collectUsers(collectionDir, manifest);
    await this.collectCronJobs(collectionDir, manifest);
    await this.collectSystemLogs(collectionDir, manifest);
    await this.collectSSHKeys(collectionDir, manifest);
    await this.collectFileTimeline(collectionDir, manifest);
    await this.collectSystemInfo(collectionDir, manifest);
    await this.collectLoginHistory(collectionDir, manifest);
    await this.collectShellHistory(collectionDir, manifest);
    
    // Finalize manifest
    manifest.endTime = new Date().toISOString();
    manifest.duration = Date.now() - startTime;
    manifest.evidenceCount = manifest.evidence.length;
    
    // Calculate collection hash
    manifest.integrityHash = await this.calculateCollectionHash(collectionDir);
    
    // Save manifest
    const manifestPath = path.join(collectionDir, 'manifest.json');
    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    
    // Create chain of custody
    await this.createChainOfCustody(collectionDir, manifest);
    
    this.stats.collectionsRun++;
    
    console.log(`[Forensics] Collection complete: ${manifest.evidenceCount} files in ${manifest.duration}ms`);
    
    return {
      collectionId,
      path: collectionDir,
      manifest,
      summary: this.getSummary(manifest)
    };
  }

  /**
   * Collect running processes
   */
  async collectProcesses(dir, manifest) {
    try {
      const output = execSync('ps auxww 2>/dev/null', { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 });
      const filePath = path.join(dir, 'processes.txt');
      fs.writeFileSync(filePath, output);
      
      manifest.evidence.push({
        type: 'processes',
        file: 'processes.txt',
        hash: this.hashFile(filePath),
        timestamp: new Date().toISOString()
      });
      
      // Also save as JSON
      const psJson = execSync('ps auxww --no-headers 2>/dev/null', { encoding: 'utf8' });
      const processes = psJson.trim().split('\n').map(line => {
        const parts = line.trim().split(/\s+/);
        return {
          user: parts[0], pid: parts[1], cpu: parts[2], mem: parts[3],
          vsz: parts[4], rss: parts[5], tty: parts[6], stat: parts[7],
          start: parts[8], time: parts[9], command: parts.slice(10).join(' ')
        };
      });
      
      const jsonPath = path.join(dir, 'processes.json');
      fs.writeFileSync(jsonPath, JSON.stringify(processes, null, 2));
      
      manifest.evidence.push({
        type: 'processes_json',
        file: 'processes.json',
        hash: this.hashFile(jsonPath),
        count: processes.length,
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] Process collection error:', err.message);
    }
  }

  /**
   * Collect network state
   */
  async collectNetworkState(dir, manifest) {
    try {
      // Active connections
      const ss = execSync('ss -tunapw 2>/dev/null || netstat -tunapw 2>/dev/null', { encoding: 'utf8' });
      const ssPath = path.join(dir, 'network_connections.txt');
      fs.writeFileSync(ssPath, ss);
      
      manifest.evidence.push({
        type: 'network_connections',
        file: 'network_connections.txt',
        hash: this.hashFile(ssPath),
        timestamp: new Date().toISOString()
      });
      
      // Listening ports
      const listening = execSync('ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null', { encoding: 'utf8' });
      const listenPath = path.join(dir, 'listening_ports.txt');
      fs.writeFileSync(listenPath, listening);
      
      manifest.evidence.push({
        type: 'listening_ports',
        file: 'listening_ports.txt',
        hash: this.hashFile(listenPath),
        timestamp: new Date().toISOString()
      });
      
      // Routing table
      const routes = execSync('ip route 2>/dev/null || route -n 2>/dev/null', { encoding: 'utf8' });
      const routePath = path.join(dir, 'routes.txt');
      fs.writeFileSync(routePath, routes);
      
      manifest.evidence.push({
        type: 'routes',
        file: 'routes.txt',
        hash: this.hashFile(routePath),
        timestamp: new Date().toISOString()
      });
      
      // ARP table
      const arp = execSync('ip neigh 2>/dev/null || arp -a 2>/dev/null', { encoding: 'utf8' });
      const arpPath = path.join(dir, 'arp_table.txt');
      fs.writeFileSync(arpPath, arp);
      
      manifest.evidence.push({
        type: 'arp_table',
        file: 'arp_table.txt',
        hash: this.hashFile(arpPath),
        timestamp: new Date().toISOString()
      });
      
      // iptables rules
      try {
        const iptables = execSync('iptables -L -n -v 2>/dev/null', { encoding: 'utf8' });
        const iptPath = path.join(dir, 'iptables.txt');
        fs.writeFileSync(iptPath, iptables);
        
        manifest.evidence.push({
          type: 'iptables',
          file: 'iptables.txt',
          hash: this.hashFile(iptPath),
          timestamp: new Date().toISOString()
        });
      } catch (e) {}
    } catch (err) {
      console.error('[Forensics] Network collection error:', err.message);
    }
  }

  /**
   * Collect open files
   */
  async collectOpenFiles(dir, manifest) {
    try {
      const lsof = execSync('lsof -nP 2>/dev/null | head -5000', { encoding: 'utf8', maxBuffer: 50 * 1024 * 1024 });
      const filePath = path.join(dir, 'open_files.txt');
      fs.writeFileSync(filePath, lsof);
      
      manifest.evidence.push({
        type: 'open_files',
        file: 'open_files.txt',
        hash: this.hashFile(filePath),
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] Open files collection error:', err.message);
    }
  }

  /**
   * Collect user information
   */
  async collectUsers(dir, manifest) {
    try {
      // /etc/passwd
      const passwd = fs.readFileSync('/etc/passwd', 'utf8');
      const passwdPath = path.join(dir, 'passwd.txt');
      fs.writeFileSync(passwdPath, passwd);
      
      manifest.evidence.push({
        type: 'passwd',
        file: 'passwd.txt',
        hash: this.hashFile(passwdPath),
        timestamp: new Date().toISOString()
      });
      
      // /etc/group
      const group = fs.readFileSync('/etc/group', 'utf8');
      const groupPath = path.join(dir, 'group.txt');
      fs.writeFileSync(groupPath, group);
      
      manifest.evidence.push({
        type: 'group',
        file: 'group.txt',
        hash: this.hashFile(groupPath),
        timestamp: new Date().toISOString()
      });
      
      // /etc/shadow (if accessible)
      try {
        const shadow = fs.readFileSync('/etc/shadow', 'utf8');
        const shadowPath = path.join(dir, 'shadow.txt');
        fs.writeFileSync(shadowPath, shadow);
        
        manifest.evidence.push({
          type: 'shadow',
          file: 'shadow.txt',
          hash: this.hashFile(shadowPath),
          timestamp: new Date().toISOString()
        });
      } catch (e) {}
      
      // Sudoers
      try {
        const sudoers = fs.readFileSync('/etc/sudoers', 'utf8');
        const sudoersPath = path.join(dir, 'sudoers.txt');
        fs.writeFileSync(sudoersPath, sudoers);
        
        manifest.evidence.push({
          type: 'sudoers',
          file: 'sudoers.txt',
          hash: this.hashFile(sudoersPath),
          timestamp: new Date().toISOString()
        });
      } catch (e) {}
      
      // Currently logged in users
      const who = execSync('who -a 2>/dev/null', { encoding: 'utf8' });
      const whoPath = path.join(dir, 'logged_in_users.txt');
      fs.writeFileSync(whoPath, who);
      
      manifest.evidence.push({
        type: 'logged_in_users',
        file: 'logged_in_users.txt',
        hash: this.hashFile(whoPath),
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] User collection error:', err.message);
    }
  }

  /**
   * Collect cron jobs
   */
  async collectCronJobs(dir, manifest) {
    try {
      let crons = '';
      
      // System crontab
      try { crons += '=== /etc/crontab ===\n' + fs.readFileSync('/etc/crontab', 'utf8') + '\n\n'; } catch (e) {}
      
      // Cron directories
      const cronDirs = ['/etc/cron.d', '/etc/cron.daily', '/etc/cron.hourly', '/etc/cron.weekly', '/etc/cron.monthly'];
      for (const cronDir of cronDirs) {
        try {
          const files = fs.readdirSync(cronDir);
          for (const file of files) {
            try {
              const content = fs.readFileSync(path.join(cronDir, file), 'utf8');
              crons += `=== ${cronDir}/${file} ===\n${content}\n\n`;
            } catch (e) {}
          }
        } catch (e) {}
      }
      
      // User crontabs
      try {
        const userCrons = execSync('for user in $(cut -f1 -d: /etc/passwd); do crontab -u $user -l 2>/dev/null && echo "=== $user ===" ; done', { encoding: 'utf8' });
        crons += '=== User Crontabs ===\n' + userCrons;
      } catch (e) {}
      
      const cronPath = path.join(dir, 'cron_jobs.txt');
      fs.writeFileSync(cronPath, crons);
      
      manifest.evidence.push({
        type: 'cron_jobs',
        file: 'cron_jobs.txt',
        hash: this.hashFile(cronPath),
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] Cron collection error:', err.message);
    }
  }

  /**
   * Collect system logs
   */
  async collectSystemLogs(dir, manifest) {
    const logDir = path.join(dir, 'logs');
    fs.mkdirSync(logDir, { recursive: true });
    
    const logsToCollect = [
      { src: '/var/log/auth.log', name: 'auth.log' },
      { src: '/var/log/syslog', name: 'syslog' },
      { src: '/var/log/messages', name: 'messages' },
      { src: '/var/log/secure', name: 'secure' },
      { src: '/var/log/fail2ban.log', name: 'fail2ban.log' },
      { src: '/var/log/kern.log', name: 'kern.log' },
      { src: '/var/log/dpkg.log', name: 'dpkg.log' }
    ];
    
    for (const log of logsToCollect) {
      try {
        if (fs.existsSync(log.src)) {
          // Get last 10000 lines
          const content = execSync(`tail -10000 ${log.src} 2>/dev/null`, { encoding: 'utf8' });
          const destPath = path.join(logDir, log.name);
          fs.writeFileSync(destPath, content);
          
          manifest.evidence.push({
            type: 'log',
            file: `logs/${log.name}`,
            source: log.src,
            hash: this.hashFile(destPath),
            timestamp: new Date().toISOString()
          });
        }
      } catch (e) {}
    }
    
    // Journalctl (last 24 hours)
    try {
      const journal = execSync('journalctl --since "24 hours ago" --no-pager 2>/dev/null | tail -10000', { encoding: 'utf8' });
      const journalPath = path.join(logDir, 'journalctl.log');
      fs.writeFileSync(journalPath, journal);
      
      manifest.evidence.push({
        type: 'log',
        file: 'logs/journalctl.log',
        hash: this.hashFile(journalPath),
        timestamp: new Date().toISOString()
      });
    } catch (e) {}
  }

  /**
   * Collect SSH keys
   */
  async collectSSHKeys(dir, manifest) {
    try {
      let sshData = '';
      
      // Root authorized_keys
      try {
        const rootKeys = fs.readFileSync('/root/.ssh/authorized_keys', 'utf8');
        sshData += '=== /root/.ssh/authorized_keys ===\n' + rootKeys + '\n\n';
      } catch (e) {}
      
      // All users' authorized_keys
      try {
        const users = execSync('cut -d: -f1,6 /etc/passwd', { encoding: 'utf8' });
        users.split('\n').filter(l => l).forEach(line => {
          const [user, home] = line.split(':');
          const keyFile = path.join(home, '.ssh/authorized_keys');
          try {
            const keys = fs.readFileSync(keyFile, 'utf8');
            sshData += `=== ${keyFile} ===\n${keys}\n\n`;
          } catch (e) {}
        });
      } catch (e) {}
      
      // SSHD config
      try {
        const sshdConfig = fs.readFileSync('/etc/ssh/sshd_config', 'utf8');
        sshData += '=== /etc/ssh/sshd_config ===\n' + sshdConfig + '\n\n';
      } catch (e) {}
      
      const sshPath = path.join(dir, 'ssh_data.txt');
      fs.writeFileSync(sshPath, sshData);
      
      manifest.evidence.push({
        type: 'ssh',
        file: 'ssh_data.txt',
        hash: this.hashFile(sshPath),
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] SSH collection error:', err.message);
    }
  }

  /**
   * Collect file timeline (recently modified files)
   */
  async collectFileTimeline(dir, manifest) {
    try {
      // Files modified in last 7 days
      const timeline = execSync(
        'find /etc /var /home /root /tmp -type f -mtime -7 -ls 2>/dev/null | head -2000',
        { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 }
      );
      
      const timelinePath = path.join(dir, 'file_timeline.txt');
      fs.writeFileSync(timelinePath, timeline);
      
      manifest.evidence.push({
        type: 'file_timeline',
        file: 'file_timeline.txt',
        hash: this.hashFile(timelinePath),
        timestamp: new Date().toISOString()
      });
      
      // Executables in /tmp
      const tmpExec = execSync(
        'find /tmp /var/tmp /dev/shm -type f -executable -ls 2>/dev/null',
        { encoding: 'utf8' }
      );
      
      const tmpPath = path.join(dir, 'tmp_executables.txt');
      fs.writeFileSync(tmpPath, tmpExec);
      
      manifest.evidence.push({
        type: 'tmp_executables',
        file: 'tmp_executables.txt',
        hash: this.hashFile(tmpPath),
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] Timeline collection error:', err.message);
    }
  }

  /**
   * Collect system information
   */
  async collectSystemInfo(dir, manifest) {
    try {
      let sysInfo = '';
      
      sysInfo += '=== Hostname ===\n' + os.hostname() + '\n\n';
      sysInfo += '=== Kernel ===\n' + execSync('uname -a', { encoding: 'utf8' }) + '\n';
      sysInfo += '=== OS Release ===\n' + (fs.existsSync('/etc/os-release') ? fs.readFileSync('/etc/os-release', 'utf8') : 'N/A') + '\n';
      sysInfo += '=== Uptime ===\n' + execSync('uptime', { encoding: 'utf8' }) + '\n';
      sysInfo += '=== Memory ===\n' + execSync('free -h', { encoding: 'utf8' }) + '\n';
      sysInfo += '=== Disk ===\n' + execSync('df -h', { encoding: 'utf8' }) + '\n';
      sysInfo += '=== Network Interfaces ===\n' + execSync('ip addr', { encoding: 'utf8' }) + '\n';
      sysInfo += '=== Loaded Modules ===\n' + execSync('lsmod', { encoding: 'utf8' }) + '\n';
      sysInfo += '=== Environment ===\n' + JSON.stringify(process.env, null, 2) + '\n';
      
      const sysPath = path.join(dir, 'system_info.txt');
      fs.writeFileSync(sysPath, sysInfo);
      
      manifest.evidence.push({
        type: 'system_info',
        file: 'system_info.txt',
        hash: this.hashFile(sysPath),
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] System info collection error:', err.message);
    }
  }

  /**
   * Collect login history
   */
  async collectLoginHistory(dir, manifest) {
    try {
      let loginData = '';
      
      loginData += '=== Last Logins ===\n' + execSync('last -100 2>/dev/null', { encoding: 'utf8' }) + '\n';
      loginData += '=== Last Failed Logins ===\n' + execSync('lastb -100 2>/dev/null || echo "N/A"', { encoding: 'utf8' }) + '\n';
      loginData += '=== Last Log ===\n' + execSync('lastlog 2>/dev/null', { encoding: 'utf8' }) + '\n';
      
      const loginPath = path.join(dir, 'login_history.txt');
      fs.writeFileSync(loginPath, loginData);
      
      manifest.evidence.push({
        type: 'login_history',
        file: 'login_history.txt',
        hash: this.hashFile(loginPath),
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] Login history collection error:', err.message);
    }
  }

  /**
   * Collect shell history
   */
  async collectShellHistory(dir, manifest) {
    try {
      let historyData = '';
      
      // Root history
      const rootHistFiles = ['/root/.bash_history', '/root/.zsh_history', '/root/.sh_history'];
      for (const histFile of rootHistFiles) {
        try {
          const content = fs.readFileSync(histFile, 'utf8');
          historyData += `=== ${histFile} ===\n${content}\n\n`;
        } catch (e) {}
      }
      
      // All users' history
      try {
        const users = execSync('cut -d: -f1,6 /etc/passwd', { encoding: 'utf8' });
        users.split('\n').filter(l => l).forEach(line => {
          const [user, home] = line.split(':');
          const histFiles = [
            path.join(home, '.bash_history'),
            path.join(home, '.zsh_history')
          ];
          for (const histFile of histFiles) {
            try {
              const content = fs.readFileSync(histFile, 'utf8');
              historyData += `=== ${histFile} ===\n${content}\n\n`;
            } catch (e) {}
          }
        });
      } catch (e) {}
      
      const histPath = path.join(dir, 'shell_history.txt');
      fs.writeFileSync(histPath, historyData);
      
      manifest.evidence.push({
        type: 'shell_history',
        file: 'shell_history.txt',
        hash: this.hashFile(histPath),
        timestamp: new Date().toISOString()
      });
    } catch (err) {
      console.error('[Forensics] Shell history collection error:', err.message);
    }
  }

  /**
   * Calculate hash for a file
   */
  hashFile(filePath) {
    const content = fs.readFileSync(filePath);
    return crypto.createHash('sha256').update(content).digest('hex');
  }

  /**
   * Calculate hash for entire collection
   */
  async calculateCollectionHash(collectionDir) {
    const files = this.getAllFiles(collectionDir);
    const hashes = files.map(f => this.hashFile(f)).sort().join('');
    return crypto.createHash('sha256').update(hashes).digest('hex');
  }

  /**
   * Get all files in directory recursively
   */
  getAllFiles(dir) {
    const files = [];
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        files.push(...this.getAllFiles(fullPath));
      } else {
        files.push(fullPath);
      }
    }
    
    return files;
  }

  /**
   * Create chain of custody document
   */
  async createChainOfCustody(collectionDir, manifest) {
    const custody = {
      collectionId: manifest.collectionId,
      created: manifest.startTime,
      collector: {
        tool: 'Anti-Hacker Forensics Collector v2.0',
        hostname: os.hostname(),
        user: process.env.USER || 'root'
      },
      evidence: {
        files: manifest.evidenceCount,
        integrityHash: manifest.integrityHash
      },
      chain: [
        {
          timestamp: manifest.startTime,
          action: 'Collection Created',
          actor: 'Anti-Hacker Agent',
          hash: manifest.integrityHash
        }
      ]
    };
    
    const custodyPath = path.join(collectionDir, 'chain_of_custody.json');
    fs.writeFileSync(custodyPath, JSON.stringify(custody, null, 2));
  }

  /**
   * Get summary of collection
   */
  getSummary(manifest) {
    return {
      collectionId: manifest.collectionId,
      duration: manifest.duration,
      evidenceCount: manifest.evidenceCount,
      integrityHash: manifest.integrityHash,
      types: manifest.evidence.map(e => e.type)
    };
  }

  /**
   * Get stats
   */
  getStats() {
    return this.stats;
  }
}

module.exports = ForensicsCollector;
