/**
 * Threat Hunting Engine
 * Proactive threat hunting and IOC scanning
 * เทียบเท่า enterprise threat hunting capabilities
 * 
 * @version 1.0.0
 * @author Anti-Hacker Team
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const EventEmitter = require('events');

class ThreatHunting extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/hunting');
    this.huntResults = [];
    
    // Known malicious hashes (IOCs)
    this.maliciousHashes = new Set([
      // Common crypto miner hashes
      '44d88612fea8a8f36de82e1278abb02f', // eicar test
      // Add more known malware hashes here
    ]);
    
    // MITRE ATT&CK techniques to hunt
    this.mitreHunts = {
      // T1059 - Command and Scripting Interpreter
      T1059: {
        name: 'Command and Scripting Interpreter',
        hunt: () => this.huntScriptingInterpreters()
      },
      // T1053 - Scheduled Task/Job
      T1053: {
        name: 'Scheduled Tasks',
        hunt: () => this.huntScheduledTasks()
      },
      // T1136 - Create Account
      T1136: {
        name: 'Account Creation',
        hunt: () => this.huntNewAccounts()
      },
      // T1070 - Indicator Removal
      T1070: {
        name: 'Log Tampering',
        hunt: () => this.huntLogTampering()
      },
      // T1027 - Obfuscated Files
      T1027: {
        name: 'Obfuscated Files',
        hunt: () => this.huntObfuscation()
      },
      // T1547 - Boot/Logon Autostart
      T1547: {
        name: 'Persistence Mechanisms',
        hunt: () => this.huntPersistence()
      }
    };
    
    // Suspicious paths to scan
    this.suspiciousPaths = [
      '/tmp',
      '/var/tmp',
      '/dev/shm',
      '/run/shm',
      '/root',
      '/home'
    ];
    
    // Ensure data directory
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    console.log('[ThreatHunting] 🎯 Threat Hunting Engine initialized');
  }

  /**
   * Run full threat hunt
   */
  async fullHunt() {
    console.log('[ThreatHunting] 🔍 Starting comprehensive threat hunt...');
    const startTime = Date.now();
    
    const results = {
      timestamp: new Date().toISOString(),
      hunts: {},
      findings: [],
      summary: {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0
      }
    };
    
    // Run all MITRE ATT&CK hunts
    for (const [technique, hunt] of Object.entries(this.mitreHunts)) {
      try {
        console.log(`[ThreatHunting] Hunting ${technique}: ${hunt.name}...`);
        const huntResult = await hunt.hunt();
        results.hunts[technique] = huntResult;
        
        if (huntResult.findings) {
          for (const finding of huntResult.findings) {
            finding.technique = technique;
            results.findings.push(finding);
            results.summary[finding.severity || 'medium']++;
          }
        }
      } catch (e) {
        results.hunts[technique] = { error: e.message };
      }
    }
    
    // Additional hunts
    const additionalHunts = await this.runAdditionalHunts();
    results.findings.push(...additionalHunts);
    
    results.duration = Date.now() - startTime;
    results.totalFindings = results.findings.length;
    
    // Save results
    this.huntResults.push(results);
    this.saveResults(results);
    
    // Emit events
    if (results.totalFindings > 0) {
      this.emit('threats_found', results);
    }
    
    console.log(`[ThreatHunting] ✅ Hunt complete: ${results.totalFindings} findings in ${results.duration}ms`);
    
    return results;
  }

  /**
   * Hunt for scripting interpreter abuse
   */
  async huntScriptingInterpreters() {
    const findings = [];
    
    try {
      // Find suspicious bash/python/perl running
      const scripts = execSync(
        'ps aux | grep -E "bash -c|python -c|perl -e|ruby -e" | grep -v grep',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      if (scripts.trim()) {
        for (const line of scripts.trim().split('\n')) {
          if (line.includes('-c') || line.includes('-e')) {
            findings.push({
              type: 'Inline Script Execution',
              details: line.substring(0, 200),
              severity: 'medium'
            });
          }
        }
      }
    } catch (e) {}
    
    // Check for encoded commands
    try {
      const encoded = execSync(
        'ps aux | grep -E "base64.*-d|eval|exec" | grep -v grep',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      if (encoded.trim()) {
        findings.push({
          type: 'Encoded Command Execution',
          details: encoded.substring(0, 300),
          severity: 'high'
        });
      }
    } catch (e) {}
    
    return { findings };
  }

  /**
   * Hunt for suspicious scheduled tasks
   */
  async huntScheduledTasks() {
    const findings = [];
    
    // Check system crontabs
    const cronPaths = [
      '/etc/crontab',
      '/etc/cron.d',
      '/var/spool/cron/crontabs'
    ];
    
    for (const cronPath of cronPaths) {
      try {
        if (fs.existsSync(cronPath)) {
          const stat = fs.statSync(cronPath);
          const ageHours = (Date.now() - stat.mtime.getTime()) / 3600000;
          
          if (ageHours < 24) { // Modified in last 24 hours
            let content = '';
            if (stat.isFile()) {
              content = fs.readFileSync(cronPath, 'utf8');
            } else {
              content = execSync(`cat ${cronPath}/* 2>/dev/null || true`, { encoding: 'utf8' });
            }
            
            // Check for suspicious entries
            if (content.includes('wget') || content.includes('curl') || 
                content.includes('/tmp/') || content.includes('base64')) {
              findings.push({
                type: 'Suspicious Cron Entry',
                path: cronPath,
                modifiedHoursAgo: Math.round(ageHours),
                severity: 'high'
              });
            }
          }
        }
      } catch (e) {}
    }
    
    // Check systemd timers
    try {
      const timers = execSync('systemctl list-timers --all 2>/dev/null | grep -v "^$"', { encoding: 'utf8' });
      // Could analyze for suspicious timers
    } catch (e) {}
    
    return { findings };
  }

  /**
   * Hunt for newly created accounts
   */
  async huntNewAccounts() {
    const findings = [];
    
    try {
      // Check passwd file modification time
      const passwdStat = fs.statSync('/etc/passwd');
      const ageHours = (Date.now() - passwdStat.mtime.getTime()) / 3600000;
      
      if (ageHours < 24) {
        findings.push({
          type: 'Password File Recently Modified',
          modifiedHoursAgo: Math.round(ageHours),
          severity: 'medium'
        });
      }
      
      // Check for users with UID 0 (besides root)
      const passwd = fs.readFileSync('/etc/passwd', 'utf8');
      const uid0Users = passwd.split('\n')
        .filter(line => line.includes(':0:') && !line.startsWith('root:'));
      
      if (uid0Users.length > 0) {
        findings.push({
          type: 'Additional Root Users',
          users: uid0Users.map(u => u.split(':')[0]),
          severity: 'critical'
        });
      }
      
      // Check for users with login shell in unusual places
      const shellUsers = passwd.split('\n')
        .filter(line => {
          const shell = line.split(':')[6];
          return shell && !shell.includes('nologin') && !shell.includes('false') &&
                 !shell.includes('/bin/bash') && !shell.includes('/bin/sh') &&
                 shell.includes('/');
        });
      
      if (shellUsers.length > 0) {
        findings.push({
          type: 'Users with Unusual Shells',
          users: shellUsers.map(u => u.split(':')[0]),
          severity: 'medium'
        });
      }
      
    } catch (e) {}
    
    return { findings };
  }

  /**
   * Hunt for log tampering
   */
  async huntLogTampering() {
    const findings = [];
    
    const logFiles = [
      '/var/log/auth.log',
      '/var/log/syslog',
      '/var/log/secure',
      '/var/log/messages'
    ];
    
    for (const logFile of logFiles) {
      try {
        if (fs.existsSync(logFile)) {
          const stat = fs.statSync(logFile);
          
          // Check if log is suspiciously small
          if (stat.size < 1000) {
            findings.push({
              type: 'Suspiciously Small Log',
              file: logFile,
              size: stat.size,
              severity: 'high'
            });
          }
          
          // Check for gaps in timestamps
          // This is simplified - real implementation would analyze timestamps
        }
      } catch (e) {}
    }
    
    // Check bash history for clearing commands
    try {
      const histClear = execSync(
        'grep -r "history -c\\|rm.*history\\|unset HISTFILE" /root /home 2>/dev/null | head -5',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      if (histClear.trim()) {
        findings.push({
          type: 'History Clearing Commands Found',
          details: histClear.trim(),
          severity: 'high'
        });
      }
    } catch (e) {}
    
    return { findings };
  }

  /**
   * Hunt for obfuscated files
   */
  async huntObfuscation() {
    const findings = [];
    
    for (const searchPath of this.suspiciousPaths) {
      try {
        // Find base64 encoded content in scripts
        const base64Files = execSync(
          `grep -rl "base64\\|eval\\|exec" ${searchPath} 2>/dev/null | head -10`,
          { encoding: 'utf8', timeout: 30000 }
        );
        
        if (base64Files.trim()) {
          for (const file of base64Files.trim().split('\n')) {
            if (file && !file.includes('node_modules')) {
              findings.push({
                type: 'Potentially Obfuscated File',
                file,
                severity: 'medium'
              });
            }
          }
        }
      } catch (e) {}
    }
    
    return { findings };
  }

  /**
   * Hunt for persistence mechanisms
   */
  async huntPersistence() {
    const findings = [];
    
    // Check SSH authorized_keys
    try {
      const authKeys = execSync(
        'find /root /home -name "authorized_keys" -mtime -7 2>/dev/null',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      if (authKeys.trim()) {
        for (const file of authKeys.trim().split('\n')) {
          findings.push({
            type: 'Recently Modified SSH Keys',
            file,
            severity: 'medium'
          });
        }
      }
    } catch (e) {}
    
    // Check rc.local
    if (fs.existsSync('/etc/rc.local')) {
      const rcLocal = fs.readFileSync('/etc/rc.local', 'utf8');
      if (rcLocal.includes('wget') || rcLocal.includes('curl') || rcLocal.includes('/tmp/')) {
        findings.push({
          type: 'Suspicious rc.local Entry',
          severity: 'high'
        });
      }
    }
    
    // Check systemd services created recently
    try {
      const newServices = execSync(
        'find /etc/systemd/system -name "*.service" -mtime -7 2>/dev/null | head -10',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      if (newServices.trim()) {
        for (const service of newServices.trim().split('\n')) {
          if (!service.includes('anti-hacker')) {
            findings.push({
              type: 'Recently Created Service',
              file: service,
              severity: 'medium'
            });
          }
        }
      }
    } catch (e) {}
    
    return { findings };
  }

  /**
   * Additional threat hunts
   */
  async runAdditionalHunts() {
    const findings = [];
    
    // Hunt for hidden files in tmp
    try {
      const hiddenTmp = execSync(
        'find /tmp /var/tmp -name ".*" -type f 2>/dev/null | head -20',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      if (hiddenTmp.trim()) {
        for (const file of hiddenTmp.trim().split('\n')) {
          findings.push({
            type: 'Hidden File in Temp',
            file,
            severity: 'medium'
          });
        }
      }
    } catch (e) {}
    
    // Hunt for SUID binaries
    try {
      const suidBins = execSync(
        'find /usr -perm -4000 -type f 2>/dev/null | head -20',
        { encoding: 'utf8', timeout: 30000 }
      );
      
      // Compare against known safe SUID binaries
      const knownSafe = ['sudo', 'passwd', 'su', 'mount', 'umount', 'ping', 'chsh'];
      
      for (const file of suidBins.trim().split('\n')) {
        const basename = path.basename(file);
        if (!knownSafe.includes(basename)) {
          // Check if recently modified
          try {
            const stat = fs.statSync(file);
            const ageDays = (Date.now() - stat.mtime.getTime()) / 86400000;
            if (ageDays < 7) {
              findings.push({
                type: 'Recently Modified SUID Binary',
                file,
                severity: 'high'
              });
            }
          } catch (e) {}
        }
      }
    } catch (e) {}
    
    return findings;
  }

  /**
   * Quick hunt - focused checks
   */
  async quickHunt() {
    console.log('[ThreatHunting] ⚡ Quick threat hunt...');
    
    const results = {
      timestamp: new Date().toISOString(),
      findings: [],
      type: 'quick'
    };
    
    // Quick checks
    const quickChecks = [
      this.huntNewAccounts(),
      this.huntPersistence(),
      this.huntLogTampering()
    ];
    
    const checkResults = await Promise.all(quickChecks);
    for (const result of checkResults) {
      if (result.findings) {
        results.findings.push(...result.findings);
      }
    }
    
    return results;
  }

  /**
   * Get hunt results
   */
  getResults() {
    return this.huntResults.slice(-10);
  }

  /**
   * Save results
   */
  saveResults(results) {
    const filename = `hunt_${Date.now()}.json`;
    fs.writeFileSync(
      path.join(this.dataDir, filename),
      JSON.stringify(results, null, 2)
    );
  }
}

module.exports = ThreatHunting;
