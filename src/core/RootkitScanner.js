/**
 * RootkitScanner.js - Advanced Rootkit & Backdoor Detection
 * ตรวจจับ hidden processes, files, kernel modules
 * 
 * Features:
 * - Hidden Process Detection
 * - Hidden File Detection  
 * - Suspicious Kernel Module Detection
 * - LD_PRELOAD Hijacking Detection
 * - Binary Integrity Check
 * - Suspicious SUID/SGID Detection
 * - Hidden Port Detection
 * - Process Injection Detection
 */

const { execSync, exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class RootkitScanner {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/rootkit');
    this.findings = [];
    this.lastScan = null;
    this.knownGoodHashes = new Map();
    this.stats = {
      totalScans: 0,
      findingsTotal: 0,
      lastScanDuration: 0,
      threatLevel: 'clean'
    };
    
    // Critical binaries to check
    this.criticalBinaries = [
      '/bin/ls', '/bin/ps', '/bin/netstat', '/bin/ss', '/bin/lsof',
      '/bin/find', '/bin/grep', '/bin/su', '/bin/sudo', '/bin/login',
      '/usr/bin/top', '/usr/bin/who', '/usr/bin/w', '/usr/bin/last',
      '/sbin/ifconfig', '/sbin/iptables', '/sbin/modprobe', '/sbin/insmod'
    ];
    
    // Known malicious kernel modules
    this.maliciousModules = [
      'hide_pid', 'adore', 'knark', 'synapsys', 'rkit', 'rial',
      'heroin', 'sebek', 'optix', 'superkit', 'override', 'modhide'
    ];
    
    // Suspicious directories
    this.suspiciousDirs = [
      '/tmp/.', '/var/tmp/.', '/dev/shm/.', '/dev/.', '/usr/share/.',
      '/.', '/root/.', '/home/*/.'
    ];
    
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    this.loadBaseline();
    console.log('[RootkitScanner] 🔍 Rootkit Scanner initialized');
  }

  /**
   * Run full rootkit scan
   */
  async runFullScan() {
    console.log('[RootkitScanner] Starting comprehensive rootkit scan...');
    const startTime = Date.now();
    this.findings = [];
    
    // Run all detection methods
    await Promise.all([
      this.detectHiddenProcesses(),
      this.detectHiddenFiles(),
      this.checkKernelModules(),
      this.checkLDPreload(),
      this.checkBinaryIntegrity(),
      this.checkSUIDFiles(),
      this.detectHiddenPorts(),
      this.checkProcAnomalies(),
      this.checkSystemCalls(),
      this.checkCronBackdoors()
    ]);
    
    const duration = Date.now() - startTime;
    this.stats.totalScans++;
    this.stats.lastScanDuration = duration;
    this.stats.findingsTotal = this.findings.length;
    this.stats.threatLevel = this.calculateThreatLevel();
    this.lastScan = new Date().toISOString();
    
    this.saveReport();
    
    console.log(`[RootkitScanner] Scan completed in ${duration}ms - ${this.findings.length} findings`);
    
    return {
      timestamp: this.lastScan,
      duration,
      findings: this.findings,
      threatLevel: this.stats.threatLevel,
      summary: this.getSummary()
    };
  }

  /**
   * Detect hidden processes (comparing /proc with ps)
   */
  async detectHiddenProcesses() {
    try {
      // Get PIDs from /proc
      const procPids = new Set();
      const procDir = fs.readdirSync('/proc').filter(f => /^\d+$/.test(f));
      procDir.forEach(pid => procPids.add(parseInt(pid)));
      
      // Get PIDs from ps
      const psPids = new Set();
      const psOutput = execSync('ps -eo pid --no-headers 2>/dev/null', { encoding: 'utf8' });
      psOutput.trim().split('\n').forEach(pid => psPids.add(parseInt(pid.trim())));
      
      // Find hidden processes (in /proc but not in ps)
      procPids.forEach(pid => {
        if (!psPids.has(pid) && pid > 1) {
          // Verify it's a real process
          try {
            const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8');
            const comm = fs.readFileSync(`/proc/${pid}/comm`, 'utf8').trim();
            
            this.addFinding({
              type: 'hidden_process',
              severity: 'critical',
              description: `Hidden process detected: PID ${pid} (${comm})`,
              details: { pid, cmdline, comm },
              recommendation: 'Investigate this process immediately - may be rootkit'
            });
          } catch (e) {
            // Process may have exited
          }
        }
      });
      
      // Also check for processes hiding from /proc
      const allPids = execSync('find /proc -maxdepth 1 -type d -name "[0-9]*" 2>/dev/null | wc -l', { encoding: 'utf8' });
      const psPidCount = parseInt(execSync('ps aux 2>/dev/null | wc -l', { encoding: 'utf8' })) - 1;
      
      if (Math.abs(parseInt(allPids) - psPidCount) > 5) {
        this.addFinding({
          type: 'process_hiding',
          severity: 'high',
          description: 'Process count mismatch - possible process hiding',
          details: { procCount: parseInt(allPids), psCount: psPidCount }
        });
      }
    } catch (err) {
      console.error('[RootkitScanner] Hidden process detection error:', err.message);
    }
  }

  /**
   * Detect hidden files (files starting with . in unusual locations)
   */
  async detectHiddenFiles() {
    try {
      // Check for hidden files/dirs in suspicious locations
      const checks = [
        { path: '/tmp', pattern: '.*' },
        { path: '/dev/shm', pattern: '.*' },
        { path: '/var/tmp', pattern: '.*' },
        { path: '/dev', pattern: '.*' },
        { path: '/', pattern: '\\.*' }
      ];
      
      for (const check of checks) {
        try {
          const output = execSync(
            `find ${check.path} -maxdepth 2 -name "${check.pattern}" -type f 2>/dev/null | head -50`,
            { encoding: 'utf8', timeout: 10000 }
          );
          
          output.trim().split('\n').filter(f => f).forEach(file => {
            // Skip known safe files
            if (file.includes('.bashrc') || file.includes('.profile') || 
                file.includes('.gitignore') || file.includes('.env')) return;
            
            // Check if it's an executable
            try {
              const stats = fs.statSync(file);
              if (stats.mode & 0o111) { // Executable
                this.addFinding({
                  type: 'hidden_executable',
                  severity: 'high',
                  description: `Hidden executable found: ${file}`,
                  details: { 
                    path: file, 
                    size: stats.size,
                    modified: stats.mtime,
                    mode: stats.mode.toString(8)
                  },
                  recommendation: 'Investigate this file - may be malware'
                });
              }
            } catch (e) {}
          });
        } catch (e) {}
      }
      
      // Check for files with unusual characters in name
      try {
        const weird = execSync(
          'find /tmp /var/tmp /dev/shm -name "*[[:space:]]*" -o -name "*[^[:print:]]*" 2>/dev/null | head -20',
          { encoding: 'utf8', timeout: 10000 }
        );
        
        weird.trim().split('\n').filter(f => f).forEach(file => {
          this.addFinding({
            type: 'suspicious_filename',
            severity: 'medium',
            description: `File with unusual characters: ${file}`,
            details: { path: file }
          });
        });
      } catch (e) {}
    } catch (err) {
      console.error('[RootkitScanner] Hidden file detection error:', err.message);
    }
  }

  /**
   * Check for suspicious kernel modules
   */
  async checkKernelModules() {
    try {
      const modules = execSync('lsmod 2>/dev/null', { encoding: 'utf8' });
      
      // Check for known malicious modules
      this.maliciousModules.forEach(mal => {
        if (modules.toLowerCase().includes(mal)) {
          this.addFinding({
            type: 'malicious_kernel_module',
            severity: 'critical',
            description: `Known malicious kernel module detected: ${mal}`,
            details: { module: mal },
            recommendation: 'This system may be compromised with a kernel rootkit'
          });
        }
      });
      
      // Check for recently loaded modules
      try {
        const dmesg = execSync('dmesg 2>/dev/null | grep -i "module" | tail -20', { encoding: 'utf8' });
        if (dmesg.includes('insmod') || dmesg.includes('modprobe')) {
          // Check if any suspicious modules were loaded
          const recent = dmesg.match(/(\w+): module/gi);
          if (recent) {
            recent.forEach(m => {
              const modName = m.replace(': module', '');
              if (this.maliciousModules.some(mal => modName.toLowerCase().includes(mal))) {
                this.addFinding({
                  type: 'suspicious_module_load',
                  severity: 'high',
                  description: `Suspicious module recently loaded: ${modName}`,
                  details: { module: modName }
                });
              }
            });
          }
        }
      } catch (e) {}
      
      // Check for unsigned modules (if supported)
      try {
        const unsigned = execSync(
          "cat /proc/modules 2>/dev/null | awk '{if($6==\"\") print $1}'",
          { encoding: 'utf8' }
        );
        
        unsigned.trim().split('\n').filter(m => m).forEach(mod => {
          // Only flag if it's not a known safe module
          if (!['nvidia', 'vmware', 'vbox'].some(safe => mod.toLowerCase().includes(safe))) {
            this.addFinding({
              type: 'unsigned_module',
              severity: 'low',
              description: `Unsigned kernel module: ${mod}`,
              details: { module: mod }
            });
          }
        });
      } catch (e) {}
    } catch (err) {
      console.error('[RootkitScanner] Kernel module check error:', err.message);
    }
  }

  /**
   * Check for LD_PRELOAD hijacking
   */
  async checkLDPreload() {
    try {
      // Check /etc/ld.so.preload
      if (fs.existsSync('/etc/ld.so.preload')) {
        const content = fs.readFileSync('/etc/ld.so.preload', 'utf8');
        if (content.trim()) {
          this.addFinding({
            type: 'ld_preload_hijack',
            severity: 'critical',
            description: 'LD_PRELOAD hijacking detected in /etc/ld.so.preload',
            details: { content: content.trim() },
            recommendation: 'Check if this is legitimate - often used by rootkits'
          });
        }
      }
      
      // Check for LD_PRELOAD in environment
      const envCheck = execSync(
        'cat /proc/*/environ 2>/dev/null | tr "\\0" "\\n" | grep -i ld_preload | head -10',
        { encoding: 'utf8' }
      );
      
      if (envCheck.trim()) {
        this.addFinding({
          type: 'ld_preload_env',
          severity: 'high',
          description: 'LD_PRELOAD found in process environment',
          details: { found: envCheck.trim().split('\n') }
        });
      }
      
      // Check /etc/ld.so.conf.d for suspicious entries
      try {
        const ldConf = execSync('cat /etc/ld.so.conf.d/* 2>/dev/null', { encoding: 'utf8' });
        const suspiciousPaths = ldConf.split('\n').filter(p => 
          p.includes('/tmp') || p.includes('/dev/shm') || p.includes('/home')
        );
        
        if (suspiciousPaths.length > 0) {
          this.addFinding({
            type: 'suspicious_ld_path',
            severity: 'high',
            description: 'Suspicious paths in LD library config',
            details: { paths: suspiciousPaths }
          });
        }
      } catch (e) {}
    } catch (err) {
      // No LD_PRELOAD found - good
    }
  }

  /**
   * Check binary integrity
   */
  async checkBinaryIntegrity() {
    for (const binary of this.criticalBinaries) {
      try {
        if (!fs.existsSync(binary)) continue;
        
        const content = fs.readFileSync(binary);
        const hash = crypto.createHash('sha256').update(content).digest('hex');
        const stats = fs.statSync(binary);
        
        // Check against baseline
        const baseline = this.knownGoodHashes.get(binary);
        if (baseline && baseline !== hash) {
          this.addFinding({
            type: 'binary_modified',
            severity: 'critical',
            description: `Critical binary modified: ${binary}`,
            details: { 
              binary, 
              expectedHash: baseline, 
              actualHash: hash,
              modified: stats.mtime
            },
            recommendation: 'Reinstall package containing this binary immediately'
          });
        }
        
        // Check for unusual size
        const expectedSizes = {
          '/bin/ls': [100000, 200000],
          '/bin/ps': [80000, 150000],
          '/bin/netstat': [100000, 200000]
        };
        
        if (expectedSizes[binary]) {
          const [min, max] = expectedSizes[binary];
          if (stats.size < min || stats.size > max) {
            this.addFinding({
              type: 'binary_size_anomaly',
              severity: 'medium',
              description: `Binary has unusual size: ${binary}`,
              details: { binary, size: stats.size, expected: expectedSizes[binary] }
            });
          }
        }
        
        // Store hash for future comparison
        if (!baseline) {
          this.knownGoodHashes.set(binary, hash);
        }
      } catch (e) {}
    }
    
    this.saveBaseline();
  }

  /**
   * Check for suspicious SUID/SGID files
   */
  async checkSUIDFiles() {
    try {
      const suidFiles = execSync(
        'find /usr /bin /sbin -perm -4000 -type f 2>/dev/null',
        { encoding: 'utf8', timeout: 30000 }
      );
      
      const knownSafe = [
        'passwd', 'sudo', 'su', 'ping', 'mount', 'umount', 'chsh', 'chfn',
        'newgrp', 'gpasswd', 'fusermount', 'pkexec'
      ];
      
      suidFiles.trim().split('\n').filter(f => f).forEach(file => {
        const basename = path.basename(file);
        
        // Check if it's in an unusual location
        if (file.includes('/tmp') || file.includes('/home') || 
            file.includes('/var') || file.includes('/dev/shm')) {
          this.addFinding({
            type: 'suspicious_suid',
            severity: 'critical',
            description: `SUID file in unusual location: ${file}`,
            details: { path: file },
            recommendation: 'This is likely malware - investigate immediately'
          });
        }
        
        // Check if it's not a known safe SUID
        if (!knownSafe.some(safe => basename.includes(safe))) {
          try {
            const stats = fs.statSync(file);
            // If recently created, flag it
            const age = Date.now() - stats.mtimeMs;
            if (age < 7 * 24 * 60 * 60 * 1000) { // Less than 7 days old
              this.addFinding({
                type: 'new_suid',
                severity: 'medium',
                description: `Recently created SUID file: ${file}`,
                details: { 
                  path: file, 
                  created: stats.mtime,
                  owner: stats.uid
                }
              });
            }
          } catch (e) {}
        }
      });
    } catch (err) {
      console.error('[RootkitScanner] SUID check error:', err.message);
    }
  }

  /**
   * Detect hidden ports
   */
  async detectHiddenPorts() {
    try {
      // Get ports from ss/netstat
      const ssPorts = new Set();
      const ssOutput = execSync('ss -tulpn 2>/dev/null', { encoding: 'utf8' });
      const portMatches = ssOutput.match(/:(\d+)/g) || [];
      portMatches.forEach(p => ssPorts.add(parseInt(p.slice(1))));
      
      // Get ports from /proc/net
      const procPorts = new Set();
      try {
        const tcp = fs.readFileSync('/proc/net/tcp', 'utf8');
        const tcp6 = fs.readFileSync('/proc/net/tcp6', 'utf8');
        
        [tcp, tcp6].forEach(content => {
          content.split('\n').slice(1).forEach(line => {
            const parts = line.trim().split(/\s+/);
            if (parts.length > 1) {
              const localPort = parseInt(parts[1].split(':')[1], 16);
              if (localPort > 0) procPorts.add(localPort);
            }
          });
        });
      } catch (e) {}
      
      // Find hidden ports (in /proc but not in ss)
      procPorts.forEach(port => {
        if (!ssPorts.has(port) && port > 1024) {
          this.addFinding({
            type: 'hidden_port',
            severity: 'high',
            description: `Hidden port detected: ${port}`,
            details: { port },
            recommendation: 'A process may be hiding its network activity'
          });
        }
      });
    } catch (err) {
      console.error('[RootkitScanner] Hidden port detection error:', err.message);
    }
  }

  /**
   * Check /proc for anomalies
   */
  async checkProcAnomalies() {
    try {
      // Check for deleted binaries still running
      const deletedBins = execSync(
        'ls -la /proc/*/exe 2>/dev/null | grep deleted | head -20',
        { encoding: 'utf8' }
      );
      
      deletedBins.trim().split('\n').filter(l => l).forEach(line => {
        const match = line.match(/\/proc\/(\d+)\/exe/);
        if (match) {
          this.addFinding({
            type: 'deleted_executable',
            severity: 'high',
            description: `Process running from deleted binary: PID ${match[1]}`,
            details: { pid: match[1], line }
          });
        }
      });
      
      // Check for processes with modified /proc/pid/maps
      // This could indicate memory injection
      try {
        const procs = fs.readdirSync('/proc').filter(f => /^\d+$/.test(f));
        for (const pid of procs.slice(0, 50)) {
          try {
            const maps = fs.readFileSync(`/proc/${pid}/maps`, 'utf8');
            // Check for anonymous executable mappings (could be injected code)
            if (maps.includes('rwxp') && maps.includes('00000000 00:00 0')) {
              const comm = fs.readFileSync(`/proc/${pid}/comm`, 'utf8').trim();
              // Skip known safe processes
              if (!['java', 'node', 'python', 'ruby'].includes(comm)) {
                this.addFinding({
                  type: 'memory_injection',
                  severity: 'medium',
                  description: `Possible memory injection in process: ${comm} (PID ${pid})`,
                  details: { pid, comm }
                });
              }
            }
          } catch (e) {}
        }
      } catch (e) {}
    } catch (err) {
      console.error('[RootkitScanner] Proc anomaly check error:', err.message);
    }
  }

  /**
   * Check for syscall hooking (basic check)
   */
  async checkSystemCalls() {
    try {
      // Check if sysctl is modified
      const sysctl = execSync('sysctl -a 2>/dev/null | grep -i "hidden\\|hook\\|hide"', { encoding: 'utf8' });
      if (sysctl.trim()) {
        this.addFinding({
          type: 'suspicious_sysctl',
          severity: 'high',
          description: 'Suspicious sysctl settings found',
          details: { settings: sysctl.trim().split('\n') }
        });
      }
    } catch (e) {
      // No suspicious sysctl - good
    }
  }

  /**
   * Check for cron backdoors
   */
  async checkCronBackdoors() {
    try {
      const cronDirs = [
        '/etc/cron.d',
        '/etc/cron.daily',
        '/etc/cron.hourly',
        '/var/spool/cron',
        '/var/spool/cron/crontabs'
      ];
      
      for (const dir of cronDirs) {
        try {
          if (!fs.existsSync(dir)) continue;
          
          const files = fs.readdirSync(dir);
          for (const file of files) {
            const filePath = path.join(dir, file);
            try {
              const content = fs.readFileSync(filePath, 'utf8');
              
              // Check for suspicious patterns
              const suspicious = [
                /curl.*\|.*sh/i,
                /wget.*\|.*sh/i,
                /nc\s+-e/i,
                /bash\s+-i/i,
                /\/dev\/tcp/i,
                /base64.*decode/i,
                /python.*import.*socket/i
              ];
              
              for (const pattern of suspicious) {
                if (pattern.test(content)) {
                  this.addFinding({
                    type: 'cron_backdoor',
                    severity: 'critical',
                    description: `Suspicious cron job detected: ${filePath}`,
                    details: { 
                      path: filePath, 
                      pattern: pattern.toString(),
                      content: content.substring(0, 500)
                    },
                    recommendation: 'Review and remove this cron job immediately'
                  });
                }
              }
            } catch (e) {}
          }
        } catch (e) {}
      }
    } catch (err) {
      console.error('[RootkitScanner] Cron check error:', err.message);
    }
  }

  /**
   * Add finding to results
   */
  addFinding(finding) {
    finding.id = crypto.randomBytes(8).toString('hex');
    finding.timestamp = new Date().toISOString();
    this.findings.push(finding);
    
    console.log(`[RootkitScanner] ⚠️ ${finding.severity.toUpperCase()}: ${finding.description}`);
  }

  /**
   * Calculate overall threat level
   */
  calculateThreatLevel() {
    const critical = this.findings.filter(f => f.severity === 'critical').length;
    const high = this.findings.filter(f => f.severity === 'high').length;
    const medium = this.findings.filter(f => f.severity === 'medium').length;
    
    if (critical > 0) return 'critical';
    if (high > 2) return 'high';
    if (high > 0 || medium > 3) return 'medium';
    if (medium > 0) return 'low';
    return 'clean';
  }

  /**
   * Get scan summary
   */
  getSummary() {
    return {
      critical: this.findings.filter(f => f.severity === 'critical').length,
      high: this.findings.filter(f => f.severity === 'high').length,
      medium: this.findings.filter(f => f.severity === 'medium').length,
      low: this.findings.filter(f => f.severity === 'low').length,
      byType: this.findings.reduce((acc, f) => {
        acc[f.type] = (acc[f.type] || 0) + 1;
        return acc;
      }, {})
    };
  }

  /**
   * Save baseline hashes
   */
  saveBaseline() {
    try {
      const baseline = Object.fromEntries(this.knownGoodHashes);
      fs.writeFileSync(
        path.join(this.dataDir, 'binary_baseline.json'),
        JSON.stringify(baseline, null, 2)
      );
    } catch (err) {
      console.error('[RootkitScanner] Error saving baseline:', err.message);
    }
  }

  /**
   * Load baseline hashes
   */
  loadBaseline() {
    try {
      const baselinePath = path.join(this.dataDir, 'binary_baseline.json');
      if (fs.existsSync(baselinePath)) {
        const baseline = JSON.parse(fs.readFileSync(baselinePath, 'utf8'));
        this.knownGoodHashes = new Map(Object.entries(baseline));
        console.log(`[RootkitScanner] Loaded ${this.knownGoodHashes.size} baseline hashes`);
      }
    } catch (err) {
      console.error('[RootkitScanner] Error loading baseline:', err.message);
    }
  }

  /**
   * Save scan report
   */
  saveReport() {
    try {
      const report = {
        timestamp: this.lastScan,
        duration: this.stats.lastScanDuration,
        threatLevel: this.stats.threatLevel,
        summary: this.getSummary(),
        findings: this.findings
      };
      
      fs.writeFileSync(
        path.join(this.dataDir, `scan_${Date.now()}.json`),
        JSON.stringify(report, null, 2)
      );
      
      // Keep only last 10 reports
      const reports = fs.readdirSync(this.dataDir)
        .filter(f => f.startsWith('scan_'))
        .sort()
        .reverse();
      
      reports.slice(10).forEach(f => {
        fs.unlinkSync(path.join(this.dataDir, f));
      });
    } catch (err) {
      console.error('[RootkitScanner] Error saving report:', err.message);
    }
  }

  /**
   * Get stats
   */
  getStats() {
    return {
      ...this.stats,
      lastScan: this.lastScan,
      baselineFiles: this.knownGoodHashes.size
    };
  }
}

module.exports = RootkitScanner;
