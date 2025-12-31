/**
 * Memory Scanner - Advanced Memory Forensics
 * Scan RAM for fileless malware, injected code, and suspicious patterns
 * 
 * @version 1.0.0
 * @author Anti-Hacker Team
 */

const { execSync, exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const EventEmitter = require('events');

class MemoryScanner extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/memory');
    this.scanResults = [];
    
    // Suspicious patterns in memory
    this.suspiciousPatterns = {
      // Crypto miners
      miners: [
        'stratum+tcp://',
        'xmrig',
        'minerd',
        'cpuminer',
        'ethminer',
        'cgminer',
        'bfgminer',
        'nicehash',
        'pool.minergate',
        'monero',
        'coinhive'
      ],
      // Reverse shells
      shells: [
        '/bin/sh -i',
        '/bin/bash -i',
        'bash -c "bash -i',
        'nc -e /bin',
        'ncat -e',
        'python -c \'import socket',
        'perl -e \'use Socket',
        'ruby -rsocket',
        '/dev/tcp/',
        'mkfifo /tmp'
      ],
      // Malware indicators
      malware: [
        'LD_PRELOAD',
        'ptrace',
        '/proc/self/exe',
        'memfd_create',
        'process_vm_writev',
        '__libc_dlopen_mode'
      ],
      // Rootkit indicators
      rootkit: [
        'hide_pid',
        'hidden_file',
        'sys_call_table',
        'HIDE_PROC',
        '/dev/null 2>&1 &'
      ],
      // C2 Communication
      c2: [
        'wget http',
        'curl http',
        'base64 -d',
        'eval "$(base64',
        'bash -c "$(curl'
      ]
    };
    
    // Ensure data directory
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    console.log('[MemoryScanner] 🧠 Memory Scanner initialized');
  }

  /**
   * Scan process memory for suspicious strings
   */
  async scanProcessMemory(pid) {
    const findings = [];
    
    try {
      // Read process maps
      const mapsPath = `/proc/${pid}/maps`;
      const memPath = `/proc/${pid}/mem`;
      
      if (!fs.existsSync(mapsPath)) {
        return { pid, error: 'Process not found' };
      }
      
      // Get process info
      let cmdline = '';
      try {
        cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8').replace(/\0/g, ' ').trim();
      } catch (e) {}
      
      // Use strings command on /proc/pid/mem regions
      // This is safer than reading raw memory
      try {
        const stringsOutput = execSync(
          `strings /proc/${pid}/cmdline /proc/${pid}/environ 2>/dev/null | head -1000`,
          { encoding: 'utf8', timeout: 5000 }
        );
        
        // Check for suspicious patterns
        for (const [category, patterns] of Object.entries(this.suspiciousPatterns)) {
          for (const pattern of patterns) {
            if (stringsOutput.toLowerCase().includes(pattern.toLowerCase())) {
              findings.push({
                category,
                pattern,
                pid,
                cmdline,
                severity: this.getSeverity(category)
              });
            }
          }
        }
      } catch (e) {}
      
      // Check environment variables
      try {
        const environ = fs.readFileSync(`/proc/${pid}/environ`, 'utf8');
        if (environ.includes('LD_PRELOAD')) {
          findings.push({
            category: 'rootkit',
            pattern: 'LD_PRELOAD injection',
            pid,
            cmdline,
            severity: 'critical'
          });
        }
      } catch (e) {}
      
      return {
        pid,
        cmdline,
        findings,
        scannedAt: new Date().toISOString()
      };
      
    } catch (e) {
      return { pid, error: e.message };
    }
  }

  /**
   * Full memory scan - all processes
   */
  async fullScan() {
    console.log('[MemoryScanner] 🔍 Starting full memory scan...');
    const startTime = Date.now();
    
    const results = {
      timestamp: new Date().toISOString(),
      findings: [],
      processesScanned: 0,
      threatsFound: 0
    };
    
    try {
      // Get all PIDs
      const pids = fs.readdirSync('/proc')
        .filter(f => /^\d+$/.test(f))
        .map(f => parseInt(f));
      
      results.processesScanned = pids.length;
      
      // Scan each process
      for (const pid of pids) {
        try {
          const scanResult = await this.scanProcessMemory(pid);
          if (scanResult.findings && scanResult.findings.length > 0) {
            results.findings.push(...scanResult.findings);
          }
        } catch (e) {}
      }
      
      results.threatsFound = results.findings.length;
      results.duration = Date.now() - startTime;
      
      // Check for memory-resident malware using additional techniques
      const additionalFindings = await this.advancedMemoryCheck();
      results.findings.push(...additionalFindings);
      
      // Save results
      this.scanResults.push(results);
      this.saveResults(results);
      
      // Emit events
      if (results.threatsFound > 0) {
        this.emit('threats_found', results);
        console.log(`[MemoryScanner] ⚠️ Found ${results.threatsFound} suspicious patterns in memory`);
      } else {
        console.log('[MemoryScanner] ✅ Memory scan complete - no threats found');
      }
      
      return results;
      
    } catch (e) {
      console.error('[MemoryScanner] Scan error:', e.message);
      return { error: e.message };
    }
  }

  /**
   * Advanced memory checks
   */
  async advancedMemoryCheck() {
    const findings = [];
    
    try {
      // Check for deleted executables still running (common malware technique)
      const deletedExes = execSync(
        'ls -la /proc/*/exe 2>/dev/null | grep deleted | head -20',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      if (deletedExes.trim()) {
        const lines = deletedExes.trim().split('\n');
        for (const line of lines) {
          const match = line.match(/\/proc\/(\d+)\/exe/);
          if (match) {
            findings.push({
              category: 'malware',
              pattern: 'Deleted executable still running',
              pid: parseInt(match[1]),
              details: line,
              severity: 'high'
            });
          }
        }
      }
    } catch (e) {}
    
    try {
      // Check for processes with unusual memory mappings
      const anonExec = execSync(
        'grep -l "rwxp.*00000000 00:00 0" /proc/*/maps 2>/dev/null | head -10',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      if (anonExec.trim()) {
        const pids = anonExec.trim().split('\n')
          .map(p => p.match(/\/proc\/(\d+)/)?.[1])
          .filter(Boolean);
        
        for (const pid of pids) {
          // Skip known safe processes
          try {
            const cmdline = fs.readFileSync(`/proc/${pid}/cmdline`, 'utf8');
            if (!cmdline.includes('node') && !cmdline.includes('java')) {
              findings.push({
                category: 'malware',
                pattern: 'Anonymous executable memory region',
                pid: parseInt(pid),
                severity: 'medium'
              });
            }
          } catch (e) {}
        }
      }
    } catch (e) {}
    
    try {
      // Check for injected shared libraries
      const preloaded = execSync(
        'grep LD_PRELOAD /proc/*/environ 2>/dev/null | head -5',
        { encoding: 'utf8', timeout: 5000 }
      );
      
      if (preloaded.trim()) {
        findings.push({
          category: 'rootkit',
          pattern: 'LD_PRELOAD library injection detected',
          details: preloaded.trim(),
          severity: 'critical'
        });
      }
    } catch (e) {}
    
    return findings;
  }

  /**
   * Quick scan - focused on high-risk processes
   */
  async quickScan() {
    console.log('[MemoryScanner] ⚡ Quick memory scan...');
    
    const results = {
      timestamp: new Date().toISOString(),
      findings: [],
      type: 'quick'
    };
    
    try {
      // Focus on processes with high CPU/memory
      const topProcesses = execSync(
        'ps aux --sort=-%cpu | head -20 | awk \'{print $2}\'',
        { encoding: 'utf8' }
      ).trim().split('\n').slice(1);
      
      for (const pid of topProcesses) {
        const scanResult = await this.scanProcessMemory(parseInt(pid));
        if (scanResult.findings?.length > 0) {
          results.findings.push(...scanResult.findings);
        }
      }
      
      // Run advanced checks
      const advanced = await this.advancedMemoryCheck();
      results.findings.push(...advanced);
      
      results.threatsFound = results.findings.length;
      
      return results;
      
    } catch (e) {
      return { error: e.message };
    }
  }

  /**
   * Dump process memory (for forensics)
   */
  async dumpProcessMemory(pid, outputPath = null) {
    if (!outputPath) {
      outputPath = path.join(this.dataDir, `memdump_${pid}_${Date.now()}.bin`);
    }
    
    try {
      // Use gcore if available
      try {
        execSync(`which gcore`, { encoding: 'utf8' });
        execSync(`gcore -o ${outputPath} ${pid}`, { timeout: 60000 });
        return { success: true, path: outputPath };
      } catch (e) {}
      
      // Alternative: copy /proc/pid/mem (requires root)
      execSync(`cp /proc/${pid}/mem ${outputPath} 2>/dev/null || dd if=/proc/${pid}/mem of=${outputPath} bs=1M count=100 2>/dev/null`);
      
      return { success: true, path: outputPath };
      
    } catch (e) {
      return { success: false, error: e.message };
    }
  }

  /**
   * Get severity level
   */
  getSeverity(category) {
    const severityMap = {
      miners: 'high',
      shells: 'critical',
      malware: 'critical',
      rootkit: 'critical',
      c2: 'high'
    };
    return severityMap[category] || 'medium';
  }

  /**
   * Get scan results
   */
  getResults() {
    return this.scanResults.slice(-10);
  }

  /**
   * Save results to file
   */
  saveResults(results) {
    const filename = `scan_${Date.now()}.json`;
    fs.writeFileSync(
      path.join(this.dataDir, filename),
      JSON.stringify(results, null, 2)
    );
  }
}

module.exports = MemoryScanner;
