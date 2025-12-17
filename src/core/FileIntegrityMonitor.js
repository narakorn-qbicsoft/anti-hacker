// File Integrity Monitor (FIM) - SHA256 Hash-based monitoring
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

class FileIntegrityMonitor {
  constructor() {
    this.baselinePath = '/home/tom/anti-hacker/data/fim_baseline.json';
    this.baseline = {};
    this.alerts = [];
    this.lastCheck = null;
    
    // Critical system files to monitor
    this.criticalPaths = [
      '/etc/passwd',
      '/etc/shadow',
      '/etc/group',
      '/etc/sudoers',
      '/etc/ssh/sshd_config',
      '/etc/crontab',
      '/etc/hosts',
      '/etc/resolv.conf',
      '/root/.bashrc',
      '/root/.ssh/authorized_keys',
      '/etc/systemd/system',
      '/etc/init.d'
    ];
    
    // Ensure data directory exists
    const dataDir = path.dirname(this.baselinePath);
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    
    // Load existing baseline
    this.loadBaseline();
    
    console.log('[FIM] File Integrity Monitor started');
  }
  
  loadBaseline() {
    try {
      if (fs.existsSync(this.baselinePath)) {
        const data = fs.readFileSync(this.baselinePath, 'utf8');
        const saved = JSON.parse(data);
        this.baseline = saved.baseline || {};
        this.alerts = saved.alerts || [];
        console.log(`[FIM] Loaded baseline with ${Object.keys(this.baseline).length} files`);
      }
    } catch (err) {
      console.error('[FIM] Error loading baseline:', err.message);
    }
  }
  
  saveBaseline() {
    try {
      const data = {
        baseline: this.baseline,
        alerts: this.alerts,
        lastUpdated: new Date().toISOString()
      };
      fs.writeFileSync(this.baselinePath, JSON.stringify(data, null, 2));
    } catch (err) {
      console.error('[FIM] Error saving baseline:', err.message);
    }
  }
  
  calculateHash(filePath) {
    try {
      if (!fs.existsSync(filePath)) return null;
      
      const stat = fs.statSync(filePath);
      if (stat.isDirectory()) return 'directory';
      
      const content = fs.readFileSync(filePath);
      return crypto.createHash('sha256').update(content).digest('hex');
    } catch (err) {
      return null;
    }
  }
  
  async createBaseline() {
    console.log('[FIM] Creating baseline...');
    const newBaseline = {};
    
    for (const filePath of this.criticalPaths) {
      try {
        if (fs.existsSync(filePath)) {
          const stat = fs.statSync(filePath);
          
          if (stat.isDirectory()) {
            // For directories, hash all files inside
            const files = this.getFilesRecursive(filePath, 2);
            for (const file of files) {
              const hash = this.calculateHash(file);
              if (hash) newBaseline[file] = hash;
            }
          } else {
            const hash = this.calculateHash(filePath);
            if (hash) newBaseline[filePath] = hash;
          }
        }
      } catch (err) {
        console.error(`[FIM] Error processing ${filePath}:`, err.message);
      }
    }
    
    this.baseline = newBaseline;
    this.alerts = [];
    this.saveBaseline();
    
    console.log(`[FIM] Baseline created with ${Object.keys(newBaseline).length} files`);
    return { success: true, fileCount: Object.keys(newBaseline).length };
  }
  
  getFilesRecursive(dir, depth = 2) {
    const files = [];
    if (depth <= 0) return files;
    
    try {
      const entries = fs.readdirSync(dir);
      for (const entry of entries.slice(0, 50)) { // Limit files per dir
        const fullPath = path.join(dir, entry);
        try {
          const stat = fs.statSync(fullPath);
          if (stat.isDirectory()) {
            files.push(...this.getFilesRecursive(fullPath, depth - 1));
          } else {
            files.push(fullPath);
          }
        } catch (err) {
          // Skip files we can't read
        }
      }
    } catch (err) {
      // Skip directories we can't read
    }
    
    return files;
  }
  
  async checkIntegrity() {
    if (Object.keys(this.baseline).length === 0) {
      return { success: false, message: 'No baseline exists. Create one first.' };
    }
    
    console.log('[FIM] Checking file integrity...');
    const changes = [];
    const checked = new Set();
    
    // Check existing baseline files
    for (const [filePath, expectedHash] of Object.entries(this.baseline)) {
      checked.add(filePath);
      const currentHash = this.calculateHash(filePath);
      
      if (currentHash === null) {
        // File was deleted
        changes.push({
          path: filePath,
          type: 'deleted',
          detectedAt: new Date().toISOString(),
          acknowledged: false
        });
      } else if (currentHash !== expectedHash && currentHash !== 'directory') {
        // File was modified
        changes.push({
          path: filePath,
          type: 'modified',
          oldHash: expectedHash,
          newHash: currentHash,
          detectedAt: new Date().toISOString(),
          acknowledged: false
        });
      }
    }
    
    // Check for new files in critical directories
    for (const critPath of this.criticalPaths) {
      try {
        if (fs.existsSync(critPath) && fs.statSync(critPath).isDirectory()) {
          const files = this.getFilesRecursive(critPath, 2);
          for (const file of files) {
            if (!checked.has(file) && !this.baseline[file]) {
              changes.push({
                path: file,
                type: 'added',
                hash: this.calculateHash(file),
                detectedAt: new Date().toISOString(),
                acknowledged: false
              });
            }
          }
        }
      } catch (err) {
        // Skip
      }
    }
    
    // Add new alerts
    for (const change of changes) {
      if (!this.alerts.find(a => a.path === change.path && a.type === change.type)) {
        this.alerts.push(change);
      }
    }
    
    this.lastCheck = new Date().toISOString();
    this.saveBaseline();
    
    console.log(`[FIM] Check complete: ${changes.length} changes detected`);
    return { success: true, changes, totalFiles: Object.keys(this.baseline).length };
  }
  
  getAlerts() {
    return this.alerts;
  }
  
  getStatus() {
    return {
      baseline: this.baseline,
      alertCount: this.alerts.filter(a => !a.acknowledged).length,
      lastCheck: this.lastCheck,
      monitoredFiles: Object.keys(this.baseline).length
    };
  }
  
  acknowledgeChange(filePath, updateBaseline = false) {
    const alert = this.alerts.find(a => a.path === filePath);
    if (alert) {
      alert.acknowledged = true;
      
      if (updateBaseline) {
        const newHash = this.calculateHash(filePath);
        if (newHash) {
          this.baseline[filePath] = newHash;
        } else {
          delete this.baseline[filePath];
        }
      }
      
      this.saveBaseline();
      return { success: true };
    }
    return { success: false, message: 'Alert not found' };
  }
  
  addPath(filePath) {
    try {
      if (fs.existsSync(filePath)) {
        const hash = this.calculateHash(filePath);
        if (hash) {
          this.baseline[filePath] = hash;
          this.saveBaseline();
          return { success: true };
        }
      }
      return { success: false, message: 'File not found or not readable' };
    } catch (err) {
      return { success: false, message: err.message };
    }
  }
}

module.exports = FileIntegrityMonitor;
