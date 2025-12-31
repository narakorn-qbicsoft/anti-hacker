/**
 * DeceptionEngine.js - Advanced Deception & Trap System
 * สร้าง fake targets ดักจับ attackers
 * 
 * 🎭 UNIQUE FEATURES (Enterprise ราคาแพงเท่านั้น!):
 * - Canary Files: ไฟล์ปลอมที่แจ้งเตือนเมื่อถูกเข้าถึง
 * - Fake Credentials: Passwords ปลอมที่ trigger alert
 * - Decoy Services: Services ปลอมที่ดักจับ lateral movement
 * - Breadcrumbs: ข้อมูลปลอมที่นำ attacker ไปทาง honeypot
 * - Token Injection: ใส่ tracking tokens ในข้อมูล
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { execSync, exec } = require('child_process');
const EventEmitter = require('events');

class DeceptionEngine extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/deception');
    this.canaries = new Map();
    this.tokens = new Map();
    this.alerts = [];
    this.stats = {
      canariesDeployed: 0,
      tokensGenerated: 0,
      trapsTriggered: 0,
      attackersCaught: 0
    };
    
    // Canary file templates
    this.canaryTemplates = {
      credentials: {
        filename: '.credentials.txt',
        content: this.generateFakeCredentials,
        priority: 'critical'
      },
      ssh_keys: {
        filename: 'backup_id_rsa',
        content: this.generateFakeSSHKey,
        priority: 'critical'
      },
      database_config: {
        filename: 'database.conf',
        content: this.generateFakeDBConfig,
        priority: 'high'
      },
      api_keys: {
        filename: '.env.backup',
        content: this.generateFakeEnvFile,
        priority: 'critical'
      },
      passwords: {
        filename: 'passwords.xlsx.csv',
        content: this.generateFakePasswordList,
        priority: 'critical'
      },
      bitcoin_wallet: {
        filename: 'wallet.dat.bak',
        content: this.generateFakeWallet,
        priority: 'critical'
      },
      aws_credentials: {
        filename: '.aws/credentials.bak',
        content: this.generateFakeAWSCreds,
        priority: 'critical'
      }
    };
    
    // Breadcrumb destinations
    this.breadcrumbTargets = [];
    
    // Initialize
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    this.loadState();
    console.log('[DeceptionEngine] 🎭 Deception Engine initialized');
  }

  /**
   * Deploy canary files to strategic locations
   */
  async deployCanaries(locations = null) {
    console.log('[DeceptionEngine] Deploying canary files...');
    
    // Default high-value locations
    const defaultLocations = [
      '/root',
      '/home',
      '/var/www',
      '/opt',
      '/etc',
      '/tmp',
      '/var/backups'
    ];
    
    const targetLocations = locations || defaultLocations;
    const deployed = [];
    
    for (const location of targetLocations) {
      if (!fs.existsSync(location)) continue;
      
      // Deploy appropriate canaries based on location
      for (const [type, template] of Object.entries(this.canaryTemplates)) {
        try {
          const canary = await this.createCanary(location, type, template);
          if (canary) {
            deployed.push(canary);
            this.stats.canariesDeployed++;
          }
        } catch (e) {
          // Skip if no permission
        }
      }
    }
    
    // Start monitoring deployed canaries
    this.startCanaryMonitoring();
    
    console.log(`[DeceptionEngine] Deployed ${deployed.length} canary files`);
    return deployed;
  }

  /**
   * Create a single canary file
   */
  async createCanary(location, type, template) {
    const filepath = path.join(location, template.filename);
    
    // Skip if file already exists (don't overwrite real files!)
    if (fs.existsSync(filepath)) return null;
    
    // Generate canary ID and token
    const canaryId = crypto.randomBytes(8).toString('hex');
    const token = this.generateToken(canaryId);
    
    // Generate content with embedded token
    const content = template.content.call(this, token);
    
    try {
      // Create the canary file
      fs.writeFileSync(filepath, content, { mode: 0o644 });
      
      // Get initial file stats
      const stats = fs.statSync(filepath);
      
      const canary = {
        id: canaryId,
        type,
        path: filepath,
        token,
        priority: template.priority,
        created: new Date().toISOString(),
        lastChecked: Date.now(),
        initialStats: {
          atime: stats.atimeMs,
          mtime: stats.mtimeMs,
          size: stats.size
        },
        triggered: false
      };
      
      this.canaries.set(canaryId, canary);
      this.tokens.set(token, canaryId);
      
      console.log(`[DeceptionEngine] 🪤 Deployed canary: ${filepath}`);
      return canary;
    } catch (e) {
      return null;
    }
  }

  /**
   * Generate tracking token
   */
  generateToken(canaryId) {
    const token = `AH_${crypto.randomBytes(12).toString('hex')}_${canaryId}`;
    this.stats.tokensGenerated++;
    return token;
  }

  /**
   * Generate fake credentials file
   */
  generateFakeCredentials(token) {
    return `# System Credentials Backup - DO NOT SHARE
# Last updated: ${new Date().toISOString()}
# Token: ${token}

[Production Database]
host=db.internal.company.com
port=5432
username=admin
password=Pr0d_DB_P@ss2024!
database=production

[AWS Root Account]
access_key=AKIAIOSFODNN7EXAMPLE
secret_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY

[Admin SSH]
user=sysadmin
key_passphrase=Adm1n_SSH_K3y_2024

[Backup Server]
host=backup.internal.company.com
username=backup_admin
password=B@ckup_Str0ng_P@ss!

# WARNING: These credentials have full system access
`;
  }

  /**
   * Generate fake SSH key
   */
  generateFakeSSHKey(token) {
    // Generate a fake but valid-looking RSA key format
    const fakeKey = `-----BEGIN RSA PRIVATE KEY-----
Proc-Type: 4,ENCRYPTED
DEK-Info: AES-256-CBC,${crypto.randomBytes(16).toString('hex').toUpperCase()}
Token: ${token}

${crypto.randomBytes(1200).toString('base64').match(/.{1,64}/g).join('\n')}
-----END RSA PRIVATE KEY-----
`;
    return fakeKey;
  }

  /**
   * Generate fake database config
   */
  generateFakeDBConfig(token) {
    return `# Database Configuration - Production
# Generated: ${new Date().toISOString()}
# Tracking: ${token}

[mysql]
host = db-master.internal.prod
port = 3306
user = root
password = MySQL_R00t_Pr0d_2024!
database = main_production

[postgres]
host = postgres.internal.prod
port = 5432
user = postgres
password = P0stgr3s_Adm1n_P@ss!
database = analytics_prod

[redis]
host = redis-cluster.internal.prod
port = 6379
auth = R3d1s_Cl4st3r_Auth_2024

[mongodb]
uri = mongodb://admin:M0ng0_Pr0d_P@ss!@mongo.internal.prod:27017/production
`;
  }

  /**
   * Generate fake .env file
   */
  generateFakeEnvFile(token) {
    return `# Environment Configuration Backup
# WARNING: Contains sensitive production keys
# Token: ${token}

# Database
DATABASE_URL=postgres://admin:D@t@b@s3_P@ss_2024@db.prod.internal:5432/main
REDIS_URL=redis://:R3d1s_S3cr3t_K3y@redis.prod.internal:6379

# AWS
AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
AWS_REGION=us-east-1

# Stripe
STRIPE_SECRET_KEY=sk_live_4eC39HqLyjWDarjtT1zdp7dc
STRIPE_WEBHOOK_SECRET=whsec_5kFG7hJ2K9mN0pQ1rS3tU5vW7xY9zA1bC3dE5fG7hJ

# JWT
JWT_SECRET=super_secret_jwt_key_do_not_share_2024
SESSION_SECRET=s3ss10n_s3cr3t_k3y_2024

# API Keys
OPENAI_API_KEY=sk-proj-fake${crypto.randomBytes(20).toString('hex')}
SENDGRID_API_KEY=SG.fake${crypto.randomBytes(20).toString('hex')}

# Admin
ADMIN_PASSWORD=Adm1n_D@shb0@rd_2024!
`;
  }

  /**
   * Generate fake password list
   */
  generateFakePasswordList(token) {
    const entries = [
      `# Password Export - ${new Date().toISOString()}`,
      `# Token: ${token}`,
      '',
      'Website,Username,Password,Notes',
      'admin.company.com,admin,Adm1n_P@n3l_2024!,Main admin panel',
      'aws.amazon.com,root@company.com,AWS_R00t_Acc0unt!,AWS root - CRITICAL',
      'github.com,company-admin,G1tHub_Adm1n_2024,Organization admin',
      'cloudflare.com,security@company.com,CF_Adm1n_P@ss!,DNS management',
      'stripe.com,finance@company.com,Str1p3_F1n@nc3!,Payment processing',
      'digitalocean.com,devops@company.com,D1g1t@l_0c3@n_2024,Infrastructure',
      'heroku.com,deploy@company.com,H3r0ku_D3pl0y!,App deployment',
      'mongodb.com,dba@company.com,M0ng0_DBA_2024!,Database admin',
      'redis.com,cache@company.com,R3d1s_C@ch3!,Cache management',
      '',
      '# Server Access',
      'prod-server-1,root,Pr0d_R00t_P@ss!,Production web server',
      'prod-server-2,root,Pr0d_R00t_2024!,Production API server',
      'db-master,postgres,DB_M@st3r_P@ss!,Primary database',
      'backup-server,backup,B@ckup_Srv_2024!,Backup system'
    ];
    
    return entries.join('\n');
  }

  /**
   * Generate fake wallet file
   */
  generateFakeWallet(token) {
    // Create fake wallet.dat header + token
    return Buffer.concat([
      Buffer.from(`\x00\x00\x00\x00\x01\x00\x00\x00`),
      Buffer.from(`TOKEN:${token}\n`),
      Buffer.from(`FAKE_BITCOIN_WALLET_DO_NOT_USE\n`),
      crypto.randomBytes(500)
    ]).toString('base64');
  }

  /**
   * Generate fake AWS credentials
   */
  generateFakeAWSCreds(token) {
    return `# AWS Credentials File - Backup
# Token: ${token}

[default]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
region = us-east-1

[production]
aws_access_key_id = AKIAI44QH8DHBEXAMPLE
aws_secret_access_key = je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY
region = us-west-2

[admin]
aws_access_key_id = AKIAIOSFODNN7ADMIN
aws_secret_access_key = adminSecretKey1234567890EXAMPLE
region = us-east-1
`;
  }

  /**
   * Start monitoring canary files
   */
  startCanaryMonitoring() {
    // Check canaries every 30 seconds
    if (this.monitorInterval) clearInterval(this.monitorInterval);
    
    this.monitorInterval = setInterval(() => {
      this.checkCanaries();
    }, 30000);
    
    // Also use inotify if available
    this.setupInotifyWatch();
  }

  /**
   * Setup inotify watching (Linux)
   */
  setupInotifyWatch() {
    try {
      const paths = Array.from(this.canaries.values()).map(c => c.path).join(' ');
      if (!paths) return;
      
      // Use inotifywait if available
      exec(`which inotifywait`, (err) => {
        if (err) return; // inotify-tools not installed
        
        const cmd = `inotifywait -m -e access,open,read ${paths} 2>/dev/null`;
        const watcher = exec(cmd);
        
        watcher.stdout?.on('data', (data) => {
          const lines = data.toString().split('\n');
          for (const line of lines) {
            if (line.includes('ACCESS') || line.includes('OPEN')) {
              const filepath = line.split(' ')[0];
              this.handleCanaryAccess(filepath, 'inotify');
            }
          }
        });
        
        this.inotifyWatcher = watcher;
      });
    } catch (e) {
      // Ignore
    }
  }

  /**
   * Check all canaries for access
   */
  checkCanaries() {
    for (const [id, canary] of this.canaries) {
      try {
        if (!fs.existsSync(canary.path)) {
          // Canary was deleted!
          this.handleCanaryDeleted(canary);
          continue;
        }
        
        const stats = fs.statSync(canary.path);
        
        // Check if file was accessed
        if (stats.atimeMs > canary.initialStats.atime) {
          this.handleCanaryAccess(canary.path, 'stat_check');
        }
        
        // Check if file was modified
        if (stats.mtimeMs > canary.initialStats.mtime) {
          this.handleCanaryModified(canary);
        }
        
        canary.lastChecked = Date.now();
      } catch (e) {
        // File might have been deleted
      }
    }
  }

  /**
   * Handle canary file access
   */
  handleCanaryAccess(filepath, source) {
    const canary = Array.from(this.canaries.values()).find(c => c.path === filepath);
    if (!canary || canary.triggered) return;
    
    canary.triggered = true;
    canary.triggeredAt = new Date().toISOString();
    this.stats.trapsTriggered++;
    
    // Get process info
    let accessorInfo = this.getAccessorInfo(filepath);
    
    const alert = {
      type: 'canary_accessed',
      severity: canary.priority,
      canaryId: canary.id,
      canaryType: canary.type,
      filepath: canary.path,
      token: canary.token,
      source,
      accessorInfo,
      timestamp: new Date().toISOString(),
      message: `🚨 CANARY TRIGGERED: ${canary.type} file accessed at ${canary.path}`
    };
    
    this.alerts.push(alert);
    this.emit('canary_triggered', alert);
    
    console.log(`[DeceptionEngine] 🚨 CANARY TRIGGERED: ${canary.path} (${canary.type})`);
    
    // Auto-response
    if (accessorInfo.pid && accessorInfo.user !== 'root') {
      this.emit('attacker_detected', {
        ...alert,
        recommendation: 'Consider blocking this user/process'
      });
      this.stats.attackersCaught++;
    }
    
    this.saveState();
    return alert;
  }

  /**
   * Handle canary file deleted
   */
  handleCanaryDeleted(canary) {
    const alert = {
      type: 'canary_deleted',
      severity: 'critical',
      canaryId: canary.id,
      canaryType: canary.type,
      filepath: canary.path,
      timestamp: new Date().toISOString(),
      message: `⚠️ CANARY DELETED: ${canary.type} file removed from ${canary.path}`
    };
    
    this.alerts.push(alert);
    this.emit('canary_deleted', alert);
    this.stats.trapsTriggered++;
    
    console.log(`[DeceptionEngine] ⚠️ CANARY DELETED: ${canary.path}`);
    
    // Remove from tracking
    this.canaries.delete(canary.id);
    this.saveState();
  }

  /**
   * Handle canary file modified
   */
  handleCanaryModified(canary) {
    const alert = {
      type: 'canary_modified',
      severity: 'high',
      canaryId: canary.id,
      canaryType: canary.type,
      filepath: canary.path,
      timestamp: new Date().toISOString(),
      message: `⚠️ CANARY MODIFIED: ${canary.type} file changed at ${canary.path}`
    };
    
    this.alerts.push(alert);
    this.emit('canary_modified', alert);
    
    console.log(`[DeceptionEngine] ⚠️ CANARY MODIFIED: ${canary.path}`);
  }

  /**
   * Get information about file accessor
   */
  getAccessorInfo(filepath) {
    try {
      // Try to find process accessing the file
      const lsof = execSync(`lsof "${filepath}" 2>/dev/null || true`, { encoding: 'utf8' });
      
      if (lsof.trim()) {
        const lines = lsof.trim().split('\n').slice(1);
        if (lines.length > 0) {
          const parts = lines[0].split(/\s+/);
          return {
            command: parts[0],
            pid: parts[1],
            user: parts[2],
            raw: lines[0]
          };
        }
      }
      
      // Check recent file access from audit log
      const audit = execSync(`ausearch -f "${filepath}" -ts recent 2>/dev/null | tail -5 || true`, { encoding: 'utf8' });
      if (audit.trim()) {
        return { auditLog: audit.trim() };
      }
    } catch (e) {
      // Ignore
    }
    
    return { unknown: true };
  }

  /**
   * Create honey credentials
   */
  createHoneyCredentials(service, username) {
    const token = this.generateToken(`cred_${service}`);
    const password = `Honey_${crypto.randomBytes(4).toString('hex')}_${token.slice(-8)}`;
    
    const honeyCred = {
      service,
      username,
      password,
      token,
      created: new Date().toISOString()
    };
    
    // Store for monitoring
    this.tokens.set(password, `cred_${service}_${username}`);
    
    console.log(`[DeceptionEngine] 🍯 Created honey credentials for ${service}`);
    
    return honeyCred;
  }

  /**
   * Deploy breadcrumbs pointing to honeypot
   */
  async deployBreadcrumbs(honeypotIP, honeypotPort = 22) {
    console.log('[DeceptionEngine] Deploying breadcrumbs...');
    
    const breadcrumbs = [];
    
    // Create SSH config pointing to honeypot
    const sshConfig = `# Backup SSH hosts
Host backup-server
  HostName ${honeypotIP}
  Port ${honeypotPort}
  User admin
  IdentityFile ~/.ssh/backup_key

Host db-server
  HostName ${honeypotIP}
  Port ${honeypotPort}
  User dbadmin
`;
    
    // Deploy to common locations
    const locations = ['/root/.ssh', '/home'];
    
    for (const loc of locations) {
      try {
        const configPath = path.join(loc, 'config.bak');
        if (!fs.existsSync(configPath)) {
          fs.writeFileSync(configPath, sshConfig);
          breadcrumbs.push(configPath);
        }
      } catch (e) {
        // Skip if no permission
      }
    }
    
    // Create hosts file breadcrumb
    try {
      const hostsBreadcrumb = `# Internal servers backup
${honeypotIP} internal-db.company.local
${honeypotIP} backup.company.local
${honeypotIP} admin.company.local
`;
      fs.writeFileSync('/tmp/.hosts.bak', hostsBreadcrumb);
      breadcrumbs.push('/tmp/.hosts.bak');
    } catch (e) {}
    
    this.breadcrumbTargets.push({ ip: honeypotIP, port: honeypotPort });
    
    console.log(`[DeceptionEngine] Deployed ${breadcrumbs.length} breadcrumbs`);
    return breadcrumbs;
  }

  /**
   * Check if token was used
   */
  checkToken(input) {
    for (const [token, source] of this.tokens) {
      if (input.includes(token)) {
        const alert = {
          type: 'token_detected',
          severity: 'critical',
          token,
          source,
          input: input.substring(0, 100),
          timestamp: new Date().toISOString(),
          message: `🚨 TRACKING TOKEN DETECTED: ${source}`
        };
        
        this.alerts.push(alert);
        this.emit('token_detected', alert);
        
        console.log(`[DeceptionEngine] 🚨 TOKEN DETECTED: ${source}`);
        return alert;
      }
    }
    return null;
  }

  /**
   * Get deployment status
   */
  getStatus() {
    return {
      canaries: {
        deployed: this.canaries.size,
        triggered: Array.from(this.canaries.values()).filter(c => c.triggered).length,
        list: Array.from(this.canaries.values()).map(c => ({
          id: c.id,
          type: c.type,
          path: c.path,
          triggered: c.triggered,
          triggeredAt: c.triggeredAt
        }))
      },
      tokens: {
        active: this.tokens.size
      },
      alerts: this.alerts.slice(-20),
      stats: this.stats
    };
  }

  /**
   * Clean up all canaries
   */
  cleanup() {
    console.log('[DeceptionEngine] Cleaning up canaries...');
    
    for (const [id, canary] of this.canaries) {
      try {
        if (fs.existsSync(canary.path)) {
          fs.unlinkSync(canary.path);
          console.log(`[DeceptionEngine] Removed: ${canary.path}`);
        }
      } catch (e) {
        // Ignore
      }
    }
    
    this.canaries.clear();
    this.tokens.clear();
    
    if (this.monitorInterval) clearInterval(this.monitorInterval);
    if (this.inotifyWatcher) this.inotifyWatcher.kill();
    
    this.saveState();
    console.log('[DeceptionEngine] Cleanup complete');
  }

  /**
   * Save state to disk
   */
  saveState() {
    const state = {
      canaries: Array.from(this.canaries.entries()),
      tokens: Array.from(this.tokens.entries()),
      stats: this.stats,
      breadcrumbTargets: this.breadcrumbTargets
    };
    
    fs.writeFileSync(
      path.join(this.dataDir, 'state.json'),
      JSON.stringify(state, null, 2)
    );
  }

  /**
   * Load state from disk
   */
  loadState() {
    const statePath = path.join(this.dataDir, 'state.json');
    if (fs.existsSync(statePath)) {
      try {
        const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
        this.canaries = new Map(state.canaries || []);
        this.tokens = new Map(state.tokens || []);
        this.stats = state.stats || this.stats;
        this.breadcrumbTargets = state.breadcrumbTargets || [];
        console.log(`[DeceptionEngine] Loaded ${this.canaries.size} canaries from state`);
      } catch (e) {
        console.log('[DeceptionEngine] Starting with fresh state');
      }
    }
  }
}

module.exports = DeceptionEngine;
