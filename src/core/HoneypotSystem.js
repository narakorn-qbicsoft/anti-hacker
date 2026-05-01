/**
 * HoneypotSystem.js - Advanced Honeypot & Decoy System
 * ดักจับ Hacker ด้วย Fake Services
 * 
 * Features:
 * - Fake SSH Server (Port 2222)
 * - Fake MySQL Server (Port 3307)
 * - Fake HTTP Admin Panel (Port 8080)
 * - Fake Redis Server (Port 6380)
 * - Credential Capture
 * - Attack Pattern Recording
 * - Automatic IP Blocking
 */

const net = require('net');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const EventEmitter = require('events');

class HoneypotSystem extends EventEmitter {
  constructor(options = {}) {
    super();
    this.dataDir = path.join(__dirname, '../../data/honeypot');
    this.config = {
      enabled: true,
      autoBlock: true,
      blockThreshold: 3, // Block after 3 attempts
      services: {
        ssh: { enabled: true, port: 2222 },
        mysql: { enabled: true, port: 3307 },
        http: { enabled: true, port: 8888 },
        redis: { enabled: true, port: 6380 },
        ftp: { enabled: true, port: 2121 },
        telnet: { enabled: true, port: 2323 }
      },
      ...options
    };
    
    this.servers = new Map();
    this.captures = [];
    this.attackers = new Map(); // IP -> attempt count
    this.blockedIPs = new Set();
    this.whitelistedIPs = new Set(['127.0.0.1', '192.168.2.38']);
    this.stats = {
      totalConnections: 0,
      uniqueAttackers: 0,
      credentialsCaptured: 0,
      ipsBlocked: 0,
      byService: {}
    };
    
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    this.loadState();
    console.log('[Honeypot] 🍯 Honeypot System initialized');
  }

  /**
   * Start all honeypot services
   */
  start() {
    if (this.config.services.ssh.enabled) this.startFakeSSH();
    if (this.config.services.mysql.enabled) this.startFakeMySQL();
    if (this.config.services.http.enabled) this.startFakeHTTP();
    if (this.config.services.redis.enabled) this.startFakeRedis();
    if (this.config.services.ftp.enabled) this.startFakeFTP();
    if (this.config.services.telnet.enabled) this.startFakeTelnet();
    
    console.log('[Honeypot] 🍯 All honeypot services started');
    return this;
  }

  /**
   * Fake SSH Server - Captures login attempts
   */
  startFakeSSH() {
    const port = this.config.services.ssh.port;
    const server = net.createServer((socket) => {
      const remoteIP = socket.remoteAddress?.replace('::ffff:', '') || 'unknown';
      this.recordConnection(remoteIP, 'ssh', port);
      
      // Send SSH banner
      socket.write('SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n');
      
      let buffer = '';
      socket.on('data', (data) => {
        buffer += data.toString();
        
        // Capture any credentials sent
        if (buffer.includes('\n')) {
          const lines = buffer.split('\n');
          lines.forEach(line => {
            if (line.trim()) {
              this.captureCredential(remoteIP, 'ssh', line.trim());
            }
          });
          buffer = '';
        }
        
        // Send fake auth failure after delay
        setTimeout(() => {
          socket.write('Permission denied, please try again.\r\n');
        }, 1000 + Math.random() * 2000);
      });
      
      socket.on('error', () => {});
      
      // Disconnect after 30 seconds
      setTimeout(() => {
        socket.end('Too many authentication failures\r\n');
      }, 30000);
    });
    
    server.listen(port, () => {
      console.log(`[Honeypot] 🔐 Fake SSH listening on port ${port}`);
    });
    server.on('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        console.log(`[Honeypot] ⚠️ Port ${port} in use, skipping SSH honeypot`);
      }
    });
    
    this.servers.set('ssh', server);
    this.stats.byService.ssh = { connections: 0, credentials: 0 };
  }

  /**
   * Fake MySQL Server - Captures database attack attempts
   */
  startFakeMySQL() {
    const port = this.config.services.mysql.port;
    const server = net.createServer((socket) => {
      const remoteIP = socket.remoteAddress?.replace('::ffff:', '') || 'unknown';
      this.recordConnection(remoteIP, 'mysql', port);
      
      // MySQL greeting packet (simplified)
      const greeting = Buffer.from([
        0x4a, 0x00, 0x00, 0x00, // Length + sequence
        0x0a, // Protocol version
        ...Buffer.from('5.7.42-log\0'), // Version string
        0x01, 0x00, 0x00, 0x00, // Thread ID
        ...Buffer.from('abcd1234\0'), // Auth plugin data
        0xff, 0xf7, // Capabilities
        0x21, // Charset
        0x02, 0x00, // Status
        0x0f, 0x80, // Capability flags
        0x15, // Auth data length
        ...Buffer.alloc(10), // Reserved
        ...Buffer.from('efgh5678ijkl\0'), // Auth plugin data pt2
        ...Buffer.from('mysql_native_password\0')
      ]);
      
      socket.write(greeting);
      
      socket.on('data', (data) => {
        const payload = data.toString('utf8', 4);
        this.captureCredential(remoteIP, 'mysql', payload);
        
        // Send error response
        const errPacket = Buffer.from([
          0x17, 0x00, 0x00, 0x02,
          0xff,
          0x15, 0x04, // Error code 1045
          0x23, 0x32, 0x38, 0x30, 0x30, 0x30, // #28000
          ...Buffer.from('Access denied')
        ]);
        socket.write(errPacket);
        
        setTimeout(() => socket.end(), 1000);
      });
      
      socket.on('error', () => {});
    });
    
    server.listen(port, () => {
      console.log(`[Honeypot] 🗄️ Fake MySQL listening on port ${port}`);
    });
    server.on('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        console.log(`[Honeypot] ⚠️ Port ${port} in use, skipping MySQL honeypot`);
      }
    });
    
    this.servers.set('mysql', server);
    this.stats.byService.mysql = { connections: 0, credentials: 0 };
  }

  /**
   * Fake HTTP Admin Panel - Captures web attacks
   */
  startFakeHTTP() {
    const port = this.config.services.http.port;
    const http = require('http');
    
    const server = http.createServer((req, res) => {
      const remoteIP = req.socket.remoteAddress?.replace('::ffff:', '') || 'unknown';
      this.recordConnection(remoteIP, 'http', port);
      
      // Capture request details
      let body = '';
      req.on('data', chunk => body += chunk);
      req.on('end', () => {
        this.captureCredential(remoteIP, 'http', {
          method: req.method,
          url: req.url,
          headers: req.headers,
          body: body,
          userAgent: req.headers['user-agent']
        });
        
        // Serve fake login page
        if (req.url === '/' || req.url === '/login' || req.url === '/admin') {
          res.writeHead(200, { 'Content-Type': 'text/html' });
          res.end(this.getFakeLoginPage());
        } else if (req.method === 'POST') {
          // Fake authentication
          res.writeHead(302, { 'Location': '/login?error=invalid' });
          res.end();
        } else {
          res.writeHead(404);
          res.end('Not Found');
        }
      });
    });
    
    server.listen(port, () => {
      console.log(`[Honeypot] 🌐 Fake HTTP Admin Panel on port ${port}`);
    });
    server.on('error', (err) => {
      if (err.code === 'EADDRINUSE') {
        console.log(`[Honeypot] ⚠️ Port ${port} in use, skipping HTTP honeypot`);
      }
    });
    
    this.servers.set('http', server);
    this.stats.byService.http = { connections: 0, credentials: 0 };
  }

  /**
   * Fake Redis Server
   */
  startFakeRedis() {
    const port = this.config.services.redis.port;
    const server = net.createServer((socket) => {
      const remoteIP = socket.remoteAddress?.replace('::ffff:', '') || 'unknown';
      this.recordConnection(remoteIP, 'redis', port);
      
      socket.on('data', (data) => {
        const cmd = data.toString().trim();
        this.captureCredential(remoteIP, 'redis', cmd);
        
        // Fake Redis responses
        if (cmd.toLowerCase().includes('info')) {
          socket.write('$-1\r\n');
        } else if (cmd.toLowerCase().includes('auth')) {
          socket.write('-ERR invalid password\r\n');
        } else if (cmd.toLowerCase().includes('config')) {
          socket.write('-ERR unknown command\r\n');
        } else {
          socket.write('-NOAUTH Authentication required.\r\n');
        }
      });
      
      socket.on('error', () => {});
    });
    
    server.listen(port, () => {
      console.log(`[Honeypot] 📦 Fake Redis listening on port ${port}`);
    });
    server.on('error', () => {});
    
    this.servers.set('redis', server);
    this.stats.byService.redis = { connections: 0, credentials: 0 };
  }

  /**
   * Fake FTP Server
   */
  startFakeFTP() {
    const port = this.config.services.ftp.port;
    const server = net.createServer((socket) => {
      const remoteIP = socket.remoteAddress?.replace('::ffff:', '') || 'unknown';
      this.recordConnection(remoteIP, 'ftp', port);
      
      socket.write('220 Welcome to FTP Server\r\n');
      
      socket.on('data', (data) => {
        const cmd = data.toString().trim();
        this.captureCredential(remoteIP, 'ftp', cmd);
        
        if (cmd.startsWith('USER')) {
          socket.write('331 Password required\r\n');
        } else if (cmd.startsWith('PASS')) {
          socket.write('530 Login incorrect.\r\n');
        } else if (cmd.startsWith('QUIT')) {
          socket.write('221 Goodbye.\r\n');
          socket.end();
        } else {
          socket.write('530 Please login with USER and PASS.\r\n');
        }
      });
      
      socket.on('error', () => {});
    });
    
    server.listen(port, () => {
      console.log(`[Honeypot] 📁 Fake FTP listening on port ${port}`);
    });
    server.on('error', () => {});
    
    this.servers.set('ftp', server);
    this.stats.byService.ftp = { connections: 0, credentials: 0 };
  }

  /**
   * Fake Telnet Server
   */
  startFakeTelnet() {
    const port = this.config.services.telnet.port;
    const server = net.createServer((socket) => {
      const remoteIP = socket.remoteAddress?.replace('::ffff:', '') || 'unknown';
      this.recordConnection(remoteIP, 'telnet', port);
      
      socket.write('\r\nUbuntu 22.04 LTS\r\n');
      socket.write('login: ');
      
      let stage = 'username';
      let username = '';
      
      socket.on('data', (data) => {
        const input = data.toString().trim();
        
        if (stage === 'username') {
          username = input;
          socket.write('\r\nPassword: ');
          stage = 'password';
        } else if (stage === 'password') {
          this.captureCredential(remoteIP, 'telnet', { username, password: input });
          socket.write('\r\nLogin incorrect\r\n');
          socket.write('login: ');
          stage = 'username';
        }
      });
      
      socket.on('error', () => {});
    });
    
    server.listen(port, () => {
      console.log(`[Honeypot] 💻 Fake Telnet listening on port ${port}`);
    });
    server.on('error', () => {});
    
    this.servers.set('telnet', server);
    this.stats.byService.telnet = { connections: 0, credentials: 0 };
  }

  /**
   * Record connection attempt
   */
  recordConnection(ip, service, port) {
    this.stats.totalConnections++;
    this.stats.byService[service] = this.stats.byService[service] || { connections: 0, credentials: 0 };
    this.stats.byService[service].connections++;
    
    // Track attacker
    const count = (this.attackers.get(ip) || 0) + 1;
    this.attackers.set(ip, count);
    
    if (!this.attackers.has(ip + '_first')) {
      this.stats.uniqueAttackers++;
    }
    
    // Auto-block after threshold
    if (this.config.autoBlock && count >= this.config.blockThreshold && !this.blockedIPs.has(ip)) {
      this.blockIP(ip);
    }
    
    const capture = {
      id: crypto.randomBytes(8).toString('hex'),
      timestamp: new Date().toISOString(),
      ip,
      service,
      port,
      type: 'connection'
    };
    
    this.captures.push(capture);
    this.emit('connection', capture);
    
    console.log(`[Honeypot] 🚨 ${service.toUpperCase()} connection from ${ip}`);
  }

  /**
   * Capture credentials/payloads
   */
  captureCredential(ip, service, data) {
    this.stats.credentialsCaptured++;
    this.stats.byService[service] = this.stats.byService[service] || { connections: 0, credentials: 0 };
    this.stats.byService[service].credentials++;
    
    const capture = {
      id: crypto.randomBytes(8).toString('hex'),
      timestamp: new Date().toISOString(),
      ip,
      service,
      type: 'credential',
      data: typeof data === 'object' ? data : { raw: data }
    };
    
    this.captures.push(capture);
    this.emit('credential', capture);
    this.saveState();
    
    console.log(`[Honeypot] 🔑 Credential captured from ${ip} on ${service}`);
  }

  /**
   * Block attacker IP using iptables
   */
  async blockIP(ip) {
    if (this.blockedIPs.has(ip)) return;
    if (this.whitelistedIPs.has(ip)) { console.log(`[Honeypot] ⚪ IP ${ip} is whitelisted, skipping block`); return; }
    
    try {
      const { execSync } = require('child_process');
      execSync(`iptables -A INPUT -s ${ip} -j DROP 2>/dev/null || true`);
      this.blockedIPs.add(ip);
      this.stats.ipsBlocked++;
      
      this.emit('blocked', { ip, timestamp: new Date().toISOString() });
      console.log(`[Honeypot] 🚫 Blocked attacker IP: ${ip}`);
    } catch (err) {
      console.error(`[Honeypot] Failed to block IP ${ip}:`, err.message);
    }
  }

  /**
   * Get fake login page HTML
   */
  getFakeLoginPage() {
    return `<!DOCTYPE html>
<html>
<head>
  <title>Admin Panel - Login</title>
  <style>
    body { font-family: Arial; background: #1a1a2e; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
    .login-box { background: #16213e; padding: 40px; border-radius: 10px; box-shadow: 0 0 20px rgba(0,0,0,0.5); }
    h2 { color: #e94560; text-align: center; margin-bottom: 30px; }
    input { width: 100%; padding: 12px; margin: 10px 0; border: none; border-radius: 5px; background: #0f3460; color: white; box-sizing: border-box; }
    button { width: 100%; padding: 12px; background: #e94560; color: white; border: none; border-radius: 5px; cursor: pointer; margin-top: 20px; }
    button:hover { background: #ff6b6b; }
    .error { color: #ff6b6b; text-align: center; margin-top: 15px; }
  </style>
</head>
<body>
  <div class="login-box">
    <h2>🔒 Admin Panel</h2>
    <form method="POST" action="/login">
      <input type="text" name="username" placeholder="Username" required>
      <input type="password" name="password" placeholder="Password" required>
      <button type="submit">Login</button>
    </form>
    ${new URL('http://x?' + (require('url').parse('').query || '')).searchParams.get('error') ? '<p class="error">Invalid credentials</p>' : ''}
  </div>
</body>
</html>`;
  }

  /**
   * Get all captures
   */
  getCaptures(limit = 100) {
    return this.captures.slice(-limit).reverse();
  }

  /**
   * Get attacker summary
   */
  getAttackerSummary() {
    const summary = [];
    this.attackers.forEach((count, ip) => {
      if (!ip.includes('_first')) {
        summary.push({
          ip,
          attempts: count,
          blocked: this.blockedIPs.has(ip),
          firstSeen: this.captures.find(c => c.ip === ip)?.timestamp
        });
      }
    });
    return summary.sort((a, b) => b.attempts - a.attempts);
  }

  /**
   * Get stats
   */
  getStats() {
    return {
      ...this.stats,
      activeServices: Array.from(this.servers.keys()),
      recentCaptures: this.captures.slice(-10).reverse()
    };
  }

  /**
   * Save state to disk
   */
  saveState() {
    try {
      const state = {
        captures: this.captures.slice(-1000), // Keep last 1000
        stats: this.stats,
        blockedIPs: Array.from(this.blockedIPs),
        lastSave: new Date().toISOString()
      };
      fs.writeFileSync(
        path.join(this.dataDir, 'honeypot_state.json'),
        JSON.stringify(state, null, 2)
      );
    } catch (err) {
      console.error('[Honeypot] Error saving state:', err.message);
    }
  }

  /**
   * Load state from disk
   */
  loadState() {
    try {
      const statePath = path.join(this.dataDir, 'honeypot_state.json');
      if (fs.existsSync(statePath)) {
        const state = JSON.parse(fs.readFileSync(statePath, 'utf8'));
        this.captures = state.captures || [];
        this.stats = { ...this.stats, ...state.stats };
        (state.blockedIPs || []).forEach(ip => this.blockedIPs.add(ip));
        console.log(`[Honeypot] Loaded ${this.captures.length} captures from state`);
      }
    } catch (err) {
      console.error('[Honeypot] Error loading state:', err.message);
    }
  }

  /**
   * Stop all honeypot services
   */
  stop() {
    this.servers.forEach((server, name) => {
      server.close();
      console.log(`[Honeypot] Stopped ${name} service`);
    });
    this.saveState();
    console.log('[Honeypot] 🍯 All honeypot services stopped');
  }
}

module.exports = HoneypotSystem;
