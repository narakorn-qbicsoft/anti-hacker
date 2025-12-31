/**
 * TelegramBot.js - Remote Control via Telegram
 * ควบคุม Security Agent ผ่าน Telegram!
 * 
 * 📱 UNIQUE FEATURES (ไม่มี Security Tool ไหนมี!):
 * - Real-time Alerts ส่งตรงถึงมือถือ
 * - Command & Control ผ่าน chat
 * - Voice/Text alerts
 * - Quick Actions (Block IP, Kill Process)
 * - Status Dashboard ในมือถือ
 * - Multi-admin support
 */

const https = require('https');
const { execSync, exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const EventEmitter = require('events');

class TelegramBot extends EventEmitter {
  constructor(config = {}) {
    super();
    this.token = config.token || process.env.TELEGRAM_BOT_TOKEN;
    this.adminChatIds = config.adminChatIds || (process.env.TELEGRAM_ADMIN_IDS || '').split(',').filter(Boolean);
    this.dataDir = path.join(__dirname, '../../data/telegram');
    
    this.commands = new Map();
    this.lastUpdateId = 0;
    this.isRunning = false;
    this.stats = {
      messagesSent: 0,
      commandsExecuted: 0,
      alertsSent: 0
    };
    
    // Initialize
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    // Register commands
    this.registerCommands();
    
    console.log('[TelegramBot] 📱 Telegram Bot initialized');
    
    if (!this.token) {
      console.log('[TelegramBot] ⚠️ No token configured. Set TELEGRAM_BOT_TOKEN');
    }
  }

  /**
   * Register all commands
   */
  registerCommands() {
    // Status commands
    this.commands.set('/start', {
      description: '🚀 Start bot & show help',
      handler: this.cmdStart.bind(this)
    });
    
    this.commands.set('/status', {
      description: '�� Show system status',
      handler: this.cmdStatus.bind(this)
    });
    
    this.commands.set('/threats', {
      description: '⚠️ Show active threats',
      handler: this.cmdThreats.bind(this)
    });
    
    this.commands.set('/scan', {
      description: '🔍 Run security scan',
      handler: this.cmdScan.bind(this)
    });
    
    // Action commands
    this.commands.set('/block', {
      description: '🚫 Block IP: /block <ip>',
      handler: this.cmdBlock.bind(this)
    });
    
    this.commands.set('/unblock', {
      description: '✅ Unblock IP: /unblock <ip>',
      handler: this.cmdUnblock.bind(this)
    });
    
    this.commands.set('/kill', {
      description: '☠️ Kill process: /kill <pid>',
      handler: this.cmdKill.bind(this)
    });
    
    this.commands.set('/banned', {
      description: '📋 List banned IPs',
      handler: this.cmdBanned.bind(this)
    });
    
    // Info commands
    this.commands.set('/logs', {
      description: '📜 Show recent logs',
      handler: this.cmdLogs.bind(this)
    });
    
    this.commands.set('/connections', {
      description: '🌐 Show network connections',
      handler: this.cmdConnections.bind(this)
    });
    
    this.commands.set('/processes', {
      description: '⚙️ Show top processes',
      handler: this.cmdProcesses.bind(this)
    });
    
    // Advanced commands
    this.commands.set('/exec', {
      description: '💻 Execute command (admin)',
      handler: this.cmdExec.bind(this)
    });
    
    this.commands.set('/predict', {
      description: '🧠 AI attack prediction',
      handler: this.cmdPredict.bind(this)
    });
    
    this.commands.set('/forensics', {
      description: '🔬 Collect forensics',
      handler: this.cmdForensics.bind(this)
    });
    
    this.commands.set('/help', {
      description: '❓ Show all commands',
      handler: this.cmdHelp.bind(this)
    });
  }

  /**
   * Start polling for updates
   */
  async start() {
    if (!this.token) {
      console.log('[TelegramBot] Cannot start without token');
      return false;
    }
    
    this.isRunning = true;
    console.log('[TelegramBot] Starting bot...');
    
    // Notify admins
    for (const chatId of this.adminChatIds) {
      await this.sendMessage(chatId, '🛡️ *Anti-Hacker Bot Online*\n\nSecurity monitoring active. Use /help for commands.', { parse_mode: 'Markdown' });
    }
    
    // Start polling
    this.poll();
    
    return true;
  }

  /**
   * Stop the bot
   */
  stop() {
    this.isRunning = false;
    console.log('[TelegramBot] Bot stopped');
  }

  /**
   * Poll for updates
   */
  async poll() {
    while (this.isRunning) {
      try {
        const updates = await this.getUpdates();
        
        for (const update of updates) {
          this.lastUpdateId = update.update_id + 1;
          await this.handleUpdate(update);
        }
        
        // Small delay between polls
        await this.sleep(1000);
      } catch (error) {
        console.error('[TelegramBot] Poll error:', error.message);
        await this.sleep(5000);
      }
    }
  }

  /**
   * Get updates from Telegram
   */
  getUpdates() {
    return new Promise((resolve, reject) => {
      const url = `https://api.telegram.org/bot${this.token}/getUpdates?offset=${this.lastUpdateId}&timeout=30`;
      
      https.get(url, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            const json = JSON.parse(data);
            resolve(json.ok ? json.result : []);
          } catch (e) {
            resolve([]);
          }
        });
      }).on('error', reject);
    });
  }

  /**
   * Handle incoming update
   */
  async handleUpdate(update) {
    if (!update.message?.text) return;
    
    const message = update.message;
    const chatId = message.chat.id.toString();
    const text = message.text;
    const isAdmin = this.adminChatIds.includes(chatId);
    
    // Log message
    console.log(`[TelegramBot] Message from ${chatId}: ${text}`);
    
    // Check if command
    if (text.startsWith('/')) {
      const [cmd, ...args] = text.split(' ');
      const command = this.commands.get(cmd.toLowerCase());
      
      if (command) {
        // Some commands require admin
        const adminOnly = ['/exec', '/kill', '/block', '/unblock', '/forensics'];
        if (adminOnly.includes(cmd) && !isAdmin) {
          await this.sendMessage(chatId, '⛔ Unauthorized. Admin access required.');
          return;
        }
        
        try {
          await command.handler(chatId, args, message);
          this.stats.commandsExecuted++;
        } catch (error) {
          await this.sendMessage(chatId, `❌ Error: ${error.message}`);
        }
      } else {
        await this.sendMessage(chatId, '❓ Unknown command. Use /help');
      }
    }
  }

  /**
   * Send message
   */
  sendMessage(chatId, text, options = {}) {
    return new Promise((resolve, reject) => {
      const data = JSON.stringify({
        chat_id: chatId,
        text: text.substring(0, 4096), // Telegram limit
        ...options
      });
      
      const req = https.request({
        hostname: 'api.telegram.org',
        path: `/bot${this.token}/sendMessage`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': Buffer.byteLength(data)
        }
      }, (res) => {
        let body = '';
        res.on('data', chunk => body += chunk);
        res.on('end', () => {
          this.stats.messagesSent++;
          resolve(JSON.parse(body));
        });
      });
      
      req.on('error', reject);
      req.write(data);
      req.end();
    });
  }

  /**
   * Send alert to all admins
   */
  async sendAlert(alert) {
    const severity = alert.severity?.toUpperCase() || 'INFO';
    const emoji = {
      CRITICAL: '🚨',
      HIGH: '⚠️',
      MEDIUM: '⚡',
      LOW: 'ℹ️',
      INFO: '📝'
    }[severity] || '📝';
    
    const message = `
${emoji} *${severity} ALERT*

*Type:* ${alert.type || 'Unknown'}
*Message:* ${alert.message || alert.description || 'No details'}
${alert.sourceIP ? `*Source IP:* \`${alert.sourceIP}\`` : ''}
${alert.process ? `*Process:* ${alert.process}` : ''}
*Time:* ${new Date().toLocaleString()}

${alert.recommendation ? `💡 *Recommendation:* ${alert.recommendation}` : ''}
`;
    
    for (const chatId of this.adminChatIds) {
      try {
        await this.sendMessage(chatId, message, { parse_mode: 'Markdown' });
      } catch (e) {
        console.error(`[TelegramBot] Failed to send alert to ${chatId}`);
      }
    }
    
    this.stats.alertsSent++;
  }

  // === COMMAND HANDLERS ===

  async cmdStart(chatId) {
    const msg = `
🛡️ *Anti-Hacker Security Bot*

Welcome to your personal security assistant!

*Quick Commands:*
/status - System status
/threats - Active threats
/scan - Run security scan

*Actions:*
/block <ip> - Block an IP
/banned - List blocked IPs

Use /help for all commands.
`;
    await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
  }

  async cmdHelp(chatId) {
    let msg = '📚 *Available Commands*\n\n';
    
    for (const [cmd, info] of this.commands) {
      msg += `${cmd} - ${info.description}\n`;
    }
    
    await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
  }

  async cmdStatus(chatId) {
    try {
      const hostname = execSync('hostname', { encoding: 'utf8' }).trim();
      const uptime = execSync('uptime -p', { encoding: 'utf8' }).trim();
      const load = execSync('cat /proc/loadavg', { encoding: 'utf8' }).split(' ').slice(0, 3).join(' ');
      const memory = execSync("free -h | grep Mem | awk '{print $3\"/\"$2}'", { encoding: 'utf8' }).trim();
      const disk = execSync("df -h / | tail -1 | awk '{print $3\"/\"$2\" (\"$5\")\"}'", { encoding: 'utf8' }).trim();
      
      // Get fail2ban stats
      let banned = 'N/A';
      try {
        const f2b = execSync('sudo fail2ban-client status sshd 2>/dev/null | grep "Currently banned"', { encoding: 'utf8' });
        banned = f2b.match(/\d+/)?.[0] || '0';
      } catch (e) {}
      
      // Get connections
      const connections = execSync('ss -tn | wc -l', { encoding: 'utf8' }).trim();
      
      const msg = `
📊 *System Status*

🖥️ *Host:* ${hostname}
⏱️ *Uptime:* ${uptime}
📈 *Load:* ${load}
💾 *Memory:* ${memory}
💿 *Disk:* ${disk}
🌐 *Connections:* ${connections}
🚫 *Banned IPs:* ${banned}

✅ Security Agent: Online
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Error: ${error.message}`);
    }
  }

  async cmdThreats(chatId) {
    try {
      // Get recent auth failures
      const authFails = execSync("grep 'Failed password' /var/log/auth.log 2>/dev/null | tail -5 || echo 'No recent failures'", { encoding: 'utf8' }).trim();
      
      // Get suspicious processes
      const procs = execSync("ps aux | grep -E 'xmrig|minerd|kworker.*[0-9]' | grep -v grep | head -3 || echo 'None detected'", { encoding: 'utf8' }).trim();
      
      const msg = `
⚠️ *Threat Summary*

*Recent Auth Failures:*
\`\`\`
${authFails.substring(0, 500)}
\`\`\`

*Suspicious Processes:*
\`\`\`
${procs.substring(0, 500)}
\`\`\`

Use /scan for full security scan.
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Error: ${error.message}`);
    }
  }

  async cmdScan(chatId) {
    await this.sendMessage(chatId, '🔍 *Starting security scan...*', { parse_mode: 'Markdown' });
    
    try {
      // Quick scan
      const results = {
        processes: 0,
        connections: 0,
        bannedIPs: 0,
        suspiciousFiles: 0,
        issues: []
      };
      
      // Check for suspicious processes
      const susProcs = execSync("ps aux | grep -E 'xmrig|minerd|nc -l|/dev/tcp' | grep -v grep | wc -l", { encoding: 'utf8' }).trim();
      results.suspiciousProcesses = parseInt(susProcs);
      if (results.suspiciousProcesses > 0) {
        results.issues.push(`⚠️ ${results.suspiciousProcesses} suspicious processes`);
      }
      
      // Check for crypto miners
      const miners = execSync("pgrep -f 'stratum|pool\\.' | wc -l", { encoding: 'utf8' }).trim();
      if (parseInt(miners) > 0) {
        results.issues.push(`🚨 Possible crypto miner detected!`);
      }
      
      // Check unusual ports
      const ports = execSync("ss -tlnp | grep -v '127.0.0.1' | wc -l", { encoding: 'utf8' }).trim();
      results.openPorts = parseInt(ports);
      
      // Check failed logins
      const fails = execSync("grep 'Failed password' /var/log/auth.log 2>/dev/null | wc -l || echo 0", { encoding: 'utf8' }).trim();
      results.failedLogins = parseInt(fails);
      if (results.failedLogins > 100) {
        results.issues.push(`⚠️ ${results.failedLogins} failed login attempts`);
      }
      
      const status = results.issues.length > 0 ? '⚠️ Issues Found' : '✅ All Clear';
      
      const msg = `
🔍 *Scan Results* ${status}

📊 *Summary:*
• Open Ports: ${results.openPorts}
• Suspicious Processes: ${results.suspiciousProcesses}
• Failed Logins (24h): ${results.failedLogins}

${results.issues.length > 0 ? '*Issues:*\n' + results.issues.join('\n') : '✅ No critical issues detected'}

_Scan completed at ${new Date().toLocaleTimeString()}_
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Scan error: ${error.message}`);
    }
  }

  async cmdBlock(chatId, args) {
    if (!args[0]) {
      await this.sendMessage(chatId, '❌ Usage: /block <ip>');
      return;
    }
    
    const ip = args[0];
    
    // Validate IP
    if (!/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ip)) {
      await this.sendMessage(chatId, '❌ Invalid IP address');
      return;
    }
    
    try {
      // Add to fail2ban
      execSync(`sudo fail2ban-client set sshd banip ${ip} 2>/dev/null || sudo iptables -A INPUT -s ${ip} -j DROP`, { encoding: 'utf8' });
      
      await this.sendMessage(chatId, `✅ *IP Blocked*\n\n\`${ip}\` has been blocked.`, { parse_mode: 'Markdown' });
      
      this.emit('action', { type: 'block_ip', ip, by: chatId });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Failed to block: ${error.message}`);
    }
  }

  async cmdUnblock(chatId, args) {
    if (!args[0]) {
      await this.sendMessage(chatId, '❌ Usage: /unblock <ip>');
      return;
    }
    
    const ip = args[0];
    
    try {
      execSync(`sudo fail2ban-client set sshd unbanip ${ip} 2>/dev/null || sudo iptables -D INPUT -s ${ip} -j DROP 2>/dev/null`, { encoding: 'utf8' });
      
      await this.sendMessage(chatId, `✅ *IP Unblocked*\n\n\`${ip}\` has been unblocked.`, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Failed to unblock: ${error.message}`);
    }
  }

  async cmdKill(chatId, args) {
    if (!args[0]) {
      await this.sendMessage(chatId, '❌ Usage: /kill <pid>');
      return;
    }
    
    const pid = args[0];
    
    if (!/^\d+$/.test(pid)) {
      await this.sendMessage(chatId, '❌ Invalid PID');
      return;
    }
    
    try {
      // Get process info first
      const procInfo = execSync(`ps -p ${pid} -o comm= 2>/dev/null || echo 'Unknown'`, { encoding: 'utf8' }).trim();
      
      execSync(`kill -9 ${pid}`, { encoding: 'utf8' });
      
      await this.sendMessage(chatId, `☠️ *Process Killed*\n\nPID: ${pid}\nName: ${procInfo}`, { parse_mode: 'Markdown' });
      
      this.emit('action', { type: 'kill_process', pid, process: procInfo, by: chatId });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Failed to kill: ${error.message}`);
    }
  }

  async cmdBanned(chatId) {
    try {
      let banned = execSync('sudo fail2ban-client status sshd 2>/dev/null | grep "Banned IP" || echo "No banned IPs"', { encoding: 'utf8' }).trim();
      
      if (banned.includes('Banned IP list:')) {
        banned = banned.split('Banned IP list:')[1].trim();
      }
      
      const msg = `
📋 *Banned IPs*

\`\`\`
${banned.substring(0, 1000) || 'No IPs currently banned'}
\`\`\`

Use /unblock <ip> to remove.
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Error: ${error.message}`);
    }
  }

  async cmdLogs(chatId, args) {
    const lines = args[0] || 10;
    
    try {
      const logs = execSync(`journalctl -n ${lines} --no-pager 2>/dev/null || tail -${lines} /var/log/syslog`, { encoding: 'utf8' });
      
      const msg = `
📜 *Recent Logs*

\`\`\`
${logs.substring(0, 3000)}
\`\`\`
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Error: ${error.message}`);
    }
  }

  async cmdConnections(chatId) {
    try {
      const connections = execSync("ss -tn | head -20", { encoding: 'utf8' });
      
      const msg = `
🌐 *Network Connections*

\`\`\`
${connections.substring(0, 3000)}
\`\`\`
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Error: ${error.message}`);
    }
  }

  async cmdProcesses(chatId) {
    try {
      const procs = execSync("ps aux --sort=-%cpu | head -15", { encoding: 'utf8' });
      
      const msg = `
⚙️ *Top Processes (by CPU)*

\`\`\`
${procs.substring(0, 3000)}
\`\`\`
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Error: ${error.message}`);
    }
  }

  async cmdExec(chatId, args) {
    if (!args.length) {
      await this.sendMessage(chatId, '❌ Usage: /exec <command>');
      return;
    }
    
    const command = args.join(' ');
    
    // Block dangerous commands
    const dangerous = ['rm -rf', 'mkfs', 'dd if=', ':(){', 'chmod 777 /', 'shutdown', 'reboot', 'init 0'];
    if (dangerous.some(d => command.includes(d))) {
      await this.sendMessage(chatId, '⛔ Dangerous command blocked');
      return;
    }
    
    await this.sendMessage(chatId, `⏳ Executing: \`${command}\``, { parse_mode: 'Markdown' });
    
    try {
      const output = execSync(command, { encoding: 'utf8', timeout: 30000 });
      
      const msg = `
💻 *Command Output*

\`\`\`
${output.substring(0, 3500) || '(no output)'}
\`\`\`
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Error: ${error.message.substring(0, 500)}`);
    }
  }

  async cmdPredict(chatId) {
    await this.sendMessage(chatId, '🧠 *Running AI prediction...*', { parse_mode: 'Markdown' });
    
    try {
      // Load predictor if available
      const AttackPredictor = require('./AttackPredictor');
      const predictor = new AttackPredictor();
      
      const result = await predictor.predict();
      
      const msg = `
🧠 *AI Attack Prediction*

*Risk Score:* ${result.riskScore}/100 ${result.riskScore >= 70 ? '🚨' : result.riskScore >= 40 ? '⚠️' : '✅'}

*Predictions:* ${result.predictions.length}
${result.predictions.slice(0, 5).map(p => `• ${p.type}: ${p.description?.substring(0, 50) || 'N/A'}`).join('\n')}

*Insights:*
${result.insights.slice(0, 3).map(i => `• ${i.message}`).join('\n')}

_Analysis completed in ${result.duration}ms_
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Prediction error: ${error.message}`);
    }
  }

  async cmdForensics(chatId) {
    await this.sendMessage(chatId, '🔬 *Collecting forensics...*', { parse_mode: 'Markdown' });
    
    try {
      const ForensicsCollector = require('./ForensicsCollector');
      const fc = new ForensicsCollector();
      
      const result = await fc.collectAll(`TG-${Date.now()}`);
      
      const msg = `
🔬 *Forensics Collection Complete*

*Collection ID:* ${result.collectionId}
*Duration:* ${result.duration}ms

Evidence collected and stored securely.
Access via API: /api/forensics/${result.collectionId}
`;
      await this.sendMessage(chatId, msg, { parse_mode: 'Markdown' });
    } catch (error) {
      await this.sendMessage(chatId, `❌ Forensics error: ${error.message}`);
    }
  }

  /**
   * Sleep helper
   */
  sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  /**
   * Configure the bot
   */
  configure(config) {
    if (config.token) this.token = config.token;
    if (config.adminChatIds) this.adminChatIds = config.adminChatIds;
    console.log('[TelegramBot] Configuration updated');
  }

  /**
   * Get stats
   */
  getStats() {
    return {
      ...this.stats,
      isRunning: this.isRunning,
      adminCount: this.adminChatIds.length,
      commandCount: this.commands.size
    };
  }
}

module.exports = TelegramBot;
