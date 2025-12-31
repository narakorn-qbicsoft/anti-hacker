/**
 * Anti-Hacker Remote Agent
 * Lightweight agent for remote monitoring
 * @version 5.0.0
 */

const https = require('https');
const http = require('http');
const os = require('os');
const fs = require('fs');
const { execSync, exec } = require('child_process');
const crypto = require('crypto');

// Load config
let config = {
  consoleUrl: 'http://103.253.73.34:3001',
  apiKey: '',
  heartbeatInterval: 30000,
  scanInterval: 60000
};

try {
  const configFile = fs.readFileSync('./config.json', 'utf8');
  config = { ...config, ...JSON.parse(configFile) };
} catch (e) {
  console.log('Using default config');
}

const AGENT_ID = getAgentId();

function getAgentId() {
  const idFile = './agent-id';
  if (fs.existsSync(idFile)) {
    return fs.readFileSync(idFile, 'utf8').trim();
  }
  const id = 'agent_' + crypto.randomBytes(8).toString('hex');
  fs.writeFileSync(idFile, id);
  return id;
}

function getSystemInfo() {
  const hostname = os.hostname();
  const platform = os.platform();
  const release = os.release();
  const arch = os.arch();
  const cpus = os.cpus().length;
  const totalMem = Math.round(os.totalmem() / 1024 / 1024 / 1024 * 100) / 100;
  const freeMem = Math.round(os.freemem() / 1024 / 1024 / 1024 * 100) / 100;
  const uptime = os.uptime();
  
  let ip = 'unknown';
  try {
    const nets = os.networkInterfaces();
    for (const name of Object.keys(nets)) {
      for (const net of nets[name]) {
        if (net.family === 'IPv4' && !net.internal) {
          ip = net.address;
          break;
        }
      }
    }
  } catch (e) {}

  return {
    hostname,
    ip,
    os: `${platform} ${release}`,
    arch,
    cpus,
    totalMemGB: totalMem,
    freeMemGB: freeMem,
    memUsage: Math.round((1 - freeMem/totalMem) * 100),
    uptime
  };
}

function execCommand(cmd) {
  try {
    return execSync(cmd, { encoding: 'utf8', timeout: 10000 }).trim();
  } catch (e) {
    return '';
  }
}

function scanThreats() {
  const threats = [];
  
  // Check for crypto miners
  try {
    const procs = execCommand('ps aux');
    const miners = ['xmr', 'miner', 'stratum', 'nicehash', 'cryptonight'];
    miners.forEach(m => {
      if (procs.toLowerCase().includes(m)) {
        threats.push({
          type: 'crypto_miner',
          severity: 'critical',
          details: `Possible crypto miner detected: ${m}`
        });
      }
    });
  } catch (e) {}

  // Check for reverse shells
  try {
    const connections = execCommand('ss -tupn 2>/dev/null | grep ESTAB');
    if (connections.includes('/bin/bash') || connections.includes('/bin/sh')) {
      threats.push({
        type: 'reverse_shell',
        severity: 'critical',
        details: 'Possible reverse shell connection'
      });
    }
  } catch (e) {}

  // Check for suspicious SSH
  try {
    const authLog = execCommand('tail -100 /var/log/auth.log 2>/dev/null | grep -c "Failed password"');
    const failCount = parseInt(authLog) || 0;
    if (failCount > 50) {
      threats.push({
        type: 'ssh_brute_force',
        severity: 'high',
        details: `${failCount} failed SSH attempts in last 100 log entries`
      });
    }
  } catch (e) {}

  // Check for unauthorized root users
  try {
    const rootUsers = execCommand('awk -F: \'$3 == 0 {print $1}\' /etc/passwd');
    const users = rootUsers.split('\n').filter(u => u && u !== 'root');
    if (users.length > 0) {
      threats.push({
        type: 'unauthorized_root',
        severity: 'high',
        details: `Non-root users with UID 0: ${users.join(', ')}`
      });
    }
  } catch (e) {}

  // Calculate risk score
  let riskScore = 0;
  threats.forEach(t => {
    if (t.severity === 'critical') riskScore += 30;
    else if (t.severity === 'high') riskScore += 20;
    else if (t.severity === 'medium') riskScore += 10;
    else riskScore += 5;
  });
  riskScore = Math.min(100, riskScore);

  return { threats, riskScore };
}

function apiRequest(method, path, data = null) {
  return new Promise((resolve, reject) => {
    const url = new URL(path, config.consoleUrl);
    const isHttps = url.protocol === 'https:';
    const lib = isHttps ? https : http;
    
    const options = {
      hostname: url.hostname,
      port: url.port || (isHttps ? 443 : 80),
      path: url.pathname,
      method: method,
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': config.apiKey,
        'X-Agent-ID': AGENT_ID
      }
    };

    const req = lib.request(options, (res) => {
      let body = '';
      res.on('data', chunk => body += chunk);
      res.on('end', () => {
        try {
          resolve(JSON.parse(body));
        } catch (e) {
          resolve(body);
        }
      });
    });

    req.on('error', reject);
    req.setTimeout(10000, () => {
      req.destroy();
      reject(new Error('Request timeout'));
    });

    if (data) {
      req.write(JSON.stringify(data));
    }
    req.end();
  });
}

async function register() {
  const sysInfo = getSystemInfo();
  console.log(`🔐 Registering agent: ${AGENT_ID}`);
  console.log(`📋 Hostname: ${sysInfo.hostname}`);
  console.log(`🌐 IP: ${sysInfo.ip}`);
  
  try {
    const result = await apiRequest('POST', '/api/agents/register', {
      agentId: AGENT_ID,
      ...sysInfo,
      version: '5.0.0'
    });
    console.log('✅ Registered:', result.success ? 'Success' : 'Failed');
    return result.success;
  } catch (e) {
    console.error('❌ Registration failed:', e.message);
    return false;
  }
}

async function heartbeat() {
  const sysInfo = getSystemInfo();
  const { threats, riskScore } = scanThreats();
  
  try {
    const result = await apiRequest('POST', '/api/agents/heartbeat', {
      agentId: AGENT_ID,
      metrics: sysInfo,
      threats,
      riskScore
    });
    
    // Check for pending commands
    if (result.commands && result.commands.length > 0) {
      console.log(`📨 Received ${result.commands.length} commands`);
      result.commands.forEach(cmd => executeCommand(cmd));
    }
    
    return true;
  } catch (e) {
    console.error('❌ Heartbeat failed:', e.message);
    return false;
  }
}

function executeCommand(cmd) {
  console.log(`⚡ Executing: ${cmd.command}`);
  // Implement command execution here
  // Be careful with security!
}

async function reportThreat(threat) {
  try {
    await apiRequest('POST', '/api/agents/threat', {
      agentId: AGENT_ID,
      threat
    });
    console.log('🚨 Threat reported:', threat.type);
  } catch (e) {
    console.error('Failed to report threat:', e.message);
  }
}

async function main() {
  console.log('');
  console.log('🛡️ Anti-Hacker Remote Agent v5.0.0');
  console.log('====================================');
  console.log(`🆔 Agent ID: ${AGENT_ID}`);
  console.log(`🌐 Console: ${config.consoleUrl}`);
  console.log('');

  // Register with console
  await register();

  // Start heartbeat loop
  setInterval(heartbeat, config.heartbeatInterval);
  
  // Initial heartbeat
  await heartbeat();
  
  console.log('✅ Agent running...');
  console.log(`💓 Heartbeat every ${config.heartbeatInterval/1000}s`);
}

main().catch(console.error);
