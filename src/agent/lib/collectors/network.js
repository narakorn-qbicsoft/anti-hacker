/**
 * Network Monitor
 * Real-time network connection monitoring
 */

const { run } = require('./run');

// Known mining pools and C2 servers
const THREAT_IPS = {
  miningPools: [
    'pool.minexmr.com',
    'xmr.pool.minergate.com', 
    'monerohash.com',
    'xmrpool.eu',
    'supportxmr.com',
  ],
  suspiciousPorts: [3333, 4444, 5555, 7777, 8888, 9999, 14433, 14444, 45700, 31337],
  commonMalwarePorts: [4444, 5555, 6666, 31337, 12345, 1337],
};

function parseNetstat(output) {
  const connections = [];
  const lines = output.split('\n').filter(Boolean);
  
  for (const line of lines) {
    // Parse: Proto Local Address Foreign Address State PID/Program
    const parts = line.trim().split(/\s+/);
    if (parts.length < 6) continue;
    
    const [proto, , , local, foreign, state] = parts;
    const pidProgram = parts.slice(6).join(' ');
    
    // Parse addresses
    const localParts = local.split(':');
    const foreignParts = foreign.split(':');
    
    connections.push({
      proto,
      localIP: localParts.slice(0, -1).join(':'),
      localPort: parseInt(localParts.slice(-1)[0], 10),
      remoteIP: foreignParts.slice(0, -1).join(':'),
      remotePort: parseInt(foreignParts.slice(-1)[0], 10),
      state,
      pid: pidProgram.split('/')[0],
      program: pidProgram.split('/')[1] || '',
    });
  }
  
  return connections;
}

function parseListeningPorts(output) {
  const ports = [];
  const lines = output.split('\n').filter(Boolean);
  
  for (const line of lines) {
    const parts = line.trim().split(/\s+/);
    if (parts.length < 6) continue;
    
    const [proto, , , local] = parts;
    const pidProgram = parts.slice(6).join(' ');
    
    const localParts = local.split(':');
    const port = parseInt(localParts.slice(-1)[0], 10);
    
    if (port) {
      ports.push({
        proto,
        port,
        address: localParts.slice(0, -1).join(':'),
        pid: pidProgram.split('/')[0],
        program: pidProgram.split('/')[1] || '',
      });
    }
  }
  
  return ports;
}

async function collectNetworkSignals() {
  const alerts = [];

  // Get established connections
  const connOutput = run('netstat -tnp 2>/dev/null | grep ESTABLISHED');
  const connections = parseNetstat(connOutput);

  // Get listening ports
  const listenOutput = run('netstat -tlnp 2>/dev/null | grep LISTEN');
  const listening = parseListeningPorts(listenOutput);

  // Analyze connections for threats
  const suspiciousConnections = [];
  const miningConnections = [];
  const blockedIPs = new Set();

  for (const conn of connections) {
    // Check for mining pool connections
    if (THREAT_IPS.suspiciousPorts.includes(conn.remotePort)) {
      miningConnections.push(conn);
      blockedIPs.add(conn.remoteIP);
      
      alerts.push({
        type: 'MINING_CONNECTION',
        severity: 'critical',
        message: `🚨 พบ connection ไปยัง mining pool! ${conn.remoteIP}:${conn.remotePort}`,
        details: conn,
      });
    }

    // Check for reverse shell indicators
    if (THREAT_IPS.commonMalwarePorts.includes(conn.remotePort)) {
      suspiciousConnections.push(conn);
      
      alerts.push({
        type: 'SUSPICIOUS_CONNECTION',
        severity: 'high',
        message: `⚠️ พบ connection น่าสงสัย: ${conn.remoteIP}:${conn.remotePort}`,
        details: conn,
      });
    }

    // Check for unusual outbound from system processes
    if (conn.program && /^(sh|bash|dash|nc|ncat|netcat)$/.test(conn.program)) {
      alerts.push({
        type: 'SHELL_CONNECTION',
        severity: 'critical',
        message: `🚨 พบ shell connection! อาจเป็น reverse shell: ${conn.program} → ${conn.remoteIP}`,
        details: conn,
      });
    }
  }

  // Check listening ports
  const suspiciousListening = [];
  for (const port of listening) {
    // Check for unexpected ports
    if (THREAT_IPS.suspiciousPorts.includes(port.port)) {
      suspiciousListening.push(port);
      
      alerts.push({
        type: 'SUSPICIOUS_PORT',
        severity: 'high',
        message: `⚠️ พบ port น่าสงสัยเปิดอยู่: ${port.port} (${port.program})`,
        details: port,
      });
    }

    // Check for processes listening that shouldn't be
    if (port.address === '0.0.0.0' && !port.program) {
      alerts.push({
        type: 'UNKNOWN_LISTENER',
        severity: 'medium',
        message: `🔍 พบ process ไม่ทราบชื่อ listening บน port ${port.port}`,
        details: port,
      });
    }
  }

  // Get connection count by remote IP (detect scanning)
  const ipCounts = {};
  for (const conn of connections) {
    ipCounts[conn.remoteIP] = (ipCounts[conn.remoteIP] || 0) + 1;
  }

  // Alert on IPs with many connections
  for (const [ip, count] of Object.entries(ipCounts)) {
    if (count > 20) {
      alerts.push({
        type: 'MANY_CONNECTIONS',
        severity: 'medium',
        message: `🔍 IP ${ip} มี ${count} connections (อาจเป็นการ scan)`,
        details: { ip, count },
      });
    }
  }

  return {
    connections: connections.slice(0, 50),
    listening,
    suspiciousConnections,
    miningConnections,
    blockedIPs: [...blockedIPs],
    stats: {
      totalConnections: connections.length,
      listeningPorts: listening.length,
      suspiciousCount: suspiciousConnections.length + miningConnections.length,
    },
    alerts,
  };
}

module.exports = { collectNetworkSignals };
