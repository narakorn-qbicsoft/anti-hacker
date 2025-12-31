/**
 * Agent Manager - Handles remote agent connections
 * Part of Anti-Hacker Console
 */

const WebSocket = require('ws');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

class AgentManager {
  constructor(server) {
    this.agents = new Map();
    this.apiKeys = new Map();
    this.scanHistory = new Map();
    this.dataDir = path.join(__dirname, '../../data/agents');
    
    // Ensure data directory exists
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    // Load existing API keys
    this.loadApiKeys();
    
    // Setup WebSocket server
    this.wss = new WebSocket.Server({ server, path: '/agent' });
    this.setupWebSocket();
    
    console.log('🔌 Agent Manager initialized');
  }

  loadApiKeys() {
    const keysFile = path.join(this.dataDir, 'api_keys.json');
    try {
      if (fs.existsSync(keysFile)) {
        const data = JSON.parse(fs.readFileSync(keysFile, 'utf8'));
        for (const [key, value] of Object.entries(data)) {
          this.apiKeys.set(key, value);
        }
      }
    } catch (e) {
      console.error('Error loading API keys:', e.message);
    }
  }

  saveApiKeys() {
    const keysFile = path.join(this.dataDir, 'api_keys.json');
    const data = Object.fromEntries(this.apiKeys);
    fs.writeFileSync(keysFile, JSON.stringify(data, null, 2));
  }

  generateApiKey(name, permissions = ['read', 'write']) {
    const key = 'ahk_' + crypto.randomBytes(32).toString('hex');
    const keyData = {
      name,
      permissions,
      createdAt: new Date().toISOString(),
      lastUsed: null
    };
    this.apiKeys.set(key, keyData);
    this.saveApiKeys();
    return { key, ...keyData };
  }

  revokeApiKey(key) {
    if (this.apiKeys.has(key)) {
      this.apiKeys.delete(key);
      this.saveApiKeys();
      return true;
    }
    return false;
  }

  validateApiKey(key) {
    if (!key) return false;
    const keyData = this.apiKeys.get(key);
    if (keyData) {
      keyData.lastUsed = new Date().toISOString();
      this.saveApiKeys();
      return true;
    }
    // Allow connection without key for development
    return true; // Change to false in production
  }

  setupWebSocket() {
    this.wss.on('connection', (ws, req) => {
      const url = new URL(req.url, 'http://localhost');
      const agentId = url.searchParams.get('id');
      const apiKey = url.searchParams.get('key');

      console.log(`🔌 Agent connecting: ${agentId}`);

      // Validate API key
      if (!this.validateApiKey(apiKey)) {
        ws.send(JSON.stringify({ type: 'error', message: 'Invalid API key' }));
        ws.close();
        return;
      }

      ws.agentId = agentId;
      ws.isAlive = true;

      ws.on('pong', () => {
        ws.isAlive = true;
      });

      ws.on('message', (data) => {
        try {
          const msg = JSON.parse(data);
          this.handleAgentMessage(ws, msg);
        } catch (e) {
          console.error('Error parsing agent message:', e.message);
        }
      });

      ws.on('close', () => {
        if (ws.agentId && this.agents.has(ws.agentId)) {
          const agent = this.agents.get(ws.agentId);
          agent.status = 'offline';
          agent.lastSeen = new Date().toISOString();
          this.saveAgentData(ws.agentId, agent);
          console.log(`❌ Agent disconnected: ${ws.agentId}`);
        }
      });
    });

    // Heartbeat
    setInterval(() => {
      this.wss.clients.forEach((ws) => {
        if (!ws.isAlive) {
          return ws.terminate();
        }
        ws.isAlive = false;
        ws.ping();
      });
    }, 30000);
  }

  handleAgentMessage(ws, msg) {
    switch (msg.type) {
      case 'register':
        this.registerAgent(ws, msg);
        break;
      case 'scan_result':
        this.handleScanResult(ws, msg.data);
        break;
      case 'action_result':
        this.handleActionResult(ws, msg);
        break;
      case 'disconnect':
        this.handleDisconnect(ws, msg);
        break;
      default:
        console.log('Unknown agent message type:', msg.type);
    }
  }

  registerAgent(ws, data) {
    const agent = {
      id: data.agentId,
      hostname: data.hostname,
      os: data.os,
      ip: data.ip,
      version: data.version,
      features: data.features,
      status: 'online',
      registeredAt: new Date().toISOString(),
      lastSeen: new Date().toISOString()
    };

    this.agents.set(data.agentId, agent);
    this.saveAgentData(data.agentId, agent);

    console.log(`✅ Agent registered: ${data.hostname} (${data.agentId})`);

    ws.send(JSON.stringify({ type: 'registered', agentId: data.agentId }));
  }

  handleScanResult(ws, data) {
    const agentId = data.agentId;
    
    // Update agent last seen
    if (this.agents.has(agentId)) {
      const agent = this.agents.get(agentId);
      agent.lastSeen = new Date().toISOString();
      agent.lastScan = data;
      this.agents.set(agentId, agent);
    }

    // Store scan history
    if (!this.scanHistory.has(agentId)) {
      this.scanHistory.set(agentId, []);
    }
    const history = this.scanHistory.get(agentId);
    history.push(data);
    if (history.length > 100) history.shift(); // Keep last 100 scans

    // Check for threats and alert
    if (data.threats && data.threats.length > 0) {
      console.log(`🚨 ${data.hostname}: ${data.threats.length} threats detected!`);
      // TODO: Send notifications
    }

    this.saveAgentData(agentId, this.agents.get(agentId));
  }

  handleActionResult(ws, msg) {
    console.log(`📋 Action result from ${ws.agentId}:`, msg.action, msg.success ? '✅' : '❌');
  }

  handleDisconnect(ws, msg) {
    if (this.agents.has(msg.agentId)) {
      const agent = this.agents.get(msg.agentId);
      agent.status = 'offline';
      agent.lastSeen = new Date().toISOString();
      this.saveAgentData(msg.agentId, agent);
    }
  }

  saveAgentData(agentId, data) {
    const file = path.join(this.dataDir, `${agentId}.json`);
    fs.writeFileSync(file, JSON.stringify(data, null, 2));
  }

  loadAgentData(agentId) {
    const file = path.join(this.dataDir, `${agentId}.json`);
    try {
      if (fs.existsSync(file)) {
        return JSON.parse(fs.readFileSync(file, 'utf8'));
      }
    } catch (e) {
      console.error('Error loading agent data:', e.message);
    }
    return null;
  }

  // ========== API Methods ==========
  
  getAgents() {
    const agents = [];
    
    // Load from memory (online agents)
    for (const [id, agent] of this.agents) {
      agents.push(agent);
    }

    // Load from files (offline agents)
    try {
      const files = fs.readdirSync(this.dataDir).filter(f => f.endsWith('.json') && f !== 'api_keys.json');
      for (const file of files) {
        const agentId = file.replace('.json', '');
        if (!this.agents.has(agentId)) {
          const data = this.loadAgentData(agentId);
          if (data) {
            data.status = 'offline';
            agents.push(data);
          }
        }
      }
    } catch (e) {
      // Directory might not exist
    }

    return agents;
  }

  getAgent(agentId) {
    if (this.agents.has(agentId)) {
      return this.agents.get(agentId);
    }
    return this.loadAgentData(agentId);
  }

  getAgentScans(agentId, limit = 10) {
    const history = this.scanHistory.get(agentId) || [];
    return history.slice(-limit);
  }

  sendToAgent(agentId, message) {
    for (const client of this.wss.clients) {
      if (client.agentId === agentId && client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify(message));
        return true;
      }
    }
    return false;
  }

  broadcastToAgents(message) {
    let sent = 0;
    for (const client of this.wss.clients) {
      if (client.readyState === WebSocket.OPEN) {
        client.send(JSON.stringify(message));
        sent++;
      }
    }
    return sent;
  }

  triggerScan(agentId) {
    return this.sendToAgent(agentId, { type: 'scan' });
  }

  isolateAgent(agentId) {
    return this.sendToAgent(agentId, { type: 'isolate' });
  }

  restoreAgent(agentId) {
    return this.sendToAgent(agentId, { type: 'restore' });
  }

  killProcess(agentId, pid) {
    return this.sendToAgent(agentId, { type: 'kill', pid });
  }

  getStats() {
    const agents = this.getAgents();
    const online = agents.filter(a => a.status === 'online').length;
    const offline = agents.filter(a => a.status === 'offline').length;
    
    let totalThreats = 0;
    let criticalThreats = 0;
    
    for (const agent of agents) {
      if (agent.lastScan?.threats) {
        totalThreats += agent.lastScan.threats.length;
        criticalThreats += agent.lastScan.threats.filter(t => t.severity === 'critical').length;
      }
    }

    return {
      totalAgents: agents.length,
      online,
      offline,
      totalThreats,
      criticalThreats,
      apiKeys: this.apiKeys.size
    };
  }
}

module.exports = AgentManager;
