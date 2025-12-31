/**
 * AgentManager - Multi-Agent Management System
 * Manages remote agents connecting to this console
 * @version 5.0.0
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

class AgentManager {
  constructor() {
    this.agents = new Map();
    this.apiKeys = new Map();
    this.dataDir = path.join(__dirname, '../../data/agents');
    this.loadState();
  }

  loadState() {
    try {
      if (!fs.existsSync(this.dataDir)) {
        fs.mkdirSync(this.dataDir, { recursive: true });
      }
      
      const agentsFile = path.join(this.dataDir, 'agents.json');
      if (fs.existsSync(agentsFile)) {
        const data = JSON.parse(fs.readFileSync(agentsFile, 'utf8'));
        data.agents?.forEach(a => this.agents.set(a.id, a));
        data.apiKeys?.forEach(k => this.apiKeys.set(k.key, k));
      }
    } catch (e) {
      console.error('Failed to load agent state:', e.message);
    }
  }

  saveState() {
    try {
      const agentsFile = path.join(this.dataDir, 'agents.json');
      fs.writeFileSync(agentsFile, JSON.stringify({
        agents: Array.from(this.agents.values()),
        apiKeys: Array.from(this.apiKeys.values())
      }, null, 2));
    } catch (e) {
      console.error('Failed to save agent state:', e.message);
    }
  }

  // Generate API Key for new agent
  generateApiKey(agentName, metadata = {}) {
    const key = 'ah_' + crypto.randomBytes(32).toString('hex');
    const keyData = {
      key,
      agentName,
      createdAt: new Date().toISOString(),
      lastUsed: null,
      active: true,
      metadata
    };
    this.apiKeys.set(key, keyData);
    this.saveState();
    return keyData;
  }

  // Validate API Key
  validateApiKey(key) {
    const keyData = this.apiKeys.get(key);
    if (!keyData || !keyData.active) return null;
    keyData.lastUsed = new Date().toISOString();
    this.saveState();
    return keyData;
  }

  // Revoke API Key
  revokeApiKey(key) {
    const keyData = this.apiKeys.get(key);
    if (keyData) {
      keyData.active = false;
      this.saveState();
      return true;
    }
    return false;
  }

  // Register new agent
  registerAgent(agentId, data) {
    const agent = {
      id: agentId,
      hostname: data.hostname || 'unknown',
      ip: data.ip || 'unknown',
      os: data.os || 'unknown',
      version: data.version || '1.0.0',
      registeredAt: new Date().toISOString(),
      lastSeen: new Date().toISOString(),
      status: 'online',
      metrics: {},
      threats: [],
      tags: data.tags || []
    };
    this.agents.set(agentId, agent);
    this.saveState();
    return agent;
  }

  // Update agent heartbeat
  heartbeat(agentId, data = {}) {
    const agent = this.agents.get(agentId);
    if (agent) {
      agent.lastSeen = new Date().toISOString();
      agent.status = 'online';
      if (data.metrics) agent.metrics = data.metrics;
      if (data.threats) agent.threats = data.threats;
      if (data.riskScore !== undefined) agent.riskScore = data.riskScore;
      this.saveState();
      return agent;
    }
    return null;
  }

  // Report threat from agent
  reportThreat(agentId, threat) {
    const agent = this.agents.get(agentId);
    if (agent) {
      if (!agent.threats) agent.threats = [];
      agent.threats.unshift({
        ...threat,
        reportedAt: new Date().toISOString()
      });
      // Keep last 100 threats
      agent.threats = agent.threats.slice(0, 100);
      this.saveState();
      return true;
    }
    return false;
  }

  // Get agent by ID
  getAgent(agentId) {
    return this.agents.get(agentId);
  }

  // Get all agents
  getAllAgents() {
    const now = Date.now();
    const agents = Array.from(this.agents.values()).map(agent => {
      // Check if agent is offline (no heartbeat in 2 minutes)
      const lastSeen = new Date(agent.lastSeen).getTime();
      const isOffline = (now - lastSeen) > 120000;
      return {
        ...agent,
        status: isOffline ? 'offline' : 'online'
      };
    });
    return agents;
  }

  // Get dashboard summary
  getSummary() {
    const agents = this.getAllAgents();
    const online = agents.filter(a => a.status === 'online').length;
    const offline = agents.filter(a => a.status === 'offline').length;
    const totalThreats = agents.reduce((sum, a) => sum + (a.threats?.length || 0), 0);
    const criticalAgents = agents.filter(a => a.riskScore > 70).length;

    return {
      totalAgents: agents.length,
      online,
      offline,
      totalThreats,
      criticalAgents,
      agents: agents.map(a => ({
        id: a.id,
        hostname: a.hostname,
        ip: a.ip,
        status: a.status,
        riskScore: a.riskScore || 0,
        threatCount: a.threats?.length || 0,
        lastSeen: a.lastSeen
      }))
    };
  }

  // Remove agent
  removeAgent(agentId) {
    const deleted = this.agents.delete(agentId);
    if (deleted) this.saveState();
    return deleted;
  }

  // Send command to agent (queue for agent to pick up)
  sendCommand(agentId, command) {
    const agent = this.agents.get(agentId);
    if (agent) {
      if (!agent.pendingCommands) agent.pendingCommands = [];
      agent.pendingCommands.push({
        id: crypto.randomBytes(8).toString('hex'),
        command,
        createdAt: new Date().toISOString(),
        status: 'pending'
      });
      this.saveState();
      return true;
    }
    return false;
  }

  // Get pending commands for agent
  getPendingCommands(agentId) {
    const agent = this.agents.get(agentId);
    if (agent && agent.pendingCommands) {
      const commands = agent.pendingCommands.filter(c => c.status === 'pending');
      // Mark as sent
      commands.forEach(c => c.status = 'sent');
      this.saveState();
      return commands;
    }
    return [];
  }

  // Get all API keys
  getAllApiKeys() {
    return Array.from(this.apiKeys.values()).map(k => ({
      ...k,
      key: k.key.substring(0, 10) + '...' // Mask key for security
    }));
  }
}

module.exports = AgentManager;
