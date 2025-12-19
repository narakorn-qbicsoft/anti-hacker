/**
 * MultiServerManager.js - Multi-Server Security Management
 * Enterprise centralized monitoring for multiple servers with agent system
 */

const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');
const crypto = require('crypto');
const EventEmitter = require('events');

class MultiServerManager extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/servers');
    
    // Create directory FIRST before any file operations
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    this.servers = new Map();
    this.agentKey = this.generateAgentKey();
    this.stats = {
      totalServers: 0,
      onlineServers: 0,
      offlineServers: 0,
      totalThreats: 0,
      totalAlerts: 0,
      lastSync: null
    };
    
    this.loadServers();
    console.log('[MultiServer] Multi-Server Manager initialized');
  }

  generateAgentKey() {
    const keyFile = path.join(this.dataDir, 'agent_key.txt');
    if (fs.existsSync(keyFile)) {
      return fs.readFileSync(keyFile, 'utf8').trim();
    }
    const key = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(keyFile, key);
    return key;
  }

  loadServers() {
    try {
      const serversFile = path.join(this.dataDir, 'servers.json');
      if (fs.existsSync(serversFile)) {
        const data = JSON.parse(fs.readFileSync(serversFile, 'utf8'));
        data.forEach(server => this.servers.set(server.id, server));
        console.log('[MultiServer] Loaded ' + this.servers.size + ' servers');
      }
    } catch (error) {
      console.error('[MultiServer] Failed to load servers:', error.message);
    }
    this.updateStats();
  }

  saveServers() {
    try {
      const data = Array.from(this.servers.values());
      fs.writeFileSync(
        path.join(this.dataDir, 'servers.json'),
        JSON.stringify(data, null, 2)
      );
    } catch (error) {
      console.error('[MultiServer] Failed to save servers:', error.message);
    }
  }

  addServer(config) {
    const id = 'SRV-' + Date.now().toString(36).toUpperCase();
    const server = {
      id,
      name: config.name || 'Server ' + id,
      host: config.host,
      port: config.port || 3001,
      agentPort: config.agentPort || 3002,
      protocol: config.protocol || 'http',
      description: config.description || '',
      tags: config.tags || [],
      location: config.location || 'Unknown',
      environment: config.environment || 'production',
      status: 'unknown',
      lastSeen: null,
      addedAt: new Date(),
      metrics: {
        cpu: null, memory: null, disk: null,
        threats: 0, alerts: 0, securityScore: null
      },
      config: {
        alertThreshold: config.alertThreshold || 'medium',
        autoResponse: config.autoResponse !== false,
        syncInterval: config.syncInterval || 60000
      }
    };
    
    this.servers.set(id, server);
    this.saveServers();
    this.updateStats();
    this.emit('server:added', server);
    console.log('[MultiServer] Added server: ' + server.name + ' (' + server.host + ')');
    return server;
  }

  removeServer(serverId) {
    const server = this.servers.get(serverId);
    if (server) {
      this.servers.delete(serverId);
      this.saveServers();
      this.updateStats();
      this.emit('server:removed', server);
      return true;
    }
    return false;
  }

  updateServer(serverId, updates) {
    const server = this.servers.get(serverId);
    if (server) {
      Object.assign(server, updates, { updatedAt: new Date() });
      this.servers.set(serverId, server);
      this.saveServers();
      return server;
    }
    return null;
  }

  getServer(serverId) {
    return this.servers.get(serverId);
  }

  getAllServers(filter = {}) {
    let servers = Array.from(this.servers.values());
    
    if (filter.status) servers = servers.filter(s => s.status === filter.status);
    if (filter.environment) servers = servers.filter(s => s.environment === filter.environment);
    if (filter.tag) servers = servers.filter(s => s.tags.includes(filter.tag));
    if (filter.location) servers = servers.filter(s => s.location === filter.location);
    
    return servers;
  }

  async checkServerHealth(serverId) {
    const server = this.servers.get(serverId);
    if (!server) return null;
    
    try {
      const startTime = Date.now();
      const response = await this.makeRequest(server, '/api/health');
      const latency = Date.now() - startTime;
      
      server.status = 'online';
      server.lastSeen = new Date();
      server.latency = latency;
      
      if (response) {
        server.metrics = {
          ...server.metrics,
          ...response.metrics,
          lastCheck: new Date()
        };
      }
      
      this.servers.set(serverId, server);
      this.saveServers();
      this.emit('server:online', server);
      return { status: 'online', latency, metrics: server.metrics };
      
    } catch (error) {
      server.status = 'offline';
      server.lastError = error.message;
      server.lastErrorAt = new Date();
      this.servers.set(serverId, server);
      this.saveServers();
      this.emit('server:offline', server);
      return { status: 'offline', error: error.message };
    }
  }

  async checkAllServersHealth() {
    const results = [];
    for (const [id, server] of this.servers) {
      const health = await this.checkServerHealth(id);
      results.push({ id, name: server.name, ...health });
    }
    this.updateStats();
    this.stats.lastSync = new Date();
    return results;
  }

  async getServerStatus(serverId) {
    const server = this.servers.get(serverId);
    if (!server) return null;
    
    try {
      const [status, threats, score] = await Promise.all([
        this.makeRequest(server, '/api/status'),
        this.makeRequest(server, '/api/threats?limit=10'),
        this.makeRequest(server, '/api/score')
      ]);
      
      server.status = 'online';
      server.lastSeen = new Date();
      server.metrics = {
        ...server.metrics,
        threats: status?.threatCount || 0,
        riskScore: status?.riskScore || 0,
        securityScore: score?.overall?.score || null,
        lastCheck: new Date()
      };
      
      this.servers.set(serverId, server);
      return { server, status, threats: threats?.threats || [], score };
      
    } catch (error) {
      server.status = 'offline';
      return { server, error: error.message };
    }
  }

  async executeCommand(serverId, command, params = {}) {
    const server = this.servers.get(serverId);
    if (!server) throw new Error('Server not found');
    
    const validCommands = ['scan', 'block-ip', 'unblock-ip', 'restart-service', 'collect-logs'];
    if (!validCommands.includes(command)) {
      throw new Error('Invalid command: ' + command);
    }
    
    const endpoint = '/api/agent/command';
    const response = await this.makeRequest(server, endpoint, {
      method: 'POST',
      body: JSON.stringify({ command, params, agentKey: this.agentKey })
    });
    
    this.emit('command:executed', { serverId, command, params, response });
    return response;
  }

  async broadcastCommand(command, params = {}, filter = {}) {
    const servers = this.getAllServers(filter).filter(s => s.status === 'online');
    const results = [];
    
    for (const server of servers) {
      try {
        const response = await this.executeCommand(server.id, command, params);
        results.push({ serverId: server.id, name: server.name, success: true, response });
      } catch (error) {
        results.push({ serverId: server.id, name: server.name, success: false, error: error.message });
      }
    }
    
    return results;
  }

  async getAggregatedThreats(options = {}) {
    const { limit = 50, severity = null, timeRange = '24h' } = options;
    const threats = [];
    
    for (const [id, server] of this.servers) {
      if (server.status !== 'online') continue;
      
      try {
        const params = new URLSearchParams({ limit: String(limit) });
        if (severity) params.append('severity', severity);
        
        const response = await this.makeRequest(server, '/api/threats?' + params.toString());
        if (response?.threats) {
          response.threats.forEach(threat => {
            threats.push({
              ...threat,
              serverId: id,
              serverName: server.name,
              serverHost: server.host
            });
          });
        }
      } catch (error) {
        // Skip offline servers
      }
    }
    
    threats.sort((a, b) => new Date(b.timestamp || b.detectedAt) - new Date(a.timestamp || a.detectedAt));
    return threats.slice(0, limit);
  }

  async getAggregatedAlerts(options = {}) {
    const { limit = 50, severity = null } = options;
    const alerts = [];
    
    for (const [id, server] of this.servers) {
      if (server.status !== 'online') continue;
      
      try {
        const response = await this.makeRequest(server, '/api/siem/alerts?limit=' + limit);
        if (response?.alerts) {
          response.alerts.forEach(alert => {
            alerts.push({
              ...alert,
              serverId: id,
              serverName: server.name,
              serverHost: server.host
            });
          });
        }
      } catch (error) {
        // Skip offline servers
      }
    }
    
    if (severity) {
      return alerts.filter(a => a.severity === severity).slice(0, limit);
    }
    
    alerts.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    return alerts.slice(0, limit);
  }

  async getGlobalDashboard() {
    const servers = this.getAllServers();
    let totalThreats = 0, totalAlerts = 0, totalCritical = 0;
    const serverSummaries = [];
    
    for (const server of servers) {
      const summary = {
        id: server.id,
        name: server.name,
        host: server.host,
        status: server.status,
        environment: server.environment,
        location: server.location,
        metrics: server.metrics,
        lastSeen: server.lastSeen
      };
      
      if (server.metrics) {
        totalThreats += server.metrics.threats || 0;
        totalAlerts += server.metrics.alerts || 0;
        if (server.metrics.securityScore && server.metrics.securityScore < 50) {
          totalCritical++;
        }
      }
      
      serverSummaries.push(summary);
    }
    
    return {
      summary: {
        totalServers: servers.length,
        onlineServers: servers.filter(s => s.status === 'online').length,
        offlineServers: servers.filter(s => s.status === 'offline').length,
        unknownServers: servers.filter(s => s.status === 'unknown').length,
        totalThreats,
        totalAlerts,
        criticalServers: totalCritical,
        lastSync: this.stats.lastSync
      },
      servers: serverSummaries,
      byEnvironment: this.groupBy(servers, 'environment'),
      byLocation: this.groupBy(servers, 'location'),
      byStatus: this.groupBy(servers, 'status')
    };
  }

  groupBy(array, key) {
    return array.reduce((result, item) => {
      const group = item[key] || 'unknown';
      if (!result[group]) result[group] = [];
      result[group].push(item);
      return result;
    }, {});
  }

  async makeRequest(server, endpoint, options = {}) {
    return new Promise((resolve, reject) => {
      const url = server.protocol + '://' + server.host + ':' + server.port + endpoint;
      const lib = server.protocol === 'https' ? https : http;
      
      const reqOptions = {
        method: options.method || 'GET',
        timeout: 10000,
        headers: {
          'Content-Type': 'application/json',
          'X-Agent-Key': this.agentKey,
          ...options.headers
        }
      };
      
      const req = lib.request(url, reqOptions, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            resolve(JSON.parse(data));
          } catch {
            resolve(data);
          }
        });
      });
      
      req.on('error', reject);
      req.on('timeout', () => {
        req.destroy();
        reject(new Error('Request timeout'));
      });
      
      if (options.body) req.write(options.body);
      req.end();
    });
  }

  updateStats() {
    const servers = Array.from(this.servers.values());
    this.stats.totalServers = servers.length;
    this.stats.onlineServers = servers.filter(s => s.status === 'online').length;
    this.stats.offlineServers = servers.filter(s => s.status === 'offline').length;
    this.stats.totalThreats = servers.reduce((sum, s) => sum + (s.metrics?.threats || 0), 0);
    this.stats.totalAlerts = servers.reduce((sum, s) => sum + (s.metrics?.alerts || 0), 0);
  }

  getStats() {
    this.updateStats();
    return this.stats;
  }

  getAgentInstallScript(serverId) {
    const server = this.servers.get(serverId);
    const masterHost = 'http://210.1.58.138:3001';
    
    return `#!/bin/bash
# ThreatShield Agent Installation Script
# Server: ${server ? server.name : 'New Server'}

set -e

echo "🛡️ Installing ThreatShield Agent..."

# Create directories
sudo mkdir -p /opt/threatshield-agent
sudo mkdir -p /var/log/threatshield

# Download agent
curl -fsSL ${masterHost}/api/agent/download -o /tmp/agent.tar.gz
tar -xzf /tmp/agent.tar.gz -C /opt/threatshield-agent

# Configure agent
cat > /opt/threatshield-agent/config.json << EOF
{
  "masterServer": "${masterHost}",
  "agentKey": "${this.agentKey}",
  "serverId": "${serverId || 'auto'}",
  "reportInterval": 60000,
  "enableAutoResponse": true
}
EOF

# Create systemd service
cat > /etc/systemd/system/threatshield-agent.service << EOF
[Unit]
Description=ThreatShield Security Agent
After=network.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/threatshield-agent
ExecStart=/usr/bin/node /opt/threatshield-agent/agent.js
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

# Start agent
sudo systemctl daemon-reload
sudo systemctl enable threatshield-agent
sudo systemctl start threatshield-agent

echo "✅ ThreatShield Agent installed successfully!"
echo "📡 Reporting to: ${masterHost}"
`;
  }

  startHealthCheck(intervalMs = 60000) {
    if (this.healthCheckInterval) clearInterval(this.healthCheckInterval);
    
    this.healthCheckInterval = setInterval(async () => {
      await this.checkAllServersHealth();
    }, intervalMs);
    
    console.log('[MultiServer] Health check started (interval: ' + intervalMs + 'ms)');
  }

  stopHealthCheck() {
    if (this.healthCheckInterval) {
      clearInterval(this.healthCheckInterval);
      this.healthCheckInterval = null;
    }
  }

  // Add current server as localhost
  addLocalServer() {
    return this.addServer({
      name: 'Primary Server (Local)',
      host: 'localhost',
      port: 3001,
      description: 'Primary ThreatShield server',
      location: 'Local',
      environment: 'production',
      tags: ['primary', 'master']
    });
  }
}

module.exports = MultiServerManager;
