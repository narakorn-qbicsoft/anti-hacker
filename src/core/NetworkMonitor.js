/**
 * NetworkMonitor.js - Advanced Network Monitoring
 */
const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

class NetworkMonitor {
  constructor() {
    this.connections = new Map();
    this.history = { bandwidth: [], connections: [] };
    this.stats = { activeConnections: 0, uniqueIPs: 0, bandwidthIn: '0.00', bandwidthOut: '0.00' };
    this.interfaces = ['eth0'];
    this.alerts = [];
    
    this.detectInterfaces();
    this.startMonitoring();
    console.log('[NetworkMonitor] Network monitoring started');
  }
  
  detectInterfaces() {
    try {
      const output = execSync("ip -o link show | awk -F': ' '{print $2}' | grep -v lo", { encoding: 'utf8', timeout: 5000 });
      this.interfaces = output.trim().split('\n').filter(i => i);
    } catch {}
  }
  
  startMonitoring() {
    setInterval(() => this.updateConnections(), 5000);
    setInterval(() => this.updateBandwidth(), 2000);
    this.updateConnections();
    this.updateBandwidth();
  }
  
  updateConnections() {
    try {
      const output = execSync("ss -tunapH 2>/dev/null | head -500 || netstat -tunapn 2>/dev/null | tail -n +3 | head -500", { encoding: 'utf8', timeout: 10000 });
      const newConnections = new Map();
      const ipConnections = new Map();
      
      output.split('\n').filter(l => l.trim()).forEach(line => {
        const parts = line.trim().split(/\s+/);
        if (parts.length < 5) return;
        const [proto, , , localAddr, foreignAddr] = parts;
        const state = parts[5] || 'UNKNOWN';
        const local = this.parseAddress(localAddr);
        const foreign = this.parseAddress(foreignAddr);
        if (!local || !foreign) return;
        
        const key = `${proto}-${local.ip}:${local.port}-${foreign.ip}:${foreign.port}`;
        newConnections.set(key, { protocol: proto.toLowerCase(), localIP: local.ip, localPort: local.port, foreignIP: foreign.ip, foreignPort: foreign.port, state });
        if (foreign.ip && foreign.ip !== '*' && foreign.ip !== '0.0.0.0') {
          ipConnections.set(foreign.ip, (ipConnections.get(foreign.ip) || 0) + 1);
        }
      });
      
      this.connections = newConnections;
      this.stats.activeConnections = newConnections.size;
      this.stats.uniqueIPs = ipConnections.size;
      this.history.connections.push({ timestamp: Date.now(), total: newConnections.size, uniqueIPs: ipConnections.size });
      if (this.history.connections.length > 1000) this.history.connections = this.history.connections.slice(-1000);
    } catch {}
  }
  
  parseAddress(addr) {
    if (!addr) return null;
    const lastColon = addr.lastIndexOf(':');
    if (lastColon === -1) return null;
    return { ip: addr.substring(0, lastColon), port: parseInt(addr.substring(lastColon + 1)) };
  }
  
  updateBandwidth() {
    try {
      let totalRx = 0, totalTx = 0;
      for (const iface of this.interfaces) {
        const rxPath = `/sys/class/net/${iface}/statistics/rx_bytes`;
        const txPath = `/sys/class/net/${iface}/statistics/tx_bytes`;
        if (fs.existsSync(rxPath) && fs.existsSync(txPath)) {
          totalRx += parseInt(fs.readFileSync(rxPath, 'utf8').trim());
          totalTx += parseInt(fs.readFileSync(txPath, 'utf8').trim());
        }
      }
      
      const last = this.history.bandwidth[this.history.bandwidth.length - 1];
      let rxRate = 0, txRate = 0;
      if (last) {
        const timeDiff = (Date.now() - last.timestamp) / 1000;
        rxRate = (totalRx - last.rxTotal) / timeDiff / 1024 / 1024;
        txRate = (totalTx - last.txTotal) / timeDiff / 1024 / 1024;
      }
      
      this.stats.bandwidthIn = Math.max(0, rxRate).toFixed(2);
      this.stats.bandwidthOut = Math.max(0, txRate).toFixed(2);
      this.history.bandwidth.push({ timestamp: Date.now(), rxTotal: totalRx, txTotal: totalTx, rxRate: parseFloat(this.stats.bandwidthIn), txRate: parseFloat(this.stats.bandwidthOut) });
      if (this.history.bandwidth.length > 500) this.history.bandwidth = this.history.bandwidth.slice(-500);
    } catch {}
  }
  
  getConnections(filter = {}) {
    let results = Array.from(this.connections.values());
    if (filter.protocol) results = results.filter(c => c.protocol === filter.protocol);
    if (filter.state) results = results.filter(c => c.state === filter.state);
    if (filter.foreignIP) results = results.filter(c => c.foreignIP === filter.foreignIP);
    return results;
  }
  
  getConnectionsByIP() {
    const byIP = new Map();
    this.connections.forEach(conn => {
      const ip = conn.foreignIP;
      if (!ip || ip === '*') return;
      if (!byIP.has(ip)) byIP.set(ip, { ip, connections: 0, ports: new Set(), protocols: new Set() });
      const entry = byIP.get(ip);
      entry.connections++;
      entry.ports.add(conn.localPort);
      entry.protocols.add(conn.protocol);
    });
    return Array.from(byIP.values()).map(e => ({ ...e, ports: Array.from(e.ports), protocols: Array.from(e.protocols) })).sort((a, b) => b.connections - a.connections);
  }
  
  getStats() { return { ...this.stats, interfaces: this.interfaces, alertCount: this.alerts.length }; }
  getBandwidthHistory(minutes = 30) { const cutoff = Date.now() - minutes * 60000; return this.history.bandwidth.filter(b => b.timestamp > cutoff); }
  getConnectionHistory(minutes = 30) { const cutoff = Date.now() - minutes * 60000; return this.history.connections.filter(c => c.timestamp > cutoff); }
  getAlerts(unack = false) { return unack ? this.alerts.filter(a => !a.acknowledged) : this.alerts; }
  acknowledgeAlert(id) { const alert = this.alerts.find(a => a.id === id); if (alert) { alert.acknowledged = true; return true; } return false; }
  getTopPorts(limit = 10) {
    const portCounts = new Map();
    this.connections.forEach(conn => portCounts.set(conn.localPort, (portCounts.get(conn.localPort) || 0) + 1));
    const services = { 22: 'SSH', 80: 'HTTP', 443: 'HTTPS', 3306: 'MySQL', 3001: 'Anti-Hacker' };
    return Array.from(portCounts.entries()).map(([port, count]) => ({ port, count, service: services[port] || 'Unknown' })).sort((a, b) => b.count - a.count).slice(0, limit);
  }
}

module.exports = NetworkMonitor;
