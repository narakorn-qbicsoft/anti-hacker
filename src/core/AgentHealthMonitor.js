/**
 * AgentHealthMonitor - Agent Health Monitoring System
 * Monitor CPU, RAM, Disk, Network of remote agents
 * @version 5.2.0
 */

const fs = require('fs');
const path = require('path');

class AgentHealthMonitor {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/health');
    this.ensureDir();
    
    this.healthHistory = new Map();
    this.alerts = [];
    
    // Thresholds
    this.thresholds = {
      cpu: 80,        // Alert if CPU > 80%
      memory: 85,     // Alert if Memory > 85%
      disk: 90,       // Alert if Disk > 90%
      loadAvg: 5,     // Alert if load average > 5
      uptime: 300     // Alert if uptime < 5 minutes (recent reboot)
    };

    this.loadState();
  }

  ensureDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
  }

  loadState() {
    try {
      const file = path.join(this.dataDir, 'health_state.json');
      if (fs.existsSync(file)) {
        const data = JSON.parse(fs.readFileSync(file, 'utf8'));
        this.alerts = data.alerts || [];
      }
    } catch (e) {}
  }

  saveState() {
    try {
      const file = path.join(this.dataDir, 'health_state.json');
      const historyArray = {};
      this.healthHistory.forEach((value, key) => {
        historyArray[key] = value.slice(-100); // Keep last 100 entries
      });
      fs.writeFileSync(file, JSON.stringify({
        alerts: this.alerts.slice(-500),
        history: historyArray
      }, null, 2));
    } catch (e) {}
  }

  // Record health metrics from agent
  recordMetrics(agentId, metrics) {
    const timestamp = new Date().toISOString();
    
    const entry = {
      timestamp,
      cpu: metrics.cpuUsage || 0,
      memory: metrics.memUsage || 0,
      disk: metrics.diskUsage || 0,
      loadAvg: metrics.loadAvg || 0,
      uptime: metrics.uptime || 0,
      processes: metrics.processCount || 0,
      connections: metrics.connectionCount || 0
    };

    // Store in history
    if (!this.healthHistory.has(agentId)) {
      this.healthHistory.set(agentId, []);
    }
    this.healthHistory.get(agentId).push(entry);

    // Check thresholds
    const alerts = this.checkThresholds(agentId, entry);
    
    this.saveState();

    return { recorded: true, alerts };
  }

  // Check thresholds and generate alerts
  checkThresholds(agentId, metrics) {
    const newAlerts = [];

    if (metrics.cpu > this.thresholds.cpu) {
      newAlerts.push({
        type: 'HIGH_CPU',
        severity: metrics.cpu > 95 ? 'critical' : 'high',
        agentId,
        value: metrics.cpu,
        threshold: this.thresholds.cpu,
        message: `CPU usage at ${metrics.cpu}% (threshold: ${this.thresholds.cpu}%)`
      });
    }

    if (metrics.memory > this.thresholds.memory) {
      newAlerts.push({
        type: 'HIGH_MEMORY',
        severity: metrics.memory > 95 ? 'critical' : 'high',
        agentId,
        value: metrics.memory,
        threshold: this.thresholds.memory,
        message: `Memory usage at ${metrics.memory}% (threshold: ${this.thresholds.memory}%)`
      });
    }

    if (metrics.disk > this.thresholds.disk) {
      newAlerts.push({
        type: 'HIGH_DISK',
        severity: metrics.disk > 95 ? 'critical' : 'high',
        agentId,
        value: metrics.disk,
        threshold: this.thresholds.disk,
        message: `Disk usage at ${metrics.disk}% (threshold: ${this.thresholds.disk}%)`
      });
    }

    if (metrics.loadAvg > this.thresholds.loadAvg) {
      newAlerts.push({
        type: 'HIGH_LOAD',
        severity: 'high',
        agentId,
        value: metrics.loadAvg,
        threshold: this.thresholds.loadAvg,
        message: `Load average at ${metrics.loadAvg} (threshold: ${this.thresholds.loadAvg})`
      });
    }

    if (metrics.uptime < this.thresholds.uptime && metrics.uptime > 0) {
      newAlerts.push({
        type: 'RECENT_REBOOT',
        severity: 'medium',
        agentId,
        value: metrics.uptime,
        message: `Server rebooted ${Math.round(metrics.uptime / 60)} minutes ago`
      });
    }

    // Add timestamps and save
    newAlerts.forEach(alert => {
      alert.timestamp = new Date().toISOString();
      alert.id = Date.now().toString(36);
      this.alerts.unshift(alert);
    });

    return newAlerts;
  }

  // Get health for specific agent
  getAgentHealth(agentId) {
    const history = this.healthHistory.get(agentId) || [];
    const latest = history[history.length - 1];
    const agentAlerts = this.alerts.filter(a => a.agentId === agentId).slice(0, 20);

    // Calculate averages
    const avg = (arr, key) => arr.length ? 
      Math.round(arr.reduce((sum, e) => sum + (e[key] || 0), 0) / arr.length) : 0;

    return {
      agentId,
      current: latest || null,
      averages: {
        cpu: avg(history.slice(-10), 'cpu'),
        memory: avg(history.slice(-10), 'memory'),
        disk: avg(history.slice(-10), 'disk')
      },
      history: history.slice(-50),
      alerts: agentAlerts,
      status: this.determineStatus(latest)
    };
  }

  // Determine health status
  determineStatus(metrics) {
    if (!metrics) return 'unknown';
    
    if (metrics.cpu > 95 || metrics.memory > 95 || metrics.disk > 95) {
      return 'critical';
    }
    if (metrics.cpu > this.thresholds.cpu || 
        metrics.memory > this.thresholds.memory || 
        metrics.disk > this.thresholds.disk) {
      return 'warning';
    }
    return 'healthy';
  }

  // Get all agents health summary
  getSummary() {
    const agents = [];
    
    this.healthHistory.forEach((history, agentId) => {
      const latest = history[history.length - 1];
      agents.push({
        agentId,
        status: this.determineStatus(latest),
        current: latest,
        dataPoints: history.length
      });
    });

    const critical = agents.filter(a => a.status === 'critical').length;
    const warning = agents.filter(a => a.status === 'warning').length;
    const healthy = agents.filter(a => a.status === 'healthy').length;

    return {
      totalAgents: agents.length,
      critical,
      warning,
      healthy,
      agents,
      recentAlerts: this.alerts.slice(0, 20),
      thresholds: this.thresholds
    };
  }

  // Update thresholds
  setThresholds(newThresholds) {
    this.thresholds = { ...this.thresholds, ...newThresholds };
    return this.thresholds;
  }

  // Get alerts
  getAlerts(limit = 50, agentId = null) {
    let alerts = this.alerts;
    if (agentId) {
      alerts = alerts.filter(a => a.agentId === agentId);
    }
    return alerts.slice(0, limit);
  }

  // Clear alerts
  clearAlerts(agentId = null) {
    if (agentId) {
      this.alerts = this.alerts.filter(a => a.agentId !== agentId);
    } else {
      this.alerts = [];
    }
    this.saveState();
    return { cleared: true };
  }
}

module.exports = AgentHealthMonitor;
