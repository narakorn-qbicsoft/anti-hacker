// Historical Analytics Engine
const fs = require('fs');
const path = require('path');

class HistoricalAnalytics {
  constructor() {
    this.dataPath = '/home/tom/anti-hacker/data/analytics.json';
    this.data = {
      threats: [],
      scans: [],
      blocks: [],
      metrics: []
    };
    this.maxDataPoints = 1000;
    
    // Ensure data directory exists
    const dataDir = path.dirname(this.dataPath);
    if (!fs.existsSync(dataDir)) {
      fs.mkdirSync(dataDir, { recursive: true });
    }
    
    this.loadData();
    
    // Auto-save every 5 minutes
    setInterval(() => this.saveData(), 300000);
    
    console.log('[Analytics] Historical Analytics engine started');
  }
  
  loadData() {
    try {
      if (fs.existsSync(this.dataPath)) {
        const content = fs.readFileSync(this.dataPath, 'utf8');
        this.data = JSON.parse(content);
        console.log(`[Analytics] Loaded ${this.data.threats.length} threat records`);
      }
    } catch (err) {
      console.error('[Analytics] Error loading data:', err.message);
    }
  }
  
  saveData() {
    try {
      fs.writeFileSync(this.dataPath, JSON.stringify(this.data, null, 2));
    } catch (err) {
      console.error('[Analytics] Error saving data:', err.message);
    }
  }
  
  recordThreat(threat) {
    this.data.threats.push({
      ...threat,
      recordedAt: new Date().toISOString()
    });
    
    if (this.data.threats.length > this.maxDataPoints) {
      this.data.threats = this.data.threats.slice(-this.maxDataPoints);
    }
  }
  
  recordScan(result) {
    this.data.scans.push({
      timestamp: new Date().toISOString(),
      threatCount: result.threats?.length || 0,
      riskScore: result.riskScore || 0,
      blockedCount: result.blocked?.length || 0
    });
    
    if (this.data.scans.length > this.maxDataPoints) {
      this.data.scans = this.data.scans.slice(-this.maxDataPoints);
    }
  }
  
  recordBlock(ip, reason) {
    this.data.blocks.push({
      ip,
      reason,
      timestamp: new Date().toISOString()
    });
    
    if (this.data.blocks.length > this.maxDataPoints) {
      this.data.blocks = this.data.blocks.slice(-this.maxDataPoints);
    }
    this.saveData();
  }
  
  recordMetric(cpu, memory, connections) {
    this.data.metrics.push({
      timestamp: new Date().toISOString(),
      cpu,
      memory,
      connections
    });
    
    if (this.data.metrics.length > this.maxDataPoints) {
      this.data.metrics = this.data.metrics.slice(-this.maxDataPoints);
    }
  }
  
  // Get data for a specific time range
  getTimeSeriesData(type, hours = 24) {
    const cutoff = new Date(Date.now() - hours * 60 * 60 * 1000);
    const data = this.data[type] || [];
    
    return data.filter(item => {
      const timestamp = item.timestamp || item.recordedAt;
      return new Date(timestamp) >= cutoff;
    });
  }
  
  // Get threat statistics
  getThreatStats(hours = 24) {
    const threats = this.getTimeSeriesData('threats', hours);
    
    const byType = {};
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    const byHour = {};
    
    threats.forEach(t => {
      // By type
      byType[t.type] = (byType[t.type] || 0) + 1;
      
      // By severity
      if (bySeverity[t.severity] !== undefined) {
        bySeverity[t.severity]++;
      }
      
      // By hour
      const hour = new Date(t.recordedAt).getHours();
      byHour[hour] = (byHour[hour] || 0) + 1;
    });
    
    return {
      total: threats.length,
      byType,
      bySeverity,
      byHour,
      trend: this.calculateTrend(threats)
    };
  }
  
  // Get block statistics  
  getBlockStats(hours = 24) {
    const blocks = this.getTimeSeriesData('blocks', hours);
    
    const byReason = {};
    const byHour = {};
    
    blocks.forEach(b => {
      byReason[b.reason] = (byReason[b.reason] || 0) + 1;
      
      const hour = new Date(b.timestamp).getHours();
      byHour[hour] = (byHour[hour] || 0) + 1;
    });
    
    // Top blocked IPs
    const ipCounts = {};
    blocks.forEach(b => {
      ipCounts[b.ip] = (ipCounts[b.ip] || 0) + 1;
    });
    
    const topBlocked = Object.entries(ipCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([ip, count]) => ({ ip, count }));
    
    return {
      total: blocks.length,
      byReason,
      byHour,
      topBlocked,
      trend: this.calculateTrend(blocks)
    };
  }
  
  // Get scan history
  getScanHistory(limit = 100) {
    return this.data.scans.slice(-limit);
  }
  
  // Get system metrics history
  getMetricHistory(hours = 24) {
    return this.getTimeSeriesData('metrics', hours);
  }
  
  // Calculate trend (increasing, decreasing, stable)
  calculateTrend(data) {
    if (data.length < 10) return 'insufficient_data';
    
    const recent = data.slice(-10).length;
    const previous = data.slice(-20, -10).length;
    
    if (previous === 0) return 'stable';
    
    const change = ((recent - previous) / previous) * 100;
    
    if (change > 20) return 'increasing';
    if (change < -20) return 'decreasing';
    return 'stable';
  }
  
  // Get dashboard summary
  getDashboardSummary() {
    const last24h = {
      threats: this.getThreatStats(24),
      blocks: this.getBlockStats(24)
    };
    
    const last7d = {
      threats: this.getThreatStats(168),
      blocks: this.getBlockStats(168)
    };
    
    return {
      last24h,
      last7d,
      recentScans: this.getScanHistory(20),
      lastUpdated: new Date().toISOString()
    };
  }
  
  // Generate chart data
  getChartData(type, hours = 24, interval = 'hour') {
    const data = this.getTimeSeriesData(type, hours);
    const buckets = {};
    
    data.forEach(item => {
      const timestamp = item.timestamp || item.recordedAt;
      const date = new Date(timestamp);
      let key;
      
      if (interval === 'hour') {
        key = `${date.getMonth()+1}/${date.getDate()} ${date.getHours()}:00`;
      } else if (interval === 'day') {
        key = `${date.getMonth()+1}/${date.getDate()}`;
      }
      
      buckets[key] = (buckets[key] || 0) + 1;
    });
    
    return Object.entries(buckets).map(([label, value]) => ({ label, value }));
  }
}

module.exports = HistoricalAnalytics;
