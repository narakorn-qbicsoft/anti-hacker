/**
 * ThreatShield Report Generator
 * Enterprise Security Reports with Analytics
 */

const fs = require('fs').promises;
const path = require('path');

class ReportGenerator {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data');
    this.reportsDir = path.join(__dirname, '../../reports');
    this.history = [];
  }

  async init() {
    try {
      await fs.mkdir(this.dataDir, { recursive: true });
      await fs.mkdir(this.reportsDir, { recursive: true });
      await this.loadHistory();
    } catch (e) {
      console.error('[ReportGenerator] Init error:', e.message);
    }
  }

  async loadHistory() {
    try {
      const data = await fs.readFile(path.join(this.dataDir, 'scan_history.json'), 'utf-8');
      this.history = JSON.parse(data);
    } catch {
      this.history = [];
    }
  }

  async saveHistory() {
    try {
      await fs.writeFile(path.join(this.dataDir, 'scan_history.json'), JSON.stringify(this.history, null, 2));
    } catch (e) {
      console.error('[ReportGenerator] Save error:', e.message);
    }
  }

  async recordScan(scanResult) {
    const record = {
      timestamp: new Date().toISOString(),
      riskScore: scanResult.riskScore,
      threatCount: scanResult.threats?.length || 0,
      summary: scanResult.summary,
      threats: scanResult.threats?.map(t => ({
        type: t.type,
        severity: t.severity,
        details: t.details?.substring(0, 100),
      })),
    };
    this.history.unshift(record);
    if (this.history.length > 1000) this.history = this.history.slice(0, 1000);
    await this.saveHistory();
    return record;
  }

  getSummary(hours = 24) {
    const cutoff = Date.now() - (hours * 60 * 60 * 1000);
    const recent = this.history.filter(h => new Date(h.timestamp).getTime() > cutoff);

    if (recent.length === 0) {
      return { period: 'Last ' + hours + ' hours', scans: 0, avgRiskScore: 0, maxRiskScore: 0, totalThreats: 0, threatsBySeverity: { critical: 0, high: 0, medium: 0, low: 0 } };
    }

    const threatsBySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    let totalThreats = 0;
    recent.forEach(r => {
      if (r.threats) {
        r.threats.forEach(t => {
          threatsBySeverity[t.severity] = (threatsBySeverity[t.severity] || 0) + 1;
          totalThreats++;
        });
      }
    });

    const riskScores = recent.map(r => r.riskScore || 0);
    return {
      period: 'Last ' + hours + ' hours',
      scans: recent.length,
      avgRiskScore: Math.round(riskScores.reduce((a, b) => a + b, 0) / riskScores.length),
      maxRiskScore: Math.max(...riskScores),
      minRiskScore: Math.min(...riskScores),
      totalThreats,
      threatsBySeverity,
      trend: this.calculateTrend(recent),
    };
  }

  calculateTrend(records) {
    if (records.length < 2) return 'stable';
    const recent = records.slice(0, Math.min(10, records.length));
    const older = records.slice(Math.min(10, records.length), Math.min(20, records.length));
    if (older.length === 0) return 'stable';
    const recentAvg = recent.reduce((a, b) => a + (b.riskScore || 0), 0) / recent.length;
    const olderAvg = older.reduce((a, b) => a + (b.riskScore || 0), 0) / older.length;
    const diff = recentAvg - olderAvg;
    if (diff > 10) return 'increasing';
    if (diff < -10) return 'decreasing';
    return 'stable';
  }

  getTimeSeries(hours = 24, interval = 'hour') {
    const cutoff = Date.now() - (hours * 60 * 60 * 1000);
    const recent = this.history.filter(h => new Date(h.timestamp).getTime() > cutoff);
    const groups = {};
    
    recent.forEach(r => {
      const date = new Date(r.timestamp);
      let key;
      if (interval === 'hour') {
        key = date.getFullYear() + '-' + String(date.getMonth() + 1).padStart(2, '0') + '-' + String(date.getDate()).padStart(2, '0') + ' ' + String(date.getHours()).padStart(2, '0') + ':00';
      } else {
        key = date.getFullYear() + '-' + String(date.getMonth() + 1).padStart(2, '0') + '-' + String(date.getDate()).padStart(2, '0');
      }
      if (!groups[key]) groups[key] = { riskScores: [], threats: 0 };
      groups[key].riskScores.push(r.riskScore || 0);
      groups[key].threats += r.threatCount || 0;
    });

    return Object.entries(groups).map(([time, data]) => ({
      time,
      avgRisk: Math.round(data.riskScores.reduce((a, b) => a + b, 0) / data.riskScores.length),
      maxRisk: Math.max(...data.riskScores),
      threats: data.threats,
    })).sort((a, b) => a.time.localeCompare(b.time));
  }

  getThreatBreakdown(hours = 24) {
    const cutoff = Date.now() - (hours * 60 * 60 * 1000);
    const recent = this.history.filter(h => new Date(h.timestamp).getTime() > cutoff);
    const types = {};
    recent.forEach(r => {
      if (r.threats) r.threats.forEach(t => { types[t.type] = (types[t.type] || 0) + 1; });
    });
    return Object.entries(types).map(([type, count]) => ({ type, count })).sort((a, b) => b.count - a.count);
  }

  getReportData(hours = 24) {
    return {
      generated: new Date().toISOString(),
      summary: this.getSummary(hours),
      timeSeries: this.getTimeSeries(hours),
      threatBreakdown: this.getThreatBreakdown(hours),
      recentScans: this.history.slice(0, 20),
    };
  }
}

module.exports = new ReportGenerator();
