/**
 * ThreatTrends - Threat Timeline & Analytics
 * กราฟ trends การโจมตี + Weekly/Monthly reports
 * @version 5.3.0
 */

const fs = require('fs');
const path = require('path');

class ThreatTrends {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/trends');
    this.ensureDir();
    this.events = [];
    this.maxEvents = 10000;
    this.loadState();
  }

  ensureDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
  }

  loadState() {
    try {
      const file = path.join(this.dataDir, 'events.json');
      if (fs.existsSync(file)) {
        this.events = JSON.parse(fs.readFileSync(file, 'utf8'));
      }
    } catch (e) {}
  }

  saveState() {
    try {
      const file = path.join(this.dataDir, 'events.json');
      fs.writeFileSync(file, JSON.stringify(this.events.slice(-this.maxEvents), null, 2));
    } catch (e) {}
  }

  // Record a threat event
  recordEvent(event) {
    const entry = {
      timestamp: new Date().toISOString(),
      type: event.type || 'unknown',
      severity: event.severity || 'medium',
      source: event.source || '',
      details: event.details || {}
    };

    this.events.push(entry);
    if (this.events.length > this.maxEvents) {
      this.events = this.events.slice(-this.maxEvents);
    }
    this.saveState();
    return entry;
  }

  // Get timeline data for charts
  getTimeline(hours = 24) {
    const now = new Date();
    const since = new Date(now.getTime() - hours * 60 * 60 * 1000);
    
    const filtered = this.events.filter(e => new Date(e.timestamp) >= since);
    
    // Group by hour
    const hourly = {};
    for (let i = 0; i < hours; i++) {
      const hour = new Date(now.getTime() - i * 60 * 60 * 1000);
      const key = hour.toISOString().slice(0, 13);
      hourly[key] = { total: 0, critical: 0, high: 0, medium: 0, low: 0 };
    }

    filtered.forEach(e => {
      const key = e.timestamp.slice(0, 13);
      if (hourly[key]) {
        hourly[key].total++;
        hourly[key][e.severity] = (hourly[key][e.severity] || 0) + 1;
      }
    });

    return Object.entries(hourly)
      .map(([hour, data]) => ({ hour, ...data }))
      .sort((a, b) => a.hour.localeCompare(b.hour));
  }

  // Get daily trend (last 30 days)
  getDailyTrend(days = 30) {
    const now = new Date();
    const since = new Date(now.getTime() - days * 24 * 60 * 60 * 1000);
    
    const filtered = this.events.filter(e => new Date(e.timestamp) >= since);
    
    const daily = {};
    for (let i = 0; i < days; i++) {
      const day = new Date(now.getTime() - i * 24 * 60 * 60 * 1000);
      const key = day.toISOString().slice(0, 10);
      daily[key] = { total: 0, byType: {}, bySeverity: {} };
    }

    filtered.forEach(e => {
      const key = e.timestamp.slice(0, 10);
      if (daily[key]) {
        daily[key].total++;
        daily[key].byType[e.type] = (daily[key].byType[e.type] || 0) + 1;
        daily[key].bySeverity[e.severity] = (daily[key].bySeverity[e.severity] || 0) + 1;
      }
    });

    return Object.entries(daily)
      .map(([date, data]) => ({ date, ...data }))
      .sort((a, b) => a.date.localeCompare(b.date));
  }

  // Get threat breakdown by type
  getByType(hours = 24) {
    const now = new Date();
    const since = new Date(now.getTime() - hours * 60 * 60 * 1000);
    
    const filtered = this.events.filter(e => new Date(e.timestamp) >= since);
    const byType = {};
    
    filtered.forEach(e => {
      byType[e.type] = (byType[e.type] || 0) + 1;
    });

    return Object.entries(byType)
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count);
  }

  // Get threat breakdown by severity
  getBySeverity(hours = 24) {
    const now = new Date();
    const since = new Date(now.getTime() - hours * 60 * 60 * 1000);
    
    const filtered = this.events.filter(e => new Date(e.timestamp) >= since);
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    
    filtered.forEach(e => {
      bySeverity[e.severity] = (bySeverity[e.severity] || 0) + 1;
    });

    return bySeverity;
  }

  // Generate weekly report
  generateWeeklyReport() {
    const now = new Date();
    const weekAgo = new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000);
    const filtered = this.events.filter(e => new Date(e.timestamp) >= weekAgo);

    const byType = {};
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    const byDay = {};

    filtered.forEach(e => {
      byType[e.type] = (byType[e.type] || 0) + 1;
      bySeverity[e.severity]++;
      const day = e.timestamp.slice(0, 10);
      byDay[day] = (byDay[day] || 0) + 1;
    });

    const peakDay = Object.entries(byDay).sort((a, b) => b[1] - a[1])[0];

    return {
      period: { start: weekAgo.toISOString(), end: now.toISOString() },
      totalThreats: filtered.length,
      averagePerDay: Math.round(filtered.length / 7),
      peakDay: peakDay ? { date: peakDay[0], count: peakDay[1] } : null,
      bySeverity,
      topThreats: Object.entries(byType)
        .map(([type, count]) => ({ type, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 10),
      dailyBreakdown: Object.entries(byDay)
        .map(([date, count]) => ({ date, count }))
        .sort((a, b) => a.date.localeCompare(b.date)),
      generatedAt: now.toISOString()
    };
  }

  // Generate monthly report
  generateMonthlyReport() {
    const now = new Date();
    const monthAgo = new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000);
    const filtered = this.events.filter(e => new Date(e.timestamp) >= monthAgo);

    const byType = {};
    const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
    const byWeek = {};

    filtered.forEach(e => {
      byType[e.type] = (byType[e.type] || 0) + 1;
      bySeverity[e.severity]++;
      
      const date = new Date(e.timestamp);
      const weekNum = Math.floor((now - date) / (7 * 24 * 60 * 60 * 1000));
      byWeek[`Week ${4 - weekNum}`] = (byWeek[`Week ${4 - weekNum}`] || 0) + 1;
    });

    // Calculate trend (compare last 2 weeks)
    const week1 = filtered.filter(e => {
      const age = (now - new Date(e.timestamp)) / (24 * 60 * 60 * 1000);
      return age <= 7;
    }).length;
    const week2 = filtered.filter(e => {
      const age = (now - new Date(e.timestamp)) / (24 * 60 * 60 * 1000);
      return age > 7 && age <= 14;
    }).length;

    const trend = week2 > 0 ? Math.round((week1 - week2) / week2 * 100) : 0;

    return {
      period: { start: monthAgo.toISOString(), end: now.toISOString() },
      totalThreats: filtered.length,
      averagePerDay: Math.round(filtered.length / 30),
      trend: { percentage: trend, direction: trend > 0 ? 'up' : trend < 0 ? 'down' : 'stable' },
      bySeverity,
      topThreats: Object.entries(byType)
        .map(([type, count]) => ({ type, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 10),
      weeklyBreakdown: Object.entries(byWeek)
        .map(([week, count]) => ({ week, count }))
        .sort((a, b) => a.week.localeCompare(b.week)),
      generatedAt: now.toISOString()
    };
  }

  // Get summary stats
  getStats() {
    const now = new Date();
    const last24h = this.events.filter(e => 
      new Date(e.timestamp) >= new Date(now.getTime() - 24 * 60 * 60 * 1000)
    ).length;
    const last7d = this.events.filter(e => 
      new Date(e.timestamp) >= new Date(now.getTime() - 7 * 24 * 60 * 60 * 1000)
    ).length;

    return {
      totalEvents: this.events.length,
      last24Hours: last24h,
      last7Days: last7d,
      last30Days: this.events.filter(e => 
        new Date(e.timestamp) >= new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000)
      ).length,
      oldestEvent: this.events[0]?.timestamp || null,
      newestEvent: this.events[this.events.length - 1]?.timestamp || null
    };
  }
}

module.exports = ThreatTrends;
