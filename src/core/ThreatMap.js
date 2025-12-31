/**
 * ThreatMap - Live Threat Map with Geo-IP
 * แผนที่โลกแสดงการโจมตีแบบ real-time
 * @version 5.3.0
 */

const fs = require('fs');
const path = require('path');
const https = require('https');

class ThreatMap {
  constructor() {
    this.attacks = [];
    this.maxAttacks = 500;
    this.geoCache = new Map();
    this.stats = {
      totalAttacks: 0,
      byCountry: {},
      byType: {}
    };
  }

  // Get geo location from IP (using free API)
  async getGeoIP(ip) {
    if (this.geoCache.has(ip)) {
      return this.geoCache.get(ip);
    }

    // Skip private IPs
    if (ip.startsWith('10.') || ip.startsWith('192.168.') || 
        ip.startsWith('172.') || ip === '127.0.0.1') {
      return { country: 'Local', city: 'Private', lat: 0, lon: 0 };
    }

    return new Promise((resolve) => {
      const url = `http://ip-api.com/json/${ip}?fields=country,city,lat,lon,isp`;
      
      https.get(url.replace('http:', 'https:'), { timeout: 3000 }, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => {
          try {
            const geo = JSON.parse(data);
            const result = {
              country: geo.country || 'Unknown',
              city: geo.city || 'Unknown',
              lat: geo.lat || 0,
              lon: geo.lon || 0,
              isp: geo.isp || ''
            };
            this.geoCache.set(ip, result);
            resolve(result);
          } catch (e) {
            resolve({ country: 'Unknown', city: 'Unknown', lat: 0, lon: 0 });
          }
        });
      }).on('error', () => {
        resolve({ country: 'Unknown', city: 'Unknown', lat: 0, lon: 0 });
      });
    });
  }

  // Record an attack
  async recordAttack(data) {
    const geo = await this.getGeoIP(data.sourceIP || '0.0.0.0');
    
    const attack = {
      id: Date.now().toString(36),
      timestamp: new Date().toISOString(),
      sourceIP: data.sourceIP,
      targetIP: data.targetIP || 'localhost',
      type: data.type || 'unknown',
      severity: data.severity || 'medium',
      geo,
      details: data.details || ''
    };

    this.attacks.unshift(attack);
    if (this.attacks.length > this.maxAttacks) {
      this.attacks.pop();
    }

    // Update stats
    this.stats.totalAttacks++;
    this.stats.byCountry[geo.country] = (this.stats.byCountry[geo.country] || 0) + 1;
    this.stats.byType[data.type] = (this.stats.byType[data.type] || 0) + 1;

    return attack;
  }

  // Get recent attacks for map
  getRecentAttacks(limit = 100) {
    return this.attacks.slice(0, limit);
  }

  // Get attacks by country
  getByCountry() {
    return Object.entries(this.stats.byCountry)
      .map(([country, count]) => ({ country, count }))
      .sort((a, b) => b.count - a.count);
  }

  // Get attacks by type
  getByType() {
    return Object.entries(this.stats.byType)
      .map(([type, count]) => ({ type, count }))
      .sort((a, b) => b.count - a.count);
  }

  // Get map data for visualization
  getMapData() {
    // Group attacks by coordinates for heatmap
    const heatmap = {};
    this.attacks.forEach(a => {
      const key = `${a.geo.lat.toFixed(1)},${a.geo.lon.toFixed(1)}`;
      if (!heatmap[key]) {
        heatmap[key] = { lat: a.geo.lat, lon: a.geo.lon, count: 0 };
      }
      heatmap[key].count++;
    });

    return {
      attacks: this.attacks.slice(0, 50).map(a => ({
        lat: a.geo.lat,
        lon: a.geo.lon,
        type: a.type,
        severity: a.severity,
        country: a.geo.country,
        timestamp: a.timestamp
      })),
      heatmap: Object.values(heatmap),
      stats: {
        total: this.stats.totalAttacks,
        topCountries: this.getByCountry().slice(0, 10),
        topTypes: this.getByType().slice(0, 10)
      }
    };
  }

  // Get stats
  getStats() {
    return {
      totalAttacks: this.stats.totalAttacks,
      uniqueCountries: Object.keys(this.stats.byCountry).length,
      topCountries: this.getByCountry().slice(0, 5),
      topTypes: this.getByType().slice(0, 5),
      recentCount: this.attacks.length,
      lastAttack: this.attacks[0] || null
    };
  }

  // Clear old data
  clear() {
    this.attacks = [];
    this.stats = { totalAttacks: 0, byCountry: {}, byType: {} };
  }
}

module.exports = ThreatMap;
