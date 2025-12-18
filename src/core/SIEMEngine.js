/**
 * SIEMEngine.js - Security Information and Event Management
 * Enterprise-grade log aggregation, correlation, and threat detection
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');
const EventEmitter = require('events');

class SIEMEngine extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/siem');
    this.events = [];
    this.alerts = [];
    this.correlationRules = [];
    this.logSources = new Map();
    this.stats = {
      totalEvents: 0,
      eventsBySource: {},
      eventsBySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      alertsGenerated: 0,
      correlationsMatched: 0
    };
    
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    this.initLogSources();
    this.initCorrelationRules();
    this.loadState();
    
    console.log('[SIEM] Security Information and Event Management initialized');
  }

  initLogSources() {
    const sources = [
      { name: 'auth', path: '/var/log/auth.log', parser: this.parseAuthLog.bind(this), category: 'authentication' },
      { name: 'syslog', path: '/var/log/syslog', parser: this.parseSyslog.bind(this), category: 'system' },
      { name: 'nginx-access', path: '/var/log/nginx/access.log', parser: this.parseNginxAccess.bind(this), category: 'webserver' },
      { name: 'nginx-error', path: '/var/log/nginx/error.log', parser: this.parseNginxError.bind(this), category: 'webserver' },
      { name: 'fail2ban', path: '/var/log/fail2ban.log', parser: this.parseFail2banLog.bind(this), category: 'security' },
      { name: 'ufw', path: '/var/log/ufw.log', parser: this.parseUFWLog.bind(this), category: 'firewall' },
      { name: 'kern', path: '/var/log/kern.log', parser: this.parseKernLog.bind(this), category: 'kernel' },
      { name: 'dpkg', path: '/var/log/dpkg.log', parser: this.parseDpkgLog.bind(this), category: 'package' }
    ];
    
    sources.forEach(source => {
      if (fs.existsSync(source.path)) {
        this.logSources.set(source.name, { ...source, lastPosition: 0, lastRead: null, eventsCollected: 0 });
      }
    });
    
    console.log('[SIEM] Initialized ' + this.logSources.size + ' log sources');
  }

  initCorrelationRules() {
    this.correlationRules = [
      { id: 'BRUTE_FORCE_SSH', name: 'SSH Brute Force Attack', severity: 'high', category: 'authentication',
        conditions: { eventType: 'auth_failure', service: 'sshd', threshold: 5, timeWindow: 300, groupBy: 'sourceIP' } },
      { id: 'ROOT_LOGIN', name: 'Direct Root Login', severity: 'critical', category: 'authentication',
        conditions: { eventType: 'auth_success', user: 'root', threshold: 1, timeWindow: 1 } },
      { id: 'SQL_INJECTION', name: 'SQL Injection Attempt', severity: 'critical', category: 'webserver',
        conditions: { eventType: 'http_request', pattern: /(union|select|insert|update|delete|drop|exec)/i, threshold: 1 } },
      { id: 'XSS_ATTACK', name: 'Cross-Site Scripting Attempt', severity: 'high', category: 'webserver',
        conditions: { eventType: 'http_request', pattern: /(<script|javascript:|onerror)/i, threshold: 1 } },
      { id: 'PATH_TRAVERSAL', name: 'Path Traversal Attempt', severity: 'high', category: 'webserver',
        conditions: { eventType: 'http_request', pattern: /(\.\.|%2e%2e)/i, threshold: 1 } },
      { id: 'PORT_SCAN', name: 'Port Scan Detected', severity: 'medium', category: 'network',
        conditions: { eventType: 'firewall_block', threshold: 20, timeWindow: 60, groupBy: 'sourceIP' } },
      { id: 'CRYPTO_MINER', name: 'Cryptocurrency Mining Detected', severity: 'critical', category: 'malware',
        conditions: { eventType: 'process_exec', pattern: /(xmrig|minerd|cgminer|stratum\+tcp)/i, threshold: 1 } },
      { id: 'SERVICE_FAILURE', name: 'Critical Service Failure', severity: 'high', category: 'system',
        conditions: { eventType: 'service_stop', pattern: /(sshd|nginx|mysql|docker)/, threshold: 1 } },
      { id: 'IP_BANNED', name: 'IP Banned by Fail2ban', severity: 'medium', category: 'security',
        conditions: { eventType: 'ip_banned', threshold: 1 } },
      { id: 'DDOS_ATTACK', name: 'DDoS Attack Detected', severity: 'critical', category: 'network',
        conditions: { eventType: 'http_request', threshold: 1000, timeWindow: 60, groupBy: 'sourceIP' } }
    ];
    console.log('[SIEM] Loaded ' + this.correlationRules.length + ' correlation rules');
  }

  parseAuthLog(line) {
    const events = [];
    
    // Failed SSH login
    const failedMatch = line.match(/(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+Failed\s+(\w+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)/);
    if (failedMatch) {
      events.push({
        timestamp: this.parseLogTimestamp(failedMatch[1]),
        eventType: 'auth_failure', service: 'sshd', method: failedMatch[2],
        user: failedMatch[3], sourceIP: failedMatch[4], severity: 'medium',
        message: 'Failed ' + failedMatch[2] + ' for ' + failedMatch[3] + ' from ' + failedMatch[4],
        source: 'auth'
      });
    }
    
    // Successful SSH login
    const successMatch = line.match(/(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+Accepted\s+(\w+)\s+for\s+(\S+)\s+from\s+(\S+)/);
    if (successMatch) {
      events.push({
        timestamp: this.parseLogTimestamp(successMatch[1]),
        eventType: 'auth_success', service: 'sshd', method: successMatch[2],
        user: successMatch[3], sourceIP: successMatch[4],
        severity: successMatch[3] === 'root' ? 'high' : 'info',
        message: 'Successful ' + successMatch[2] + ' for ' + successMatch[3] + ' from ' + successMatch[4],
        source: 'auth'
      });
    }
    
    // Sudo command
    const sudoMatch = line.match(/(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sudo:\s+(\S+)\s+:\s+.*COMMAND=(.+)/);
    if (sudoMatch) {
      events.push({
        timestamp: this.parseLogTimestamp(sudoMatch[1]),
        eventType: 'sudo_command', service: 'sudo', user: sudoMatch[2],
        command: sudoMatch[3], severity: 'low',
        message: 'Sudo: ' + sudoMatch[2] + ' executed ' + sudoMatch[3], source: 'auth'
      });
    }
    
    // Invalid user attempt
    const invalidMatch = line.match(/(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+sshd\[\d+\]:\s+Invalid user\s+(\S+)\s+from\s+(\S+)/);
    if (invalidMatch) {
      events.push({
        timestamp: this.parseLogTimestamp(invalidMatch[1]),
        eventType: 'auth_failure', service: 'sshd', user: invalidMatch[2],
        sourceIP: invalidMatch[3], severity: 'medium',
        message: 'Invalid user ' + invalidMatch[2] + ' from ' + invalidMatch[3], source: 'auth'
      });
    }
    
    return events;
  }

  parseSyslog(line) {
    const events = [];
    
    const serviceMatch = line.match(/(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+systemd\[\d+\]:\s+(Started|Stopped|Stopping)\s+(.+)\./);
    if (serviceMatch) {
      const eventType = serviceMatch[2].toLowerCase() === 'started' ? 'service_start' : 'service_stop';
      events.push({
        timestamp: this.parseLogTimestamp(serviceMatch[1]),
        eventType, service: 'systemd', serviceName: serviceMatch[3],
        severity: eventType === 'service_stop' ? 'medium' : 'info',
        message: serviceMatch[2] + ' ' + serviceMatch[3], source: 'syslog'
      });
    }
    
    const oomMatch = line.match(/(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+kernel:.*Out of memory.*Killed process\s+\d+\s+\((\S+)\)/);
    if (oomMatch) {
      events.push({
        timestamp: this.parseLogTimestamp(oomMatch[1]),
        eventType: 'oom_kill', service: 'kernel', process: oomMatch[2],
        severity: 'critical', message: 'OOM killer terminated ' + oomMatch[2], source: 'syslog'
      });
    }
    
    return events;
  }

  parseNginxAccess(line) {
    const events = [];
    
    const match = line.match(/^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)\s+"([^"]*)"\s+"([^"]*)"/);
    if (match) {
      const [, ip, timestamp, method, urlPath, status, size, referer, userAgent] = match;
      const statusCode = parseInt(status);
      
      let eventType = 'http_request';
      let severity = 'info';
      
      if (statusCode === 401) { eventType = 'http_401'; severity = 'medium'; }
      else if (statusCode === 403) { eventType = 'http_403'; severity = 'medium'; }
      else if (statusCode >= 500) { eventType = 'http_5xx'; severity = 'high'; }
      else if (statusCode === 404) { eventType = 'http_404'; severity = 'low'; }
      
      // Check for suspicious patterns
      const suspiciousPatterns = [
        { pattern: /(union|select|insert|update|delete|drop)/i, type: 'sql_injection' },
        { pattern: /(<script|javascript:|onerror)/i, type: 'xss' },
        { pattern: /(\.\.|%2e%2e)/i, type: 'path_traversal' }
      ];
      
      for (const sp of suspiciousPatterns) {
        if (sp.pattern.test(urlPath) || sp.pattern.test(referer)) {
          eventType = sp.type; severity = 'critical'; break;
        }
      }
      
      events.push({
        timestamp: this.parseNginxTimestamp(timestamp),
        eventType, service: 'nginx', sourceIP: ip, method, path: urlPath,
        statusCode, size: parseInt(size), referer, userAgent,
        severity, message: method + ' ' + urlPath + ' - ' + status, source: 'nginx-access'
      });
    }
    
    return events;
  }

  parseNginxError(line) {
    const events = [];
    const match = line.match(/^(\d{4}\/\d{2}\/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(\w+)\]\s+\d+#\d+:\s+\*?\d*\s*(.*?)(?:,\s+client:\s+(\S+))?/);
    if (match) {
      const [, timestamp, level, message, clientIP] = match;
      let severity = 'info';
      if (level === 'error') severity = 'medium';
      if (level === 'crit' || level === 'alert') severity = 'high';
      
      events.push({
        timestamp: new Date(timestamp.replace(/\//g, '-')),
        eventType: 'nginx_' + level, service: 'nginx', sourceIP: clientIP || 'unknown',
        level, severity, message: message.substring(0, 200), source: 'nginx-error'
      });
    }
    return events;
  }

  parseFail2banLog(line) {
    const events = [];
    
    const banMatch = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+fail2ban\.\w+\s+\[\d+\]:\s+\w+\s+\[(\w+)\]\s+Ban\s+(\S+)/);
    if (banMatch) {
      events.push({
        timestamp: new Date(banMatch[1].replace(',', '.')),
        eventType: 'ip_banned', service: 'fail2ban', jail: banMatch[2],
        sourceIP: banMatch[3], severity: 'high',
        message: 'Banned ' + banMatch[3] + ' in jail ' + banMatch[2], source: 'fail2ban'
      });
    }
    
    const unbanMatch = line.match(/(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2},\d+)\s+fail2ban\.\w+\s+\[\d+\]:\s+\w+\s+\[(\w+)\]\s+Unban\s+(\S+)/);
    if (unbanMatch) {
      events.push({
        timestamp: new Date(unbanMatch[1].replace(',', '.')),
        eventType: 'ip_unbanned', service: 'fail2ban', jail: unbanMatch[2],
        sourceIP: unbanMatch[3], severity: 'info',
        message: 'Unbanned ' + unbanMatch[3] + ' from jail ' + unbanMatch[2], source: 'fail2ban'
      });
    }
    
    return events;
  }

  parseUFWLog(line) {
    const events = [];
    const match = line.match(/(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+kernel:\s+\[UFW\s+(\w+)\]\s+.*SRC=(\S+)\s+DST=(\S+).*PROTO=(\S+)(?:.*SPT=(\d+))?(?:.*DPT=(\d+))?/);
    if (match) {
      const [, timestamp, action, srcIP, dstIP, proto, srcPort, dstPort] = match;
      events.push({
        timestamp: this.parseLogTimestamp(timestamp),
        eventType: action === 'BLOCK' ? 'firewall_block' : 'firewall_allow',
        service: 'ufw', sourceIP: srcIP, destIP: dstIP, protocol: proto,
        sourcePort: srcPort ? parseInt(srcPort) : null,
        destPort: dstPort ? parseInt(dstPort) : null,
        severity: action === 'BLOCK' ? 'low' : 'info',
        message: 'UFW ' + action + ': ' + srcIP + ' -> ' + dstIP + ':' + (dstPort || ''), source: 'ufw'
      });
    }
    return events;
  }

  parseKernLog(line) {
    const events = [];
    const segfaultMatch = line.match(/(\w+\s+\d+\s+\d+:\d+:\d+)\s+\S+\s+kernel:.*segfault.*\s+(\S+)\[(\d+)\]/);
    if (segfaultMatch) {
      events.push({
        timestamp: this.parseLogTimestamp(segfaultMatch[1]),
        eventType: 'segfault', service: 'kernel', process: segfaultMatch[2],
        pid: segfaultMatch[3], severity: 'medium',
        message: 'Segfault in ' + segfaultMatch[2], source: 'kern'
      });
    }
    return events;
  }

  parseDpkgLog(line) {
    const events = [];
    const match = line.match(/^(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\w+)\s+(\S+)\s+(\S+)/);
    if (match) {
      const [, timestamp, action, pkg, version] = match;
      if (['install', 'remove', 'upgrade'].includes(action)) {
        events.push({
          timestamp: new Date(timestamp),
          eventType: 'package_' + action, service: 'dpkg', package: pkg, version,
          severity: action === 'remove' ? 'medium' : 'low',
          message: 'Package ' + action + ': ' + pkg + ' ' + version, source: 'dpkg'
        });
      }
    }
    return events;
  }

  parseLogTimestamp(timestamp) {
    const year = new Date().getFullYear();
    const date = new Date(timestamp + ' ' + year);
    if (date > new Date()) date.setFullYear(year - 1);
    return date;
  }

  parseNginxTimestamp(timestamp) {
    const months = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
    const match = timestamp.match(/(\d+)\/(\w+)\/(\d+):(\d+):(\d+):(\d+)/);
    if (match) {
      const [, day, month, year, hour, min, sec] = match;
      return new Date(year, months[month], day, hour, min, sec);
    }
    return new Date();
  }

  generateEventId() {
    return 'EVT-' + Date.now() + '-' + Math.random().toString(36).substr(2, 6);
  }

  async collectEvents(options = {}) {
    const { maxLines = 1000 } = options;
    const collectedEvents = [];
    
    for (const [name, source] of this.logSources) {
      try {
        if (!fs.existsSync(source.path)) continue;
        
        const cmd = 'tail -n ' + maxLines + ' "' + source.path + '" 2>/dev/null';
        const output = execSync(cmd, { encoding: 'utf8', maxBuffer: 10 * 1024 * 1024 });
        const lines = output.split('\n').filter(l => l.trim());
        
        for (const line of lines) {
          const events = source.parser(line);
          events.forEach(event => {
            event.id = this.generateEventId();
            collectedEvents.push(event);
          });
        }
        
        source.lastRead = new Date();
        source.eventsCollected += collectedEvents.length;
        
      } catch (error) {
        // Silently skip unreadable logs
      }
    }
    
    collectedEvents.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    this.updateStats(collectedEvents);
    this.runCorrelation(collectedEvents);
    this.events = [...collectedEvents, ...this.events].slice(0, 10000);
    this.saveState();
    
    return collectedEvents;
  }

  updateStats(events) {
    this.stats.totalEvents += events.length;
    events.forEach(event => {
      if (!this.stats.eventsBySource[event.source]) this.stats.eventsBySource[event.source] = 0;
      this.stats.eventsBySource[event.source]++;
      if (this.stats.eventsBySeverity[event.severity] !== undefined) {
        this.stats.eventsBySeverity[event.severity]++;
      }
    });
  }

  runCorrelation(events) {
    const now = Date.now();
    
    for (const rule of this.correlationRules) {
      const windowStart = now - ((rule.conditions.timeWindow || 60) * 1000);
      
      let matchingEvents = events.filter(e => {
        if (rule.conditions.eventType && e.eventType !== rule.conditions.eventType) return false;
        if (rule.conditions.service && e.service !== rule.conditions.service) return false;
        if (rule.conditions.user && e.user !== rule.conditions.user) return false;
        if (rule.conditions.pattern && !rule.conditions.pattern.test(e.path || e.message || '')) return false;
        if (new Date(e.timestamp).getTime() < windowStart) return false;
        return true;
      });
      
      if (rule.conditions.groupBy && matchingEvents.length > 0) {
        const groups = {};
        matchingEvents.forEach(e => {
          const key = e[rule.conditions.groupBy] || 'unknown';
          if (!groups[key]) groups[key] = [];
          groups[key].push(e);
        });
        
        for (const [key, groupEvents] of Object.entries(groups)) {
          if (groupEvents.length >= rule.conditions.threshold) {
            this.generateAlert(rule, groupEvents, { groupKey: key, groupValue: key });
          }
        }
      } else if (matchingEvents.length >= (rule.conditions.threshold || 1)) {
        this.generateAlert(rule, matchingEvents);
      }
    }
  }

  generateAlert(rule, events, groupInfo = null) {
    const alert = {
      id: 'ALERT-' + Date.now() + '-' + Math.random().toString(36).substr(2, 4),
      timestamp: new Date(),
      ruleId: rule.id, ruleName: rule.name, severity: rule.severity, category: rule.category,
      eventCount: events.length,
      sourceIPs: [...new Set(events.map(e => e.sourceIP).filter(Boolean))],
      users: [...new Set(events.map(e => e.user).filter(Boolean))],
      groupInfo,
      evidence: events.slice(0, 5).map(e => ({ timestamp: e.timestamp, message: e.message, source: e.source })),
      status: 'new', acknowledged: false
    };
    
    const recentAlert = this.alerts.find(a => 
      a.ruleId === alert.ruleId && 
      a.sourceIPs.some(ip => alert.sourceIPs.includes(ip)) &&
      (Date.now() - new Date(a.timestamp).getTime()) < 300000
    );
    
    if (!recentAlert) {
      this.alerts.unshift(alert);
      this.stats.alertsGenerated++;
      this.stats.correlationsMatched++;
      this.emit('alert', alert);
      console.log('[SIEM] Alert generated: ' + rule.name + ' (' + rule.severity + ')');
    }
    
    this.alerts = this.alerts.slice(0, 1000);
  }

  getEvents(options = {}) {
    const { limit = 100, offset = 0, severity = null, source = null, eventType = null, since = null, sourceIP = null, search = null } = options;
    let filtered = [...this.events];
    
    if (severity) filtered = filtered.filter(e => e.severity === severity);
    if (source) filtered = filtered.filter(e => e.source === source);
    if (eventType) filtered = filtered.filter(e => e.eventType === eventType);
    if (since) filtered = filtered.filter(e => new Date(e.timestamp) >= new Date(since));
    if (sourceIP) filtered = filtered.filter(e => e.sourceIP === sourceIP);
    if (search) {
      const searchLower = search.toLowerCase();
      filtered = filtered.filter(e => 
        e.message?.toLowerCase().includes(searchLower) ||
        e.sourceIP?.includes(search) ||
        e.user?.toLowerCase().includes(searchLower)
      );
    }
    
    return { total: filtered.length, events: filtered.slice(offset, offset + limit) };
  }

  getAlerts(options = {}) {
    const { limit = 50, offset = 0, severity = null, status = null, since = null, acknowledged = null } = options;
    let filtered = [...this.alerts];
    
    if (severity) filtered = filtered.filter(a => a.severity === severity);
    if (status) filtered = filtered.filter(a => a.status === status);
    if (since) filtered = filtered.filter(a => new Date(a.timestamp) >= new Date(since));
    if (acknowledged !== null) filtered = filtered.filter(a => a.acknowledged === acknowledged);
    
    return { total: filtered.length, alerts: filtered.slice(offset, offset + limit) };
  }

  acknowledgeAlert(alertId, acknowledgedBy = 'system') {
    const alert = this.alerts.find(a => a.id === alertId);
    if (alert) {
      alert.acknowledged = true;
      alert.acknowledgedBy = acknowledgedBy;
      alert.acknowledgedAt = new Date();
      alert.status = 'acknowledged';
      this.saveState();
      return true;
    }
    return false;
  }

  closeAlert(alertId, resolution = 'resolved') {
    const alert = this.alerts.find(a => a.id === alertId);
    if (alert) {
      alert.status = 'closed';
      alert.resolution = resolution;
      alert.closedAt = new Date();
      this.saveState();
      return true;
    }
    return false;
  }

  getStats() {
    return {
      ...this.stats,
      logSources: Array.from(this.logSources.entries()).map(([name, src]) => ({
        name, path: src.path, category: src.category, eventsCollected: src.eventsCollected, lastRead: src.lastRead
      })),
      activeAlerts: this.alerts.filter(a => a.status === 'new').length,
      correlationRules: this.correlationRules.length,
      eventsInMemory: this.events.length,
      alertsInMemory: this.alerts.length
    };
  }

  getDashboardSummary() {
    const last24h = Date.now() - 86400000;
    const last1h = Date.now() - 3600000;
    
    const recentEvents = this.events.filter(e => new Date(e.timestamp).getTime() > last24h);
    const recentAlerts = this.alerts.filter(a => new Date(a.timestamp).getTime() > last24h);
    
    return {
      events: {
        last24h: recentEvents.length,
        last1h: this.events.filter(e => new Date(e.timestamp).getTime() > last1h).length,
        bySeverity: {
          critical: recentEvents.filter(e => e.severity === 'critical').length,
          high: recentEvents.filter(e => e.severity === 'high').length,
          medium: recentEvents.filter(e => e.severity === 'medium').length,
          low: recentEvents.filter(e => e.severity === 'low').length,
          info: recentEvents.filter(e => e.severity === 'info').length
        },
        bySource: recentEvents.reduce((acc, e) => { acc[e.source] = (acc[e.source] || 0) + 1; return acc; }, {})
      },
      alerts: {
        total: recentAlerts.length,
        new: recentAlerts.filter(a => a.status === 'new').length,
        acknowledged: recentAlerts.filter(a => a.status === 'acknowledged').length,
        closed: recentAlerts.filter(a => a.status === 'closed').length,
        bySeverity: {
          critical: recentAlerts.filter(a => a.severity === 'critical').length,
          high: recentAlerts.filter(a => a.severity === 'high').length,
          medium: recentAlerts.filter(a => a.severity === 'medium').length,
          low: recentAlerts.filter(a => a.severity === 'low').length
        }
      },
      topAttackers: this.getTopAttackers(recentEvents, 5),
      topRules: this.getTopTriggeredRules(recentAlerts, 5),
      timeline: this.getEventTimeline(recentEvents)
    };
  }

  getTopAttackers(events, limit = 10) {
    const attackEvents = events.filter(e => 
      ['auth_failure', 'firewall_block', 'sql_injection', 'xss', 'path_traversal'].includes(e.eventType)
    );
    const ipCounts = {};
    attackEvents.forEach(e => { if (e.sourceIP) ipCounts[e.sourceIP] = (ipCounts[e.sourceIP] || 0) + 1; });
    return Object.entries(ipCounts).sort((a, b) => b[1] - a[1]).slice(0, limit).map(([ip, count]) => ({ ip, count }));
  }

  getTopTriggeredRules(alerts, limit = 5) {
    const ruleCounts = {};
    alerts.forEach(a => { ruleCounts[a.ruleName] = (ruleCounts[a.ruleName] || 0) + 1; });
    return Object.entries(ruleCounts).sort((a, b) => b[1] - a[1]).slice(0, limit).map(([rule, count]) => ({ rule, count }));
  }

  getEventTimeline(events) {
    const timeline = {};
    const now = new Date();
    for (let i = 23; i >= 0; i--) {
      const hour = new Date(now.getTime() - i * 3600000);
      timeline[hour.toISOString().slice(0, 13)] = { events: 0, alerts: 0 };
    }
    events.forEach(e => {
      const key = new Date(e.timestamp).toISOString().slice(0, 13);
      if (timeline[key]) timeline[key].events++;
    });
    return Object.entries(timeline).map(([hour, data]) => ({ hour, ...data }));
  }

  addCorrelationRule(rule) {
    const id = rule.id || 'CUSTOM_' + Date.now();
    const newRule = { id, name: rule.name, description: rule.description || '', category: rule.category || 'custom',
      severity: rule.severity || 'medium', conditions: rule.conditions, enabled: true, createdAt: new Date() };
    this.correlationRules.push(newRule);
    this.saveState();
    return newRule;
  }

  removeCorrelationRule(ruleId) {
    const index = this.correlationRules.findIndex(r => r.id === ruleId);
    if (index !== -1) { this.correlationRules.splice(index, 1); this.saveState(); return true; }
    return false;
  }

  getCorrelationRules() { return this.correlationRules; }

  search(query, options = {}) {
    const { limit = 100, timeRange = '24h' } = options;
    const timeMs = { '1h': 3600000, '24h': 86400000, '7d': 604800000, '30d': 2592000000 }[timeRange] || 86400000;
    const since = Date.now() - timeMs;
    const queryLower = query.toLowerCase();
    
    return this.events
      .filter(e => new Date(e.timestamp).getTime() > since)
      .filter(e => 
        e.message?.toLowerCase().includes(queryLower) ||
        e.sourceIP?.includes(query) ||
        e.user?.toLowerCase().includes(queryLower) ||
        e.eventType?.toLowerCase().includes(queryLower)
      )
      .slice(0, limit);
  }

  exportEvents(options = {}) {
    const { format = 'json', timeRange = '24h' } = options;
    const timeMs = { '1h': 3600000, '24h': 86400000, '7d': 604800000 }[timeRange] || 86400000;
    const since = Date.now() - timeMs;
    const events = this.events.filter(e => new Date(e.timestamp).getTime() > since);
    
    if (format === 'csv') {
      const headers = 'timestamp,eventType,severity,source,sourceIP,user,message\n';
      const rows = events.map(e => 
        '"' + e.timestamp + '","' + e.eventType + '","' + e.severity + '","' + e.source + '","' + (e.sourceIP || '') + '","' + (e.user || '') + '","' + (e.message || '').replace(/"/g, '""') + '"'
      ).join('\n');
      return headers + rows;
    }
    return JSON.stringify(events, null, 2);
  }

  saveState() {
    try {
      const state = { alerts: this.alerts.slice(0, 500), stats: this.stats, lastSaved: new Date() };
      fs.writeFileSync(path.join(this.dataDir, 'siem_state.json'), JSON.stringify(state, null, 2));
    } catch (error) { console.error('[SIEM] Failed to save state:', error.message); }
  }

  loadState() {
    try {
      const stateFile = path.join(this.dataDir, 'siem_state.json');
      if (fs.existsSync(stateFile)) {
        const state = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
        this.alerts = state.alerts || [];
        this.stats = { ...this.stats, ...state.stats };
        console.log('[SIEM] Loaded ' + this.alerts.length + ' alerts from disk');
      }
    } catch (error) { console.error('[SIEM] Failed to load state:', error.message); }
  }

  startMonitoring(intervalMs = 30000) {
    if (this.monitorInterval) clearInterval(this.monitorInterval);
    this.monitorInterval = setInterval(async () => {
      try { await this.collectEvents({ maxLines: 200 }); } 
      catch (error) { console.error('[SIEM] Monitoring error:', error.message); }
    }, intervalMs);
    console.log('[SIEM] Started monitoring (interval: ' + intervalMs + 'ms)');
  }

  stopMonitoring() {
    if (this.monitorInterval) { clearInterval(this.monitorInterval); this.monitorInterval = null; console.log('[SIEM] Stopped monitoring'); }
  }
}

module.exports = SIEMEngine;
