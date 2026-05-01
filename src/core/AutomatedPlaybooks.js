/**
 * AutomatedPlaybooks - Automated Incident Response System
 * Pre-defined playbooks for automatic threat response
 * @version 5.2.0
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

class AutomatedPlaybooks {
  constructor(options = {}) {
    this.dataDir = path.join(__dirname, '../../data/playbooks');
    this.ensureDir();
    
    // Dependencies (injected)
    this.firewall = options.firewall;
    this.processMonitor = options.processMonitor;
    this.isolation = options.endpointIsolation;
    this.emailNotifier = options.emailNotifier;
    this.mitreAttack = options.mitreAttack;
    
    this.playbooks = new Map();
    this.executionHistory = [];
    this.enabled = true;
    
    this.initDefaultPlaybooks();
    this.loadState();
  }

  ensureDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
  }

  loadState() {
    try {
      const file = path.join(this.dataDir, 'playbook_state.json');
      if (fs.existsSync(file)) {
        const data = JSON.parse(fs.readFileSync(file, 'utf8'));
        this.executionHistory = data.history || [];
        this.enabled = data.enabled !== false;
      }
    } catch (e) {}
  }

  saveState() {
    try {
      const file = path.join(this.dataDir, 'playbook_state.json');
      fs.writeFileSync(file, JSON.stringify({
        enabled: this.enabled,
        history: this.executionHistory.slice(-500)
      }, null, 2));
    } catch (e) {}
  }

  initDefaultPlaybooks() {
    // Playbook 1: Block Brute Force Attack
    this.playbooks.set('block_bruteforce', {
      id: 'block_bruteforce',
      name: 'Block Brute Force Attack',
      description: 'Automatically block IPs after failed login attempts',
      triggers: ['SSH_BRUTEFORCE', 'AUTH_FAILURE_THRESHOLD'],
      enabled: true,
      severity: ['high', 'critical'],
      actions: [
        { type: 'block_ip', duration: 3600 },
        { type: 'log_event', message: 'Blocked brute force attacker' },
        { type: 'alert', channel: 'email' }
      ]
    });

    // Playbook 2: Isolate Compromised Host
    this.playbooks.set('isolate_compromised', {
      id: 'isolate_compromised',
      name: 'Isolate Compromised Host',
      description: 'Isolate endpoint when malware detected',
      triggers: ['MALWARE_DETECTED', 'ROOTKIT_DETECTED', 'REVERSE_SHELL'],
      enabled: true,
      severity: ['critical'],
      actions: [
        { type: 'isolate_host' },
        { type: 'kill_process' },
        { type: 'snapshot_memory' },
        { type: 'alert', channel: 'email', priority: 'critical' }
      ]
    });

    // Playbook 3: Block Crypto Miner
    this.playbooks.set('block_cryptominer', {
      id: 'block_cryptominer',
      name: 'Block Crypto Miner',
      description: 'Kill crypto mining processes and block pool connections',
      triggers: ['CRYPTO_MINER_DETECTED', 'HIGH_CPU_ANOMALY'],
      enabled: true,
      severity: ['high', 'critical'],
      actions: [
        { type: 'kill_process' },
        { type: 'block_domain', patterns: ['pool', 'xmr', 'monero', 'bitcoin'] },
        { type: 'log_event' },
        { type: 'alert', channel: 'email' }
      ]
    });

    // Playbook 4: Suspicious Network Activity
    this.playbooks.set('suspicious_network', {
      id: 'suspicious_network',
      name: 'Handle Suspicious Network',
      description: 'Respond to suspicious outbound connections',
      triggers: ['C2_COMMUNICATION', 'DATA_EXFILTRATION', 'SUSPICIOUS_DNS'],
      enabled: true,
      severity: ['high', 'critical'],
      actions: [
        { type: 'block_ip' },
        { type: 'block_domain' },
        { type: 'capture_traffic', duration: 60 },
        { type: 'alert', channel: 'email' }
      ]
    });

    // Playbook 5: Privilege Escalation Response
    this.playbooks.set('privilege_escalation', {
      id: 'privilege_escalation',
      name: 'Privilege Escalation Response',
      description: 'Respond to privilege escalation attempts',
      triggers: ['PRIV_ESCALATION', 'SUDO_ABUSE', 'SUID_EXPLOIT'],
      enabled: true,
      severity: ['high', 'critical'],
      actions: [
        { type: 'kill_process' },
        { type: 'lock_user' },
        { type: 'snapshot_memory' },
        { type: 'collect_forensics' },
        { type: 'alert', channel: 'email', priority: 'critical' }
      ]
    });

    // Playbook 6: Ransomware Detection
    this.playbooks.set('ransomware_response', {
      id: 'ransomware_response',
      name: 'Ransomware Response',
      description: 'Emergency response for ransomware detection',
      triggers: ['RANSOMWARE_DETECTED', 'MASS_FILE_ENCRYPTION'],
      enabled: true,
      severity: ['critical'],
      actions: [
        { type: 'isolate_host', immediate: true },
        { type: 'kill_all_suspicious' },
        { type: 'disable_network' },
        { type: 'alert', channel: 'all', priority: 'critical' }
      ]
    });

    // Playbook 7: Web Shell Detection
    this.playbooks.set('webshell_response', {
      id: 'webshell_response',
      name: 'Web Shell Response',
      description: 'Respond to web shell detection',
      triggers: ['WEBSHELL_DETECTED', 'SUSPICIOUS_PHP', 'WEB_BACKDOOR'],
      enabled: true,
      severity: ['high', 'critical'],
      actions: [
        { type: 'quarantine_file' },
        { type: 'block_ip' },
        { type: 'log_event' },
        { type: 'collect_forensics' },
        { type: 'alert', channel: 'email' }
      ]
    });

    // Playbook 8: DDoS Mitigation
    this.playbooks.set('ddos_mitigation', {
      id: 'ddos_mitigation',
      name: 'DDoS Mitigation',
      description: 'Automatic DDoS attack mitigation',
      triggers: ['DDOS_DETECTED', 'SYN_FLOOD', 'UDP_FLOOD'],
      enabled: true,
      severity: ['high', 'critical'],
      actions: [
        { type: 'enable_rate_limit' },
        { type: 'block_ip_range' },
        { type: 'enable_syn_cookies' },
        { type: 'alert', channel: 'email' }
      ]
    });
  }

  // Execute a playbook
  async executePlaybook(playbookId, context) {
    if (!this.enabled) {
      return { success: false, reason: 'Playbooks disabled' };
    }

    const playbook = this.playbooks.get(playbookId);
    if (!playbook) {
      return { success: false, reason: 'Playbook not found' };
    }

    if (!playbook.enabled) {
      return { success: false, reason: 'Playbook disabled' };
    }

    const execution = {
      id: Date.now().toString(36),
      playbookId,
      playbookName: playbook.name,
      timestamp: new Date().toISOString(),
      context,
      actionsExecuted: [],
      status: 'running'
    };

    try {
      for (const action of playbook.actions) {
        const result = await this.executeAction(action, context);
        execution.actionsExecuted.push({
          action: action.type,
          result,
          timestamp: new Date().toISOString()
        });
      }
      
      execution.status = 'completed';
      
      // Map to MITRE ATT&CK
      if (this.mitreAttack && context.threatType) {
        execution.mitreTechniques = this.mitreAttack.mapThreat(context.threatType);
      }

    } catch (error) {
      execution.status = 'failed';
      execution.error = error.message;
    }

    this.executionHistory.unshift(execution);
    this.saveState();

    return execution;
  }

  // Execute single action
  async executeAction(action, context) {
    const results = { action: action.type, success: true };

    switch (action.type) {
      case 'block_ip':
        if (this.firewall && context.sourceIP) {
          this.firewall.blockIP(context.sourceIP, 'Playbook auto-block');
          results.blockedIP = context.sourceIP;
        }
        break;

      case 'kill_process':
        if (context.pid) {
          // 🛡️ OCP Protection - ห้าม kill process ที่มาจาก OCP
          try {
            const { execSync } = require('child_process');
            const pInfo = execSync('ps -p ' + context.pid + ' -o args= 2>/dev/null', { encoding: 'utf-8' }).trim();
            const OCP_PROTECTED = [/AI-Document/i, /AI-Chat-Demo/i, /ai-addproduct/i, /ocp/i, /openshift/i, /crio/i, /kubelet/i, /kube-apiserver/i, /kube-controller/i, /kube-scheduler/i, /etcd/i];
            if (OCP_PROTECTED.some(re => re.test(pInfo))) {
              results.success = false;
              results.error = 'OCP protected process, cannot kill';
              break;
            }
          } catch (e2) {}
          try {
            process.kill(context.pid, 'SIGKILL');
            results.killedPID = context.pid;
          } catch (e) {
            results.success = false;
            results.error = e.message;
          }
        }
        break;

      case 'isolate_host':
        if (this.isolation && context.agentId) {
          this.isolation.isolateEndpoint(context.agentId, 'Playbook isolation');
          results.isolated = context.agentId;
        }
        break;

      case 'quarantine_file':
        if (context.filePath) {
          const quarantine = path.join(this.dataDir, '../quarantine');
          if (!fs.existsSync(quarantine)) {
            fs.mkdirSync(quarantine, { recursive: true });
          }
          const dest = path.join(quarantine, `${Date.now()}_${path.basename(context.filePath)}`);
          try {
            fs.renameSync(context.filePath, dest);
            results.quarantined = dest;
          } catch (e) {
            results.success = false;
            results.error = e.message;
          }
        }
        break;

      case 'alert':
        if (this.emailNotifier && action.channel === 'email') {
          await this.emailNotifier.sendAlert({
            type: 'PLAYBOOK_EXECUTED',
            priority: action.priority || 'high',
            context
          });
          results.alerted = true;
        }
        break;

      case 'log_event':
        results.logged = true;
        break;

      case 'snapshot_memory':
        results.snapshotRequested = true;
        break;

      case 'collect_forensics':
        results.forensicsRequested = true;
        break;

      case 'capture_traffic':
        results.captureRequested = true;
        results.duration = action.duration || 60;
        break;

      case 'enable_rate_limit':
        results.rateLimitEnabled = true;
        break;

      default:
        results.success = false;
        results.error = `Unknown action: ${action.type}`;
    }

    return results;
  }

  // Trigger playbooks based on event
  async onThreatDetected(event) {
    const triggered = [];
    
    for (const [id, playbook] of this.playbooks) {
      if (!playbook.enabled) continue;
      
      // Check if trigger matches
      const triggerMatch = playbook.triggers.some(t => 
        event.type === t || 
        event.threatType === t ||
        (event.category && event.category.toUpperCase().includes(t))
      );
      
      // Check severity
      const severityMatch = playbook.severity.includes(event.severity);
      
      if (triggerMatch && severityMatch) {
        const result = await this.executePlaybook(id, event);
        triggered.push(result);
      }
    }

    return triggered;
  }

  // Get all playbooks
  getPlaybooks() {
    const list = [];
    this.playbooks.forEach((pb, id) => {
      list.push({ ...pb, id });
    });
    return list;
  }

  // Get playbook by ID
  getPlaybook(id) {
    return this.playbooks.get(id);
  }

  // Enable/disable playbook
  togglePlaybook(id, enabled) {
    const pb = this.playbooks.get(id);
    if (pb) {
      pb.enabled = enabled;
      return { success: true, playbook: pb };
    }
    return { success: false, reason: 'Playbook not found' };
  }

  // Get execution history
  getHistory(limit = 50) {
    return this.executionHistory.slice(0, limit);
  }

  // Get stats
  getStats() {
    const total = this.executionHistory.length;
    const completed = this.executionHistory.filter(e => e.status === 'completed').length;
    const failed = this.executionHistory.filter(e => e.status === 'failed').length;

    const byPlaybook = {};
    this.executionHistory.forEach(e => {
      byPlaybook[e.playbookId] = (byPlaybook[e.playbookId] || 0) + 1;
    });

    return {
      enabled: this.enabled,
      totalPlaybooks: this.playbooks.size,
      enabledPlaybooks: [...this.playbooks.values()].filter(p => p.enabled).length,
      executionHistory: {
        total,
        completed,
        failed,
        successRate: total > 0 ? Math.round((completed / total) * 100) : 0
      },
      byPlaybook,
      recentExecutions: this.executionHistory.slice(0, 10)
    };
  }

  // Enable/disable all playbooks
  setEnabled(enabled) {
    this.enabled = enabled;
    this.saveState();
    return { enabled: this.enabled };
  }

  // Create custom playbook
  createPlaybook(config) {
    const id = config.id || `custom_${Date.now()}`;
    const playbook = {
      id,
      name: config.name || 'Custom Playbook',
      description: config.description || '',
      triggers: config.triggers || [],
      enabled: config.enabled !== false,
      severity: config.severity || ['high', 'critical'],
      actions: config.actions || [],
      custom: true
    };

    this.playbooks.set(id, playbook);
    return playbook;
  }

  // Delete custom playbook
  deletePlaybook(id) {
    const pb = this.playbooks.get(id);
    if (pb && pb.custom) {
      this.playbooks.delete(id);
      return { success: true };
    }
    return { success: false, reason: 'Cannot delete built-in playbook' };
  }
}

module.exports = AutomatedPlaybooks;
