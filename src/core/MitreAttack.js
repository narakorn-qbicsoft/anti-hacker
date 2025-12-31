/**
 * MitreAttack - MITRE ATT&CK Framework Mapping
 * Map detected threats to MITRE ATT&CK techniques
 * @version 5.2.0
 */

const fs = require('fs');
const path = require('path');

class MitreAttack {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/mitre');
    this.ensureDir();
    
    // MITRE ATT&CK Techniques Database
    this.techniques = {
      // Initial Access
      'T1190': { name: 'Exploit Public-Facing Application', tactic: 'Initial Access', description: 'Adversaries exploit vulnerabilities in internet-facing systems' },
      'T1133': { name: 'External Remote Services', tactic: 'Initial Access', description: 'Adversaries use external remote services (VPN, SSH) for access' },
      'T1078': { name: 'Valid Accounts', tactic: 'Initial Access', description: 'Adversaries use compromised credentials' },
      
      // Execution
      'T1059': { name: 'Command and Scripting Interpreter', tactic: 'Execution', description: 'Adversaries abuse command interpreters' },
      'T1059.001': { name: 'PowerShell', tactic: 'Execution', description: 'Adversaries use PowerShell for execution' },
      'T1059.004': { name: 'Unix Shell', tactic: 'Execution', description: 'Adversaries use Unix shell for execution' },
      'T1053': { name: 'Scheduled Task/Job', tactic: 'Execution', description: 'Adversaries use scheduled tasks for persistence' },
      'T1053.003': { name: 'Cron', tactic: 'Execution', description: 'Adversaries use cron for persistence' },
      
      // Persistence
      'T1136': { name: 'Create Account', tactic: 'Persistence', description: 'Adversaries create accounts for persistence' },
      'T1136.001': { name: 'Local Account', tactic: 'Persistence', description: 'Adversaries create local accounts' },
      'T1547': { name: 'Boot or Logon Autostart Execution', tactic: 'Persistence', description: 'Adversaries configure to execute during boot' },
      'T1547.001': { name: 'Registry Run Keys', tactic: 'Persistence', description: 'Adversaries use registry run keys' },
      'T1098': { name: 'Account Manipulation', tactic: 'Persistence', description: 'Adversaries modify accounts for persistence' },
      
      // Privilege Escalation
      'T1548': { name: 'Abuse Elevation Control Mechanism', tactic: 'Privilege Escalation', description: 'Adversaries bypass UAC or sudo' },
      'T1548.003': { name: 'Sudo and Sudo Caching', tactic: 'Privilege Escalation', description: 'Adversaries abuse sudo' },
      'T1068': { name: 'Exploitation for Privilege Escalation', tactic: 'Privilege Escalation', description: 'Adversaries exploit vulnerabilities for privilege escalation' },
      
      // Defense Evasion
      'T1070': { name: 'Indicator Removal', tactic: 'Defense Evasion', description: 'Adversaries delete logs and artifacts' },
      'T1070.002': { name: 'Clear Linux or Mac System Logs', tactic: 'Defense Evasion', description: 'Adversaries clear system logs' },
      'T1027': { name: 'Obfuscated Files or Information', tactic: 'Defense Evasion', description: 'Adversaries obfuscate payloads' },
      'T1014': { name: 'Rootkit', tactic: 'Defense Evasion', description: 'Adversaries use rootkits to hide' },
      'T1055': { name: 'Process Injection', tactic: 'Defense Evasion', description: 'Adversaries inject code into processes' },
      
      // Credential Access
      'T1110': { name: 'Brute Force', tactic: 'Credential Access', description: 'Adversaries brute force credentials' },
      'T1110.001': { name: 'Password Guessing', tactic: 'Credential Access', description: 'Adversaries guess passwords' },
      'T1110.003': { name: 'Password Spraying', tactic: 'Credential Access', description: 'Adversaries spray common passwords' },
      'T1552': { name: 'Unsecured Credentials', tactic: 'Credential Access', description: 'Adversaries search for credentials in files' },
      'T1552.001': { name: 'Credentials In Files', tactic: 'Credential Access', description: 'Adversaries find credentials in config files' },
      
      // Discovery
      'T1082': { name: 'System Information Discovery', tactic: 'Discovery', description: 'Adversaries gather system information' },
      'T1083': { name: 'File and Directory Discovery', tactic: 'Discovery', description: 'Adversaries enumerate files' },
      'T1057': { name: 'Process Discovery', tactic: 'Discovery', description: 'Adversaries list running processes' },
      'T1049': { name: 'System Network Connections Discovery', tactic: 'Discovery', description: 'Adversaries list network connections' },
      
      // Lateral Movement
      'T1021': { name: 'Remote Services', tactic: 'Lateral Movement', description: 'Adversaries use remote services to move' },
      'T1021.004': { name: 'SSH', tactic: 'Lateral Movement', description: 'Adversaries use SSH for lateral movement' },
      
      // Collection
      'T1005': { name: 'Data from Local System', tactic: 'Collection', description: 'Adversaries collect data from local system' },
      'T1560': { name: 'Archive Collected Data', tactic: 'Collection', description: 'Adversaries archive data before exfil' },
      
      // Command and Control
      'T1571': { name: 'Non-Standard Port', tactic: 'Command and Control', description: 'Adversaries use non-standard ports for C2' },
      'T1572': { name: 'Protocol Tunneling', tactic: 'Command and Control', description: 'Adversaries tunnel C2 through other protocols' },
      'T1090': { name: 'Proxy', tactic: 'Command and Control', description: 'Adversaries use proxies for C2' },
      'T1105': { name: 'Ingress Tool Transfer', tactic: 'Command and Control', description: 'Adversaries download tools after initial access' },
      
      // Exfiltration
      'T1041': { name: 'Exfiltration Over C2 Channel', tactic: 'Exfiltration', description: 'Adversaries exfiltrate over C2' },
      'T1048': { name: 'Exfiltration Over Alternative Protocol', tactic: 'Exfiltration', description: 'Adversaries exfiltrate over alternative protocols' },
      
      // Impact
      'T1496': { name: 'Resource Hijacking', tactic: 'Impact', description: 'Adversaries hijack resources for crypto mining' },
      'T1489': { name: 'Service Stop', tactic: 'Impact', description: 'Adversaries stop services' },
      'T1485': { name: 'Data Destruction', tactic: 'Impact', description: 'Adversaries destroy data' }
    };

    // Threat to MITRE mapping
    this.threatMapping = {
      'crypto_miner': ['T1496', 'T1059.004', 'T1105'],
      'reverse_shell': ['T1059.004', 'T1571', 'T1572'],
      'ssh_brute_force': ['T1110', 'T1110.001', 'T1021.004'],
      'rootkit': ['T1014', 'T1547', 'T1070'],
      'privilege_escalation': ['T1548', 'T1548.003', 'T1068'],
      'unauthorized_user': ['T1136', 'T1136.001', 'T1078'],
      'suspicious_process': ['T1059', 'T1059.004', 'T1057'],
      'file_modification': ['T1070', 'T1027', 'T1005'],
      'network_scan': ['T1049', 'T1046', 'T1082'],
      'data_exfiltration': ['T1041', 'T1048', 'T1560'],
      'persistence': ['T1053', 'T1053.003', 'T1547'],
      'credential_theft': ['T1552', 'T1552.001', 'T1003'],
      'container_escape': ['T1611', 'T1068', 'T1548'],
      'fileless_malware': ['T1055', 'T1059', 'T1027']
    };

    this.detections = [];
    this.loadDetections();
  }

  ensureDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
  }

  loadDetections() {
    try {
      const file = path.join(this.dataDir, 'detections.json');
      if (fs.existsSync(file)) {
        this.detections = JSON.parse(fs.readFileSync(file, 'utf8'));
      }
    } catch (e) {}
  }

  saveDetections() {
    try {
      const file = path.join(this.dataDir, 'detections.json');
      fs.writeFileSync(file, JSON.stringify(this.detections.slice(-1000), null, 2));
    } catch (e) {}
  }

  // Map a threat to MITRE ATT&CK
  mapThreat(threat) {
    const type = threat.type?.toLowerCase().replace(/[^a-z_]/g, '_') || 'unknown';
    const techniqueIds = this.threatMapping[type] || [];
    
    const techniques = techniqueIds.map(id => ({
      id,
      ...this.techniques[id]
    })).filter(t => t.name);

    const detection = {
      id: Date.now().toString(36),
      timestamp: new Date().toISOString(),
      threat: {
        type: threat.type,
        severity: threat.severity,
        details: threat.details
      },
      mitre: {
        techniques,
        tactics: [...new Set(techniques.map(t => t.tactic))]
      }
    };

    this.detections.unshift(detection);
    this.saveDetections();

    return detection;
  }

  // Get technique by ID
  getTechnique(id) {
    return this.techniques[id] ? { id, ...this.techniques[id] } : null;
  }

  // Get all techniques
  getAllTechniques() {
    return Object.entries(this.techniques).map(([id, data]) => ({
      id,
      ...data
    }));
  }

  // Get techniques by tactic
  getTechniquesByTactic(tactic) {
    return this.getAllTechniques().filter(t => 
      t.tactic.toLowerCase() === tactic.toLowerCase()
    );
  }

  // Get all tactics
  getTactics() {
    return [...new Set(Object.values(this.techniques).map(t => t.tactic))];
  }

  // Get detection history
  getDetections(limit = 50) {
    return this.detections.slice(0, limit);
  }

  // Get statistics
  getStats() {
    const tacticCounts = {};
    const techniqueCounts = {};

    this.detections.forEach(d => {
      d.mitre?.techniques?.forEach(t => {
        techniqueCounts[t.id] = (techniqueCounts[t.id] || 0) + 1;
        tacticCounts[t.tactic] = (tacticCounts[t.tactic] || 0) + 1;
      });
    });

    return {
      totalDetections: this.detections.length,
      totalTechniques: Object.keys(this.techniques).length,
      topTechniques: Object.entries(techniqueCounts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10)
        .map(([id, count]) => ({ id, name: this.techniques[id]?.name, count })),
      topTactics: Object.entries(tacticCounts)
        .sort((a, b) => b[1] - a[1])
        .map(([tactic, count]) => ({ tactic, count })),
      lastDetection: this.detections[0]?.timestamp
    };
  }

  // Generate MITRE ATT&CK Navigator layer
  generateNavigatorLayer() {
    const techniqueCounts = {};
    this.detections.forEach(d => {
      d.mitre?.techniques?.forEach(t => {
        techniqueCounts[t.id] = (techniqueCounts[t.id] || 0) + 1;
      });
    });

    const maxCount = Math.max(...Object.values(techniqueCounts), 1);

    return {
      name: 'Anti-Hacker Detections',
      version: '4.5',
      domain: 'enterprise-attack',
      description: 'MITRE ATT&CK techniques detected by Anti-Hacker',
      techniques: Object.entries(techniqueCounts).map(([id, count]) => ({
        techniqueID: id,
        score: Math.round((count / maxCount) * 100),
        color: count > 5 ? '#ff0000' : count > 2 ? '#ff6600' : '#ffcc00',
        comment: `Detected ${count} times`
      })),
      gradient: {
        colors: ['#ffffff', '#ffcc00', '#ff6600', '#ff0000'],
        minValue: 0,
        maxValue: 100
      }
    };
  }
}

module.exports = MitreAttack;
