/**
 * AttackSimulator - Attack Simulation (Red Team)
 * จำลองการโจมตีทดสอบระบบ
 * @version 5.3.0
 */

const fs = require('fs');
const path = require('path');
const { execSync } = require('child_process');

class AttackSimulator {
  constructor() {
    this.dataDir = path.join(__dirname, '../../data/simulations');
    this.ensureDir();
    this.simulations = [];
    this.running = false;
  }

  ensureDir() {
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
  }

  // Available attack simulations
  getAvailableTests() {
    return [
      {
        id: 'port_scan',
        name: 'Port Scan Detection',
        description: 'Test if system detects port scanning',
        category: 'reconnaissance',
        risk: 'low',
        mitre: 'T1046'
      },
      {
        id: 'brute_force',
        name: 'Brute Force Simulation',
        description: 'Simulate failed login attempts',
        category: 'credential-access',
        risk: 'medium',
        mitre: 'T1110'
      },
      {
        id: 'suspicious_process',
        name: 'Suspicious Process Creation',
        description: 'Create suspicious looking process',
        category: 'execution',
        risk: 'low',
        mitre: 'T1059'
      },
      {
        id: 'file_creation',
        name: 'Suspicious File Creation',
        description: 'Create files in sensitive locations',
        category: 'persistence',
        risk: 'low',
        mitre: 'T1105'
      },
      {
        id: 'outbound_connection',
        name: 'Suspicious Outbound Connection',
        description: 'Attempt connection to suspicious port',
        category: 'command-and-control',
        risk: 'medium',
        mitre: 'T1071'
      },
      {
        id: 'privilege_check',
        name: 'Privilege Escalation Check',
        description: 'Check for SUID binaries and sudo misconfig',
        category: 'privilege-escalation',
        risk: 'low',
        mitre: 'T1548'
      },
      {
        id: 'dns_exfil',
        name: 'DNS Exfiltration Test',
        description: 'Test DNS-based data exfiltration detection',
        category: 'exfiltration',
        risk: 'low',
        mitre: 'T1048'
      },
      {
        id: 'crypto_miner',
        name: 'Crypto Miner Signature',
        description: 'Create process with mining-like behavior',
        category: 'impact',
        risk: 'low',
        mitre: 'T1496'
      }
    ];
  }

  // Run a simulation
  async runSimulation(testId) {
    const test = this.getAvailableTests().find(t => t.id === testId);
    if (!test) {
      return { success: false, error: 'Unknown test' };
    }

    if (this.running) {
      return { success: false, error: 'Another simulation is running' };
    }

    this.running = true;
    const startTime = Date.now();
    const simulation = {
      id: Date.now().toString(36),
      testId,
      testName: test.name,
      category: test.category,
      mitre: test.mitre,
      startTime: new Date().toISOString(),
      status: 'running',
      results: []
    };

    try {
      switch (testId) {
        case 'port_scan':
          simulation.results = await this.simulatePortScan();
          break;
        case 'brute_force':
          simulation.results = await this.simulateBruteForce();
          break;
        case 'suspicious_process':
          simulation.results = await this.simulateSuspiciousProcess();
          break;
        case 'file_creation':
          simulation.results = await this.simulateFileCreation();
          break;
        case 'outbound_connection':
          simulation.results = await this.simulateOutboundConnection();
          break;
        case 'privilege_check':
          simulation.results = await this.simulatePrivilegeCheck();
          break;
        case 'dns_exfil':
          simulation.results = await this.simulateDNSExfil();
          break;
        case 'crypto_miner':
          simulation.results = await this.simulateCryptoMiner();
          break;
      }

      simulation.status = 'completed';
      simulation.endTime = new Date().toISOString();
      simulation.duration = Date.now() - startTime;
      simulation.detected = simulation.results.some(r => r.detected);
      
    } catch (e) {
      simulation.status = 'error';
      simulation.error = e.message;
    }

    this.simulations.unshift(simulation);
    this.saveResults(simulation);
    this.running = false;

    return simulation;
  }

  // Simulate port scan
  async simulatePortScan() {
    const results = [];
    const ports = [21, 22, 23, 80, 443, 3306, 5432, 6379, 27017];
    
    for (const port of ports) {
      try {
        execSync(`timeout 1 bash -c "echo >/dev/tcp/localhost/${port}" 2>/dev/null`, { encoding: 'utf8' });
        results.push({ port, status: 'open', detected: false });
      } catch (e) {
        results.push({ port, status: 'closed', detected: false });
      }
    }
    
    // Mark as potentially detected if fail2ban or other IDS picked it up
    return results;
  }

  // Simulate brute force
  async simulateBruteForce() {
    const results = [];
    
    // Generate failed login simulation (don't actually attempt)
    for (let i = 0; i < 5; i++) {
      results.push({
        attempt: i + 1,
        user: 'testuser',
        timestamp: new Date().toISOString(),
        detected: false,
        note: 'Simulated failed login (logged only)'
      });
    }

    // Check if auth.log is being monitored
    try {
      const authLog = fs.existsSync('/var/log/auth.log');
      results.push({
        check: 'auth_log_exists',
        detected: authLog,
        note: authLog ? 'Auth log is present' : 'No auth log found'
      });
    } catch (e) {}

    return results;
  }

  // Simulate suspicious process
  async simulateSuspiciousProcess() {
    const results = [];
    
    // Check for commonly monitored process names
    const suspiciousNames = ['nc', 'ncat', 'netcat', 'socat', 'python', 'perl'];
    
    for (const name of suspiciousNames) {
      try {
        const exists = execSync(`which ${name} 2>/dev/null || echo ""`, { encoding: 'utf8' });
        results.push({
          tool: name,
          available: !!exists.trim(),
          detected: false,
          note: exists.trim() ? `${name} is available` : `${name} not found`
        });
      } catch (e) {}
    }

    return results;
  }

  // Simulate file creation
  async simulateFileCreation() {
    const results = [];
    const testFile = path.join(this.dataDir, '.test_simulation_file');
    
    try {
      // Create test file
      fs.writeFileSync(testFile, 'test simulation file');
      results.push({
        action: 'create_file',
        path: testFile,
        success: true,
        detected: false
      });
      
      // Check if file integrity monitoring caught it
      // (Would need FIM integration)
      
      // Cleanup
      fs.unlinkSync(testFile);
      results.push({
        action: 'delete_file',
        path: testFile,
        success: true
      });
    } catch (e) {
      results.push({
        action: 'create_file',
        error: e.message,
        detected: false
      });
    }

    return results;
  }

  // Simulate outbound connection
  async simulateOutboundConnection() {
    const results = [];
    
    // Check if common suspicious ports are blocked
    const suspiciousPorts = [4444, 5555, 6666, 8888];
    
    for (const port of suspiciousPorts) {
      results.push({
        port,
        check: 'outbound_block_test',
        note: `Would attempt connection to port ${port}`,
        detected: false
      });
    }

    // Check firewall status
    try {
      const ufw = execSync('sudo ufw status 2>/dev/null | head -1', { encoding: 'utf8' });
      results.push({
        check: 'firewall_status',
        status: ufw.trim(),
        detected: ufw.includes('active')
      });
    } catch (e) {}

    return results;
  }

  // Check for privilege escalation vectors
  async simulatePrivilegeCheck() {
    const results = [];
    
    // Check SUID binaries
    try {
      const suid = execSync('find /usr/bin -perm -4000 2>/dev/null | head -10', { encoding: 'utf8' });
      const suidBins = suid.trim().split('\n').filter(Boolean);
      results.push({
        check: 'suid_binaries',
        count: suidBins.length,
        examples: suidBins.slice(0, 5),
        detected: true
      });
    } catch (e) {}

    // Check sudo configuration
    try {
      const sudo = execSync('sudo -l 2>/dev/null | grep -c NOPASSWD || echo 0', { encoding: 'utf8' });
      results.push({
        check: 'sudo_nopasswd',
        found: parseInt(sudo) > 0,
        detected: true,
        note: parseInt(sudo) > 0 ? 'NOPASSWD sudo found' : 'No NOPASSWD sudo'
      });
    } catch (e) {}

    return results;
  }

  // Simulate DNS exfiltration
  async simulateDNSExfil() {
    const results = [];
    
    // Just check DNS monitoring capability
    results.push({
      check: 'dns_monitoring',
      note: 'DNS exfiltration simulation (query only)',
      detected: false
    });

    // Check if DNS logs are captured
    try {
      const dnsLogs = fs.existsSync('/var/log/syslog');
      results.push({
        check: 'dns_logging',
        available: dnsLogs,
        detected: dnsLogs
      });
    } catch (e) {}

    return results;
  }

  // Simulate crypto miner behavior
  async simulateCryptoMiner() {
    const results = [];
    
    // Check CPU-intensive process detection
    results.push({
      check: 'high_cpu_detection',
      note: 'Would spawn high-CPU process',
      detected: false
    });

    // Check for mining pool blocking
    const pools = ['pool.minexmr.com', 'xmr.pool.minergate.com'];
    for (const pool of pools) {
      results.push({
        check: 'pool_block',
        domain: pool,
        note: 'Check if mining pool is blocked',
        detected: false
      });
    }

    return results;
  }

  // Save results
  saveResults(simulation) {
    try {
      const file = path.join(this.dataDir, `sim_${simulation.id}.json`);
      fs.writeFileSync(file, JSON.stringify(simulation, null, 2));
    } catch (e) {}
  }

  // Get simulation history
  getHistory(limit = 20) {
    return this.simulations.slice(0, limit);
  }

  // Get stats
  getStats() {
    return {
      totalSimulations: this.simulations.length,
      detected: this.simulations.filter(s => s.detected).length,
      notDetected: this.simulations.filter(s => !s.detected).length,
      byCategory: this.simulations.reduce((acc, s) => {
        acc[s.category] = (acc[s.category] || 0) + 1;
        return acc;
      }, {}),
      lastRun: this.simulations[0]?.startTime || null
    };
  }

  // Run all tests
  async runAllTests() {
    const tests = this.getAvailableTests();
    const results = [];
    
    for (const test of tests) {
      const result = await this.runSimulation(test.id);
      results.push(result);
      // Small delay between tests
      await new Promise(r => setTimeout(r, 500));
    }

    return {
      testsRun: results.length,
      detected: results.filter(r => r.detected).length,
      results
    };
  }
}

module.exports = AttackSimulator;
