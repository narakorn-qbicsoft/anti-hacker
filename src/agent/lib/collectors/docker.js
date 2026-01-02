/**
 * Docker Security Collector
 * Monitor and secure Docker containers
 */

const { execSync } = require('child_process');

const MINER_PATTERNS = [
  '/tmp/mysql', '/tmp/java', '/tmp/nginx', '/tmp/apache',
  'xmrig', 'minerd', 'kdevtmpfsi', 'kinsing', 'stratum+tcp', 'cryptonight'
];

function run(cmd) {
  try {
    return execSync(cmd, { encoding: 'utf8', timeout: 10000 }).trim();
  } catch (e) {
    return '';
  }
}

async function collectDockerSignals() {
  const alerts = [];
  const infectedContainers = [];
  const containers = [];
  
  try {
    if (!run('which docker 2>/dev/null')) {
      return { alerts, infectedContainers, containers, dockerAvailable: false };
    }
    
    const info = run(`docker ps --format '{{.ID}}|{{.Names}}|{{.Image}}|{{.Status}}' 2>/dev/null`);
    if (!info) return { alerts, infectedContainers, containers, dockerAvailable: true };
    
    for (const line of info.split('\n').filter(Boolean)) {
      const [id, name, image, status] = line.split('|');
      containers.push({ id, name, image, status });
      
      const procs = run(`docker exec ${id} ps aux 2>/dev/null`);
      for (const pattern of MINER_PATTERNS) {
        if (procs.toLowerCase().includes(pattern.toLowerCase())) {
          infectedContainers.push({ id: id.substring(0, 12), name, pattern });
          run(`docker restart ${id} 2>/dev/null`);
          alerts.push({
            type: 'DOCKER_MINER_KILLED',
            severity: 'critical',
            message: `🐳🔪 Killed miner in ${name}`,
            details: { id: id.substring(0, 12), name, pattern }
          });
          break;
        }
      }
    }
  } catch (e) {}
  
  return { containers, infectedContainers, alerts, dockerAvailable: true };
}

module.exports = { collectDockerSignals };
