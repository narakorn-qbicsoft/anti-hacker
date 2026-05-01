/**
 * Advanced Threat Detection Collector
 * ตรวจจับ multi-layer malware และ persistence mechanisms
 * 
 * Features:
 * 1. PostgreSQL RCE Detection
 * 2. Docker Container Security
 * 3. Watchdog/Respawner Detection
 * 4. C2 Communication Detection
 * 5. UPX Packed Binary Detection
 */

const { execSync } = require('child_process');
const fs = require('fs');
const path = require('path');

// Known malicious patterns
const MALICIOUS_PATTERNS = {
  // C2 servers (add more as discovered)
  c2Servers: [
    '45.131.184.34',
    '185.154.53.',
    '194.87.139.',
    '45.9.148.',
    '45.137.155.',
  ],
  
  // Miner process names disguised as legit software
  disguisedMiners: [
    '/tmp/mysql',
    '/tmp/java',
    '/tmp/nginx', 
    '/tmp/apache',
    '/tmp/httpd',
    '/tmp/redis',
    '/tmp/postgres',
    '/tmp/node',
    '/tmp/python',
    '/dev/shm/',
  ],
  
  // Malware file signatures (first bytes)
  upxSignature: 'UPX!',
  elfSignature: '\x7fELF',
  
  // Suspicious cron patterns
  cronPatterns: [
    /\/tmp\//,
    /\/dev\/shm\//,
    /base64.*-d/,
    /curl.*\|.*sh/,
    /wget.*\|.*sh/,
    /\.\w+\s+startup/,  // .update startup pattern
  ],
  
  // PostgreSQL attack patterns
  pgAttackPatterns: [
    /COPY.*FROM PROGRAM/i,
    /base64.*-d.*bash/i,
    /DROP TABLE.*tests.*CREATE TABLE.*tests/i,
  ],
};

function run(cmd) {
  try {
    return execSync(cmd, { encoding: 'utf8', timeout: 30000 }).trim();
  } catch (e) {
    return '';
  }
}

// ==========================================
// 1. DETECT POSTGRESQL RCE ATTACKS
// ==========================================
async function detectPostgresRCE() {
  const alerts = [];
  
  try {
    // Check Docker PostgreSQL logs for attack patterns
    const containers = run("docker ps --format '{{.Names}}' 2>/dev/null").split('\n').filter(Boolean);
    
    for (const container of containers) {
      if (container.includes('postgres') || container.includes('_db')) {
        const logs = run(`docker logs --tail 100 ${container} 2>&1`);
        
        for (const pattern of MALICIOUS_PATTERNS.pgAttackPatterns) {
          if (pattern.test(logs)) {
            // Count attack frequency
            const matches = logs.match(/COPY.*FROM PROGRAM/gi) || [];
            
            alerts.push({
              type: 'POSTGRESQL_RCE_ATTACK',
              severity: 'critical',
              message: `🚨 PostgreSQL container "${container}" ถูกโจมตี COPY FROM PROGRAM! (${matches.length} ครั้ง)`,
              details: {
                container,
                attackCount: matches.length,
                pattern: pattern.toString(),
              },
              autoAction: 'restart_container',
            });
            
            // Auto-action: Kill malware in container
            run(`docker exec ${container} pkill -9 init 2>/dev/null`);
            run(`docker exec ${container} pkill -9 mysql 2>/dev/null`);
            run(`docker exec ${container} rm -f /tmp/init /tmp/mysql 2>/dev/null`);
            
            break;
          }
        }
      }
    }
  } catch (e) {}
  
  return alerts;
}

// ==========================================
// 2. DETECT MULTI-LAYER WATCHDOG PROCESSES
// ==========================================
async function detectWatchdogMalware() {
  const alerts = [];
  
  try {
    // Find processes with multiple "init" instances from same parent
    const psOutput = run('ps aux --forest 2>/dev/null');
    const lines = psOutput.split('\n');
    
    // Count init processes per user (excluding PID 1)
    const initCounts = {};
    const suspiciousInits = [];
    
    for (const line of lines) {
      // Match processes named "init" but not PID 1
      if (/\binit\b/.test(line) && !/^\s*root\s+1\s/.test(line)) {
        const parts = line.split(/\s+/);
        const user = parts[0];
        const pid = parts[1];
        const cmd = parts.slice(10).join(' ');
        
        // Check if in /tmp or /dev/shm
        if (cmd.includes('/tmp/') || cmd.includes('/dev/shm/')) {
          suspiciousInits.push({ user, pid, cmd });
        }
        
        initCounts[user] = (initCounts[user] || 0) + 1;
      }
    }
    
    // Multiple init processes = watchdog malware
    for (const [user, count] of Object.entries(initCounts)) {
      if (count >= 2 && user !== 'root') {
        alerts.push({
          type: 'WATCHDOG_MALWARE_DETECTED',
          severity: 'critical',
          message: `🔍 พบ Watchdog Malware! User "${user}" มี ${count} init processes (ผิดปกติ)`,
          details: {
            user,
            initCount: count,
            suspiciousProcesses: suspiciousInits,
          },
          autoAction: 'kill_processes',
        });
        
          // Auto-kill (skip protected apps)
          const PROTECTED_RE = [/AI-Document/i, /AI-Chat-Demo/i, /ai-addproduct/i];
          for (const proc of suspiciousInits) {
            if (PROTECTED_RE.some(re => re.test(proc.cmd))) continue;
            run(`kill -9 ${proc.pid} 2>/dev/null`);
          }
      }
    }
    
  } catch (e) {}
  
  return alerts;
}

// ==========================================
// 3. DETECT C2 COMMUNICATIONS
// ==========================================
async function detectC2Communication() {
  const alerts = [];
  
  try {
    // Check active connections to known C2 servers
    const connections = run('ss -tnp 2>/dev/null');
    
    for (const c2 of MALICIOUS_PATTERNS.c2Servers) {
      if (connections.includes(c2)) {
        const matchingLines = connections.split('\n').filter(l => l.includes(c2));
        
        alerts.push({
          type: 'C2_COMMUNICATION_DETECTED',
          severity: 'critical',
          message: `🚨 พบการติดต่อ C2 Server: ${c2}`,
          details: {
            c2Server: c2,
            connections: matchingLines,
          },
          autoAction: 'block_ip',
        });
        
        // Auto-block
        run(`ufw deny from ${c2} 2>/dev/null`);
        run(`ufw deny to ${c2} 2>/dev/null`);
      }
    }
    
    // Check for suspicious outbound connections on common C2 ports
    const c2Ports = ['4444', '5555', '6666', '7777', '8888', '9999', '1337'];
    for (const port of c2Ports) {
      const suspiciousConns = connections.split('\n').filter(l => 
        l.includes(`ESTAB`) && l.includes(`:${port}`)
      );
      
      if (suspiciousConns.length > 0) {
        alerts.push({
          type: 'SUSPICIOUS_OUTBOUND_CONNECTION',
          severity: 'high',
          message: `⚠️ พบ connection ออกพอร์ต ${port} (อาจเป็น C2)`,
          details: {
            port,
            connections: suspiciousConns,
          },
        });
      }
    }
    
  } catch (e) {}
  
  return alerts;
}

// ==========================================
// 4. DETECT UPX PACKED BINARIES IN /tmp
// ==========================================
async function detectPackedBinaries() {
  const alerts = [];
  const suspiciousPaths = ['/tmp', '/dev/shm', '/var/tmp'];
  
  try {
    for (const dir of suspiciousPaths) {
      if (!fs.existsSync(dir)) continue;
      
      const files = run(`find ${dir} -type f -executable 2>/dev/null`).split('\n').filter(Boolean);
      
      for (const file of files) {
        try {
          // Read first 4 bytes to check for UPX
          const fd = fs.openSync(file, 'r');
          const buffer = Buffer.alloc(100);
          fs.readSync(fd, buffer, 0, 100, 0);
          fs.closeSync(fd);
          
          const header = buffer.toString('utf8', 0, 100);
          
          // Check for UPX signature
          if (header.includes('UPX!') || header.includes('UPX')) {
            const fileSize = fs.statSync(file).size;
            const fileSizeMB = (fileSize / 1024 / 1024).toFixed(2);
            
            alerts.push({
              type: 'UPX_PACKED_BINARY',
              severity: 'critical',
              message: `🔴 พบไฟล์ UPX packed ที่ ${file} (${fileSizeMB}MB) - มักเป็น Malware!`,
              details: {
                file,
                size: fileSize,
                sizeMB: fileSizeMB,
              },
              autoAction: 'remove_file',
            });
            
            // Auto-remove
            fs.unlinkSync(file);
          }
          
          // Check for ELF binaries (potential miners)
          if (buffer[0] === 0x7f && buffer.toString('utf8', 1, 4) === 'ELF') {
            const fileSize = fs.statSync(file).size;
            
            // Large ELF in /tmp is suspicious
            if (fileSize > 1000000) { // > 1MB
              alerts.push({
                type: 'SUSPICIOUS_BINARY',
                severity: 'high',
                message: `⚠️ พบ binary ขนาดใหญ่ใน ${dir}: ${file}`,
                details: {
                  file,
                  size: fileSize,
                },
              });
            }
          }
          
        } catch (e) {}
      }
    }
    
  } catch (e) {}
  
  return alerts;
}

// ==========================================
// 5. DETECT EXPOSED DATABASE PORTS
// ==========================================
async function detectExposedDatabases() {
  const alerts = [];
  const dbPorts = {
    '5432': 'PostgreSQL',
    '5433': 'PostgreSQL',
    '5434': 'PostgreSQL',
    '3306': 'MySQL',
    '27017': 'MongoDB',
    '6379': 'Redis',
  };
  
  try {
    const listening = run('ss -tlnp 2>/dev/null');
    
    for (const [port, dbName] of Object.entries(dbPorts)) {
      // Check if port is listening on 0.0.0.0 (all interfaces)
      const regex = new RegExp(`0\\.0\\.0\\.0:${port}|:::${port}`);
      
      if (regex.test(listening)) {
        alerts.push({
          type: 'DATABASE_EXPOSED_TO_INTERNET',
          severity: 'critical',
          message: `🔴 ${dbName} port ${port} เปิดให้ทุกคนเข้าถึง! ควร bind เฉพาะ 127.0.0.1`,
          details: {
            database: dbName,
            port,
          },
          autoAction: 'notify_admin',
        });
      }
    }
    
  } catch (e) {}
  
  return alerts;
}

// ==========================================
// 6. DETECT DOCKER CONTAINER INFECTIONS
// ==========================================
async function detectDockerInfections() {
  const alerts = [];
  
  try {
    const containers = run("docker ps -q 2>/dev/null").split('\n').filter(Boolean);
    
    for (const containerId of containers) {
      const containerName = run(`docker inspect --format='{{.Name}}' ${containerId} 2>/dev/null`).replace(/^\//, '');
      
      // Check for malware files in /tmp (actual executable files, not just names)
      const tmpFiles = run(`docker exec ${containerId} find /tmp -maxdepth 1 -type f -executable 2>/dev/null`).split('\n').filter(Boolean);
      
      for (const pattern of MALICIOUS_PATTERNS.disguisedMiners) {
        const filename = path.basename(pattern);
        const fullPath = '/tmp/' + filename;
        // Only flag if there's an actual executable file in /tmp
        if (tmpFiles.includes(fullPath)) {
          alerts.push({
            type: 'DOCKER_CONTAINER_INFECTED',
            severity: 'critical',
            message: `��🔴 Container "${containerName}" ติด malware: ${filename}`,
            details: {
              containerId: containerId.substring(0, 12),
              containerName,
              malwareFile: filename,
            },
            autoAction: 'clean_container',
          });
          
          // Auto-clean
          run(`docker exec ${containerId} pkill -9 ${filename} 2>/dev/null`);
          run(`docker exec ${containerId} rm -f /tmp/${filename} 2>/dev/null`);
          run(`docker exec ${containerId} rm -f /tmp/init 2>/dev/null`);
        }
      }
      
      // Check for high CPU processes
      const topOutput = run(`docker exec ${containerId} ps aux --sort=-%cpu 2>/dev/null | head -5`);
      const lines = topOutput.split('\n').slice(1);
      
      for (const line of lines) {
        const parts = line.split(/\s+/);
        if (parts.length >= 3) {
          const cpu = parseFloat(parts[2]);
          const cmd = parts.slice(10).join(' ');
          
          // Skip system/monitoring commands (false positives)
          if (cmd.includes('ps aux') || cmd.includes('top') || 
              cmd.includes('htop') || cmd.includes('grep') ||
              cmd.length < 5) {
            continue;
          }
          
          if (cpu > 80) {
            alerts.push({
              type: 'DOCKER_HIGH_CPU_PROCESS',
              severity: 'high',
              message: `🐳⚠️ Container "${containerName}" มี process ใช้ CPU ${cpu}%`,
              details: {
                containerName,
                cpu,
                command: cmd.substring(0, 100),
              },
            });
          }
        }
      }
    }
    
  } catch (e) {}
  
  return alerts;
}

// ==========================================
// MAIN COLLECTOR
// ==========================================
async function collectAdvancedThreats() {
  const allAlerts = [];
  
  // Run all detections in parallel
  const [
    pgAlerts,
    watchdogAlerts,
    c2Alerts,
    packedAlerts,
    exposedDbAlerts,
    dockerAlerts,
  ] = await Promise.all([
    detectPostgresRCE(),
    detectWatchdogMalware(),
    detectC2Communication(),
    detectPackedBinaries(),
    detectExposedDatabases(),
    detectDockerInfections(),
  ]);
  
  allAlerts.push(...pgAlerts);
  allAlerts.push(...watchdogAlerts);
  allAlerts.push(...c2Alerts);
  allAlerts.push(...packedAlerts);
  allAlerts.push(...exposedDbAlerts);
  allAlerts.push(...dockerAlerts);
  
  return {
    alerts: allAlerts,
    summary: {
      totalThreats: allAlerts.length,
      critical: allAlerts.filter(a => a.severity === 'critical').length,
      high: allAlerts.filter(a => a.severity === 'high').length,
    },
  };
}

module.exports = { collectAdvancedThreats };
