/**
 * Crontab Security Collector
 * ตรวจสอบ crontab ที่น่าสงสัย
 */

const { execSync } = require('child_process');
const fs = require('fs');

// Suspicious patterns in crontab (fixed to avoid false positives)
const SUSPICIOUS_PATTERNS = [
  /\/tmp\/[a-z]/i,                 // Commands from /tmp (not just /tmp/)
  /\/dev\/shm\//i,                 // Commands from /dev/shm
  /curl.*\|.*sh/i,                 // curl | sh pattern
  /wget.*\|.*sh/i,                 // wget | sh pattern
  /base64.*-d/i,                   // base64 decode
  /\.(update|config|cache|hidden)\s/i, // Hidden files with space after
  /\bxmrig\b|\bminerd\b|\bcryptominer\b|\bstratum\+tcp/i, // Mining keywords (word boundary)
  /nc\s+-e|bash\s+-i/i,           // Reverse shell
];

function isSuspiciousCronLine(line) {
  if (!line || line.startsWith('#')) return null;
  
  for (const pattern of SUSPICIOUS_PATTERNS) {
    if (pattern.test(line)) {
      return { pattern: pattern.toString(), line: line.substring(0, 200) };
    }
  }
  return null;
}

async function collectCrontabSignals() {
  const alerts = [];
  const suspiciousCrons = [];
  
  try {
    // Check user crontabs
    const crontabDir = '/var/spool/cron/crontabs';
    if (fs.existsSync(crontabDir)) {
      for (const file of fs.readdirSync(crontabDir)) {
        try {
          const content = fs.readFileSync(`${crontabDir}/${file}`, 'utf8');
          for (const line of content.split('\n')) {
            const suspicious = isSuspiciousCronLine(line);
            if (suspicious) {
              suspiciousCrons.push({ user: file, ...suspicious });
            }
          }
        } catch (e) {}
      }
    }
    
    // Check /etc/cron.d/
    const cronD = '/etc/cron.d';
    if (fs.existsSync(cronD)) {
      for (const file of fs.readdirSync(cronD)) {
        try {
          const content = fs.readFileSync(`${cronD}/${file}`, 'utf8');
          for (const line of content.split('\n')) {
            const suspicious = isSuspiciousCronLine(line);
            if (suspicious) {
              suspiciousCrons.push({ user: 'system', file: `${cronD}/${file}`, ...suspicious });
            }
          }
        } catch (e) {}
      }
    }
    
  } catch (e) {}
  
  if (suspiciousCrons.length > 0) {
    alerts.push({
      type: 'SUSPICIOUS_CRONTAB',
      severity: 'critical',
      message: `🚨 พบ Crontab น่าสงสัย ${suspiciousCrons.length} รายการ!`,
      details: suspiciousCrons
    });
  }
  
  return { suspiciousCrons, alerts };
}

module.exports = { collectCrontabSignals };
