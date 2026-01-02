/**
 * File Integrity Monitor
 * Monitor critical system files for unauthorized changes
 */

const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { run } = require('./run');

// Critical files to monitor
const CRITICAL_FILES = [
  '/etc/passwd',
  '/etc/shadow',
  '/etc/sudoers',
  '/etc/ssh/sshd_config',
  '/etc/crontab',
  '/root/.ssh/authorized_keys',
  '/root/.bashrc',
  '/root/.profile',
];

// Directories to watch for new executables
const WATCH_DIRS = [
  '/tmp',
  '/dev/shm',
  '/var/tmp',
  '/run/shm',
];

const STATE_FILE = '/var/lib/anti-hacker/file-integrity-state.json';

function getFileHash(filepath) {
  try {
    const content = fs.readFileSync(filepath);
    return crypto.createHash('sha256').update(content).digest('hex');
  } catch (e) {
    return null;
  }
}

function getFileStat(filepath) {
  try {
    const stat = fs.statSync(filepath);
    return {
      size: stat.size,
      mtime: stat.mtime.toISOString(),
      mode: stat.mode,
      uid: stat.uid,
      gid: stat.gid,
    };
  } catch (e) {
    return null;
  }
}

function loadState() {
  try {
    if (fs.existsSync(STATE_FILE)) {
      return JSON.parse(fs.readFileSync(STATE_FILE, 'utf-8'));
    }
  } catch (e) {}
  return { files: {}, lastScan: null };
}

function saveState(state) {
  try {
    const dir = path.dirname(STATE_FILE);
    if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));
  } catch (e) {}
}

function scanDirectory(dir) {
  const executables = [];
  try {
    const files = fs.readdirSync(dir);
    for (const file of files) {
      const filepath = path.join(dir, file);
      try {
        const stat = fs.statSync(filepath);
        // Check if executable
        if (stat.isFile() && (stat.mode & 0o111)) {
          executables.push({
            path: filepath,
            size: stat.size,
            mtime: stat.mtime.toISOString(),
            executable: true,
          });
        }
      } catch (e) {}
    }
  } catch (e) {}
  return executables;
}

async function collectFileSignals() {
  const alerts = [];
  const state = loadState();
  const newState = { files: {}, lastScan: new Date().toISOString() };
  
  const modified = [];
  const created = [];
  const deleted = [];

  // Check critical files
  for (const filepath of CRITICAL_FILES) {
    const hash = getFileHash(filepath);
    const stat = getFileStat(filepath);
    
    if (hash) {
      newState.files[filepath] = { hash, stat };
      
      // Compare with previous state
      if (state.files[filepath]) {
        if (state.files[filepath].hash !== hash) {
          modified.push({
            path: filepath,
            oldHash: state.files[filepath].hash,
            newHash: hash,
            stat,
          });
          
          alerts.push({
            type: 'CRITICAL_FILE_MODIFIED',
            severity: 'critical',
            message: `�� ไฟล์ระบบสำคัญถูกแก้ไข: ${filepath}`,
            details: { filepath, oldHash: state.files[filepath].hash, newHash: hash },
          });
        }
      }
    } else if (state.files[filepath]) {
      deleted.push({ path: filepath });
      alerts.push({
        type: 'CRITICAL_FILE_DELETED',
        severity: 'critical',
        message: `🚨 ไฟล์ระบบสำคัญถูกลบ: ${filepath}`,
        details: { filepath },
      });
    }
  }

  // Scan for executables in watched directories
  const allExecutables = [];
  for (const dir of WATCH_DIRS) {
    const execs = scanDirectory(dir);
    allExecutables.push(...execs);
    
    for (const exec of execs) {
      // Alert on new executables
      if (!state.files[exec.path]) {
        created.push(exec);
        
        alerts.push({
          type: 'NEW_EXECUTABLE',
          severity: 'high',
          message: `⚠️ พบไฟล์ executable ใหม่: ${exec.path}`,
          details: exec,
        });
      }
      
      newState.files[exec.path] = {
        hash: getFileHash(exec.path),
        stat: exec,
      };
    }
  }

  // Check for suspicious cron entries
  const cronOutput = run('cat /etc/crontab 2>/dev/null; for f in /etc/cron.d/*; do cat "$f" 2>/dev/null; done; crontab -l 2>/dev/null');
  const suspiciousCron = [];
  
  const cronLines = cronOutput.split('\n');
  for (const line of cronLines) {
    if (line.trim().startsWith('#') || !line.trim()) continue;
    
    // Check for suspicious patterns in cron
    if (/\/(tmp|dev\/shm)\//i.test(line) ||
        /curl|wget.*\|.*sh/i.test(line) ||
        /base64.*decode/i.test(line)) {
      suspiciousCron.push(line);
      
      alerts.push({
        type: 'SUSPICIOUS_CRON',
        severity: 'high',
        message: `⚠️ พบ cron entry น่าสงสัย`,
        details: { line },
      });
    }
  }

  // Check for new users with shell access
  const passwdContent = fs.readFileSync('/etc/passwd', 'utf-8').split('\n');
  const usersWithShell = passwdContent
    .filter(l => /(bash|sh|zsh)$/.test(l))
    .map(l => {
      const parts = l.split(':');
      return { user: parts[0], uid: parts[2], home: parts[5], shell: parts[6] };
    });

  // Check for users with UID 0 (root)
  for (const user of usersWithShell) {
    if (user.uid === '0' && user.user !== 'root' && user.user !== 'moo') {
      alerts.push({
        type: 'SUSPICIOUS_ROOT_USER',
        severity: 'critical',
        message: `🚨 พบ user มี UID 0 (root): ${user.user}`,
        details: user,
      });
    }
  }

  // Check SSH authorized_keys for changes
  const sshKeyFiles = [
    '/root/.ssh/authorized_keys',
    ...usersWithShell.map(u => `${u.home}/.ssh/authorized_keys`),
  ];

  for (const keyFile of sshKeyFiles) {
    if (fs.existsSync(keyFile)) {
      const hash = getFileHash(keyFile);
      if (state.files[keyFile] && state.files[keyFile].hash !== hash) {
        alerts.push({
          type: 'SSH_KEY_MODIFIED',
          severity: 'high',
          message: `⚠️ SSH authorized_keys ถูกแก้ไข: ${keyFile}`,
          details: { keyFile },
        });
      }
      newState.files[keyFile] = { hash };
    }
  }

  // Save new state
  saveState(newState);

  return {
    modified,
    created,
    deleted,
    executables: allExecutables,
    suspiciousCron,
    usersWithShell,
    alerts,
  };
}

module.exports = { collectFileSignals };
