const { run } = require('./run');

function parseFail2banStatus(output) {
  const lines = output.split('\n');
  const find = (needle) => lines.find((l) => l.toLowerCase().includes(needle));

  const bannedLine = find('currently banned');
  const totalBannedLine = find('total banned');
  const currentFailedLine = find('currently failed');
  const totalFailedLine = find('total failed');

  const getNum = (line) => {
    if (!line) return null;
    const m = line.match(/:\s*([0-9]+)/);
    return m ? parseInt(m[1], 10) : null;
  };

  return {
    currentlyBanned: getNum(bannedLine),
    totalBanned: getNum(totalBannedLine),
    currentlyFailed: getNum(currentFailedLine),
    totalFailed: getNum(totalFailedLine),
    raw: lines.slice(0, 25),
  };
}

async function collectFail2banSignals() {
  const alerts = [];

  // fail2ban socket is root-only on most systems; the agent runs as user `tom`.
  // Use sudo non-interactively. A dedicated sudoers rule is recommended.
  const out = run('sudo -n fail2ban-client status sshd 2>/dev/null');

  if (!out) {
    alerts.push({
      type: 'FAIL2BAN_UNREADABLE',
      severity: 'low',
      message: 'อ่านสถานะ fail2ban ไม่ได้ (ต้องมีสิทธิ์ root หรือเพิ่ม sudoers สำหรับ fail2ban-client)',
    });
    return { enabled: false, jail: 'sshd', status: null, alerts };
  }

  const status = parseFail2banStatus(out);

  if ((status.currentlyBanned || 0) >= 10) {
    alerts.push({
      type: 'SSH_BRUTE_FORCE_BAN_WAVE',
      severity: 'medium',
      message: `ตอนนี้ fail2ban แบน SSH อยู่ ${(status.currentlyBanned || 0)} IP (อาจมี bot โจมตีหนัก)`,
      count: status.currentlyBanned,
    });
  }

  return { enabled: true, jail: 'sshd', status, alerts };
}

module.exports = { collectFail2banSignals };
