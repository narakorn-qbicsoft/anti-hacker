const { run } = require('./run');

function parseTopCpu(output) {
  const lines = output.split('\n').filter(Boolean);
  // ps output isn't guaranteed to have a stable header across distros.
  // Keep a small slice to stay low-overhead.
  const rows = lines.map((l) => l.trim()).filter(Boolean);
  return rows.slice(0, 10);
}

function isSelfNoise(psRow) {
  // Exclude obvious self/admin noise.
  const patterns = [
    /\/home\/tom\/anti-hacker\//i,
    /\bnode\b.*\/home\/tom\/anti-hacker\//i,
    /\bps\s+aux\b/i,
    /\bsudo\b\s+/i,
    /\b(systemctl|journalctl|tail|cat|grep|less|more)\b\s+/i,
    /unattended-upgrade/i,
    /\.vscode-server\//i,
  ];
  return patterns.some((re) => re.test(psRow));
}

function parseCpuFromPsAuxRow(row) {
  // ps aux columns: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
  const parts = row.split(/\s+/);
  const cpu = parseFloat(parts[2]);
  return Number.isFinite(cpu) ? cpu : null;
}

async function collectProcessSignals() {
  const alerts = [];

  // Low overhead process snapshot: top cpu
  const top = run('ps aux --sort=-%cpu | head -n 12');
  const topRows = parseTopCpu(top);

  const rowsForDetection = topRows.filter((r) => !isSelfNoise(r));

  // High CPU pressure (this is what broke SFTP before).
  const highCpu = rowsForDetection.filter((r) => {
    const cpu = parseCpuFromPsAuxRow(r);
    return cpu !== null && cpu >= 80;
  });

  if (highCpu.length > 0) {
    alerts.push({
      type: 'HIGH_CPU_USAGE',
      severity: 'high',
      message: `พบ process ใช้ CPU สูงผิดปกติ (${highCpu.length} รายการ)`,
      sample: highCpu.slice(0, 5),
    });
  }

  // Strong miner hints by commandline
  const minerHints = /(xmrig|randomx|stratum\+tcp|kdevtmpfsi|kinsing)/i;
  const minerMatches = rowsForDetection.filter((r) => minerHints.test(r));
  if (minerMatches.length > 0) {
    alerts.push({
      type: 'MINER_HINT_PROCESS',
      severity: 'critical',
      message: `พบคำใบ้ miner ในชื่อ/คำสั่ง process (${minerMatches.length} รายการ)`,
      sample: minerMatches.slice(0, 5),
    });
  }

  // quick load average signal – helps explain SFTP issues
  const load = run('cat /proc/loadavg 2>/dev/null');
  const loadParts = load.split(' ').slice(0, 3);

  return {
    topCpu: topRows,
    loadavg: loadParts.length === 3 ? loadParts : null,
    alerts,
  };
}

module.exports = { collectProcessSignals };
