#!/usr/bin/env node

/**
 * anti-hacker report
 * - Human-readable summary for non-technical users
 * - Reads the agent outputs (state.json + alerts.jsonl)
 */

const fs = require('fs');
const { Command } = require('commander');

function safeReadJson(filePath) {
  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    return JSON.parse(raw);
  } catch (_) {
    return null;
  }
}

function safeReadLines(filePath, limit) {
  try {
    const raw = fs.readFileSync(filePath, 'utf-8');
    const lines = raw.split('\n').filter(Boolean);
    return lines.slice(Math.max(0, lines.length - limit));
  } catch (_) {
    return [];
  }
}

function groupBy(arr, keyFn) {
  const m = new Map();
  for (const x of arr) {
    const k = keyFn(x);
    m.set(k, (m.get(k) || 0) + 1);
  }
  return [...m.entries()].sort((a, b) => b[1] - a[1]);
}

function riskBadge(level) {
  if (level === 'CRITICAL') return '[CRITICAL]';
  if (level === 'HIGH') return '[HIGH]';
  if (level === 'MEDIUM') return '[MEDIUM]';
  return '[LOW]';
}

function computeRisk({ critical, high, medium }) {
  const score = Math.min(100, critical * 40 + high * 20 + medium * 8);
  const level = score >= 80 ? 'CRITICAL' : score >= 50 ? 'HIGH' : score >= 20 ? 'MEDIUM' : 'LOW';
  return { score, level };
}

function printLine(s = '') {
  process.stdout.write(`${s}\n`);
}

async function main() {
  const program = new Command();
  program
    .name('anti-hacker-report')
    .option('--state <path>', 'state.json path', '/var/lib/anti-hacker/state.json')
    .option('--alerts <path>', 'alerts.jsonl path', '/var/lib/anti-hacker/alerts.jsonl')
    .option('--last <n>', 'how many alert lines to read', '200')
    .option('--json', 'output as JSON', false);

  program.parse(process.argv);
  const opts = program.opts();
  const lastN = Math.max(1, parseInt(opts.last, 10) || 200);

  const state = safeReadJson(opts.state);
  const alertLines = safeReadLines(opts.alerts, lastN);
  const alerts = alertLines
    .map((l) => {
      try {
        return JSON.parse(l);
      } catch (_) {
        return null;
      }
    })
    .filter(Boolean);

  const critical = alerts.filter((a) => a.severity === 'critical').length;
  const high = alerts.filter((a) => a.severity === 'high').length;
  const medium = alerts.filter((a) => a.severity === 'medium').length;
  const low = alerts.filter((a) => a.severity === 'low').length;

  const risk = computeRisk({ critical, high, medium });
  const topTypes = groupBy(alerts, (a) => a.type).slice(0, 5);

  const fail2ban = state?.result?.fail2ban;
  const auth = state?.result?.auth;
  const ports = state?.result?.ports;
  const proc = state?.result?.process;

  const output = {
    ts: new Date().toISOString(),
    host: state?.hostname || null,
    startedAt: state?.startedAt || null,
    risk,
    counts: { critical, high, medium, low, total: alerts.length },
    topTypes: topTypes.map(([type, count]) => ({ type, count })),
    snapshot: {
      sshFailed: auth?.failedCount ?? null,
      sshAccepted: auth?.acceptedCount ?? null,
      fail2banEnabled: fail2ban?.enabled ?? null,
      fail2banCurrentlyBanned: fail2ban?.status?.currentlyBanned ?? null,
      openPortsCount: ports?.listening?.length ?? null,
      loadavg: proc?.loadavg ?? null,
    },
  };

  if (opts.json) {
    printLine(JSON.stringify(output, null, 2));
    return;
  }

  printLine('==================== anti-hacker รายงานสรุป ====================');
  printLine(`เวลา: ${output.ts}`);
  if (output.host) printLine(`เครื่อง: ${output.host}`);
  if (output.startedAt) printLine(`snapshot เริ่มเก็บ: ${output.startedAt}`);
  printLine('');

  printLine(`ภาพรวมความเสี่ยง: ${riskBadge(risk.level)} score ${risk.score}/100`);
  printLine(`Alerts (ล่าสุด ${lastN} บรรทัด): critical=${critical}, high=${high}, medium=${medium}, low=${low}, รวม=${alerts.length}`);
  printLine('');

  if (topTypes.length) {
    printLine('Top ประเภท alert:');
    for (const [type, count] of topTypes) {
      printLine(`- ${type}: ${count}`);
    }
    printLine('');
  }

  if (auth) {
    printLine('SSH (จาก auth log):');
    if (typeof auth.failedCount === 'number') printLine(`- failed login: ${auth.failedCount}`);
    if (typeof auth.acceptedCount === 'number') printLine(`- login สำเร็จ: ${auth.acceptedCount}`);
    printLine('');
  }

  if (fail2ban) {
    printLine('Fail2ban:');
    printLine(`- enabled: ${fail2ban.enabled ? 'yes' : 'no'}`);
    if (fail2ban.status?.currentlyBanned != null) printLine(`- currently banned: ${fail2ban.status.currentlyBanned}`);
    if (fail2ban.status?.totalBanned != null) printLine(`- total banned: ${fail2ban.status.totalBanned}`);
    printLine('');
  }

  if (ports) {
    printLine('Ports ที่กำลัง LISTEN:');
    if (Array.isArray(ports.listening)) {
      const sample = ports.listening.slice(0, 10);
      printLine(`- พบ ${ports.listening.length} รายการ (แสดงตัวอย่าง ${sample.length})`);
    }
    printLine('');
  }

  if (proc) {
    printLine('System load:');
    if (Array.isArray(proc.loadavg)) printLine(`- loadavg: ${proc.loadavg.join(' ')}`);
    printLine('');
  }

  if (alerts.length) {
    const last = alerts.slice(-5);
    printLine('ตัวอย่าง Alerts ล่าสุด:');
    for (const a of last) {
      printLine(`- [${a.severity}] ${a.type}${a.ts ? ` @ ${a.ts}` : ''}`);
      if (a.message) printLine(`  ${a.message}`);
    }
  } else {
    printLine('ยังไม่มี Alerts ในไฟล์ alerts.jsonl');
  }
}

main().catch((err) => {
  process.stderr.write(String(err && err.stack ? err.stack : err));
  process.stderr.write('\n');
  process.exitCode = 1;
});
