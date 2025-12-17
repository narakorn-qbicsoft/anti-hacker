const { run } = require("./run");

async function collectPortsSignals() {
  const alerts = [];

  const out = run("ss -lntp 2>/dev/null | head -n 80");

  if (/:9000\b/.test(out)) {
    alerts.push({
      type: "PORT_9000_LISTENING",
      severity: "medium",
      message: "พอร์ต 9000 กลับมาเปิดอีกครั้ง (ตรวจว่าใครเปิด/จำเป็นหรือไม่)",
    });
  }

  const nonStandardSsh = out.split("\n").filter((l) => /sshd/.test(l) && !/:22\b/.test(l));
  if (nonStandardSsh.length > 0) {
    alerts.push({
      type: "NON_STANDARD_SSH_LISTEN",
      severity: "low",
      message: "พบ sshd listen ที่พอร์ตอื่นนอกจาก 22 (ตรวจ config)",
      sample: nonStandardSsh.slice(0, 3),
    });
  }

  return { sample: out ? out.split("\n").slice(0, 15) : [], alerts };
}

module.exports = { collectPortsSignals };
