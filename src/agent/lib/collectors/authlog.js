const fs = require("fs");

function tailLines(file, n = 2000) {
  try {
    const content = fs.readFileSync(file, "utf-8");
    const lines = content.split("\n");
    return lines.slice(Math.max(0, lines.length - n));
  } catch (_) {
    return [];
  }
}

async function collectAuthLogSignals() {
  const file = "/var/log/auth.log";
  const lines = tailLines(file, 3000);

  const alerts = [];

  const failed = lines.filter((l) => /Failed password|authentication failure|Invalid user/i.test(l));
  const accepted = lines.filter((l) => /Accepted (password|publickey)/i.test(l));

  if (failed.length >= 50) {
    alerts.push({
      type: "SSH_BRUTE_FORCE_SPIKE",
      severity: "medium",
      message: `พบความพยายาม login ผิดพลาดจำนวนมาก (${failed.length} ครั้งใน log ล่าสุด)`,
      count: failed.length,
      source: file,
    });
  }

  if (accepted.length > 0) {
    alerts.push({
      type: "SSH_LOGIN_SUCCESS",
      severity: "low",
      message: `พบการ login สำเร็จ ${accepted.length} ครั้งใน log ล่าสุด (ตรวจ IP ว่าคุณเป็นคนทำหรือไม่)`,
      count: accepted.length,
      source: file,
    });
  }

  return {
    source: fs.existsSync(file) ? file : null,
    counts: { failed: failed.length, accepted: accepted.length },
    sample: { failed: failed.slice(-5), accepted: accepted.slice(-5) },
    alerts,
  };
}

module.exports = { collectAuthLogSignals };
