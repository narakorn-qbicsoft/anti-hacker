const fs = require("fs");
const path = require("path");

function ensureDir(filePath) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
}

function writeSnapshot(outPath, data) {
  ensureDir(outPath);
  const tmp = `${outPath}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, outPath);
}

function appendAlert(alertsPath, alert) {
  ensureDir(alertsPath);
  fs.appendFileSync(alertsPath, `${JSON.stringify(alert)}\n`);
}

module.exports = { writeSnapshot, appendAlert };
