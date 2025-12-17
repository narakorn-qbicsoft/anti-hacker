const { collectAuthLogSignals } = require("./authlog");
const { collectFail2banSignals } = require("./fail2ban");
const { collectProcessSignals } = require("./process");
const { collectPortsSignals } = require("./ports");

async function collectAll() {
  const alerts = [];

  const auth = await collectAuthLogSignals();
  alerts.push(...(auth.alerts || []));

  const f2b = await collectFail2banSignals();
  alerts.push(...(f2b.alerts || []));

  const proc = await collectProcessSignals();
  alerts.push(...(proc.alerts || []));

  const ports = await collectPortsSignals();
  alerts.push(...(ports.alerts || []));

  return { auth, fail2ban: f2b, process: proc, ports, alerts };
}

module.exports = { collectAll };
