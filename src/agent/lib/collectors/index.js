/**
 * Collectors Index
 * Aggregates all security signal collectors
 */

const { collectAuthLogSignals } = require("./authlog");
const { collectFail2banSignals } = require("./fail2ban");
const { collectProcessSignals } = require("./process");
const { collectPortsSignals } = require("./ports");
const { collectNetworkSignals } = require("./network");
const { collectFileSignals } = require("./files");
const { collectCrontabSignals } = require("./crontab");
const { collectDockerSignals } = require("./docker");
const { collectAdvancedThreats } = require("./advanced-threat");

async function collectAll() {
  const alerts = [];
  const errors = [];

  // Auth Log
  let auth = null;
  try {
    auth = await collectAuthLogSignals();
    alerts.push(...(auth.alerts || []));
  } catch (e) {
    errors.push({ collector: 'auth', error: e.message });
  }

  // Fail2ban
  let f2b = null;
  try {
    f2b = await collectFail2banSignals();
    alerts.push(...(f2b.alerts || []));
  } catch (e) {
    errors.push({ collector: 'fail2ban', error: e.message });
  }

  // Process (with auto-kill miners)
  let proc = null;
  try {
    proc = await collectProcessSignals();
    alerts.push(...(proc.alerts || []));
  } catch (e) {
    errors.push({ collector: 'process', error: e.message });
  }

  // Ports
  let ports = null;
  try {
    ports = await collectPortsSignals();
    alerts.push(...(ports.alerts || []));
  } catch (e) {
    errors.push({ collector: 'ports', error: e.message });
  }

  // Network connections
  let network = null;
  try {
    network = await collectNetworkSignals();
    alerts.push(...(network.alerts || []));
  } catch (e) {
    errors.push({ collector: 'network', error: e.message });
  }

  // File integrity
  let files = null;
  try {
    files = await collectFileSignals();
    alerts.push(...(files.alerts || []));
  } catch (e) {
    errors.push({ collector: 'files', error: e.message });
  }

  // Crontab monitoring
  let crontab = null;
  try {
    crontab = await collectCrontabSignals();
    alerts.push(...(crontab.alerts || []));
  } catch (e) {
    errors.push({ collector: 'crontab', error: e.message });
  }

  // Docker security
  let docker = null;
  try {
    docker = await collectDockerSignals();
    alerts.push(...(docker.alerts || []));
  } catch (e) {
    errors.push({ collector: 'docker', error: e.message });
  }

  // 🆕 Advanced Threat Detection (Multi-layer malware, C2, etc.)
  let advancedThreats = null;
  try {
    advancedThreats = await collectAdvancedThreats();
    alerts.push(...(advancedThreats.alerts || []));
  } catch (e) {
    errors.push({ collector: 'advanced-threat', error: e.message });
  }

  return {
    auth,
    fail2ban: f2b,
    process: proc,
    ports,
    network,
    files,
    crontab,
    docker,
    advancedThreats,
    alerts,
    errors,
    collectedAt: new Date().toISOString(),
  };
}

module.exports = { collectAll };
