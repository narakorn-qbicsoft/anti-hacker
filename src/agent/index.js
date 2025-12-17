#!/usr/bin/env node

/**
 * anti-hacker agent
 * - Collects system/security signals and writes JSON snapshots.
 * - Designed for production: best-effort, low overhead.
 */

const fs = require("fs");
const os = require("os");
const { Command } = require("commander");
const { collectAll } = require("./lib/collectors");
const { writeSnapshot, appendAlert } = require("./lib/store");

const program = new Command();

program
  .name("anti-hacker-agent")
  .option("--watch", "run continuously")
  .option("--interval <seconds>", "watch interval", "30")
  .option("--out <path>", "state output path", "/var/lib/anti-hacker/state.json")
  .option("--alerts <path>", "alerts jsonl output path", "/var/lib/anti-hacker/alerts.jsonl");

program.parse(process.argv);
const opts = program.opts();

async function tick() {
  const startedAt = new Date().toISOString();
  const hostname = os.hostname();

  const result = await collectAll();
  const snapshot = { startedAt, hostname, result };

  writeSnapshot(opts.out, snapshot);

  const alerts = (result.alerts || []).filter((a) => ["critical", "high"].includes(a.severity));
  for (const a of alerts) {
    appendAlert(opts.alerts, { ts: new Date().toISOString(), ...a });
  }
}

async function main() {
  const intervalSec = Math.max(5, parseInt(opts.interval, 10) || 30);

  if (opts.watch) {
    await tick();
    setInterval(() => {
      tick().catch(() => {});
    }, intervalSec * 1000);
    return;
  }

  await tick();
}

main().catch((err) => {
  try {
    fs.writeFileSync("/tmp/anti-hacker-agent.last-error", String(err && err.stack ? err.stack : err));
  } catch (_) {}
  process.exitCode = 1;
});
