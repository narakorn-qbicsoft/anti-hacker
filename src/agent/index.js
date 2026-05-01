#!/usr/bin/env node

// 🛡️ Global Error Handlers
process.on('uncaughtException', (err) => {
  console.error('[Agent] ❌ Uncaught Exception:', err.message);
  console.error(err.stack);
  setTimeout(() => process.exit(1), 1000);
});
process.on('unhandledRejection', (reason) => {
  console.error('[Agent] ❌ Unhandled Rejection:', reason);
});
/**
 * Anti-Hacker AI Security Agent
 * Real-time threat detection, analysis, and auto-response
 * 
 * @author AIWebFAZ
 * @version 2.0.0
 * @license MIT
 */

const { collectAll } = require("./lib/collectors");
const { ThreatAnalyzer } = require("./lib/ai/ThreatAnalyzer");
const NotificationService = require("../notifications/NotificationService");
const path = require("path");
const fs = require("fs");

// Load config
const configPath = path.join(__dirname, "../../config/agent.json");
let config = {
  interval: 30000,
  notifications: {
    enabled: true,
    channels: ['console']
  },
  autoResponse: {
    enabled: true,
    killMiners: true,
    blockIPs: false
  },
  ai: {
    threatThreshold: 60,
    autoKillThreshold: 80
  }
};

try {
  if (fs.existsSync(configPath)) {
    config = JSON.parse(fs.readFileSync(configPath, "utf8"));
  }
} catch (e) {
  console.warn("⚠️ Could not load config, using defaults");
}

// Initialize components
const threatAnalyzer = new ThreatAnalyzer();
const notificationService = new NotificationService(config.notifications);

// Stats tracking
const stats = {
  startTime: new Date(),
  scansCompleted: 0,
  threatsDetected: 0,
  threatsBlocked: 0,
  minersKilled: 0
};

// Banner
function showBanner() {
  console.log(`
╔═══════════════════════════════════════════════════════════════╗
║     🛡️  ANTI-HACKER AI SECURITY AGENT v2.0.0  🛡️              ║
║     Real-time Threat Detection & Auto-Response                ║
║     https://github.com/AIWebFAZ/anti-hacker                   ║
╚═══════════════════════════════════════════════════════════════╝
  `);
  console.log("�� Configuration:");
  console.log(`   ├─ Scan Interval: ${config.interval / 1000}s`);
  console.log(`   ├─ Auto-Response: ${config.autoResponse.enabled ? '✅ ENABLED' : '❌ DISABLED'}`);
  console.log(`   ├─ Kill Miners: ${config.autoResponse.killMiners ? '✅ ENABLED' : '❌ DISABLED'}`);
  console.log(`   └─ AI Threshold: ${config.ai.threatThreshold}`);
  console.log("");
}

// Main scan loop
async function runScan() {
  const scanStart = Date.now();
  
  try {
    // Collect all signals
    const signals = await collectAll();
    stats.scansCompleted++;
    
    // Analyze with AI
    const analysis = threatAnalyzer.analyze(signals);
    
    // Process alerts
    if (signals.alerts && signals.alerts.length > 0) {
      stats.threatsDetected += signals.alerts.length;
      
      for (const alert of signals.alerts) {
        // Log alert
        const timestamp = new Date().toISOString();
        console.log(`\n🚨 [${timestamp}] ALERT: ${alert.type}`);
        console.log(`   └─ ${alert.message}`);
        
        // Check if auto-killed
        if (alert.type === 'miner_killed' || alert.type === 'suspicious_killed') {
          stats.minersKilled++;
          stats.threatsBlocked++;
        }
        
        // Send notification for high severity
        if (alert.severity === 'critical' || alert.severity === 'high') {
          await notificationService.send({
            title: `🚨 ${alert.type.toUpperCase()}`,
            message: alert.message,
            severity: alert.severity,
            data: alert
          });
        }
      }
    }
    
    // Log AI analysis summary
    if (analysis.threatLevel > 0) {
      const color = analysis.severity === 'critical' ? '🔴' : 
                    analysis.severity === 'high' ? '🟠' :
                    analysis.severity === 'medium' ? '🟡' : '🟢';
      
      console.log(`\n${color} AI Analysis: Threat Level ${analysis.threatLevel}/100 (${analysis.severity})`);
      
      if (analysis.recommendations.length > 0) {
        console.log("   📋 Recommendations:");
        analysis.recommendations.forEach((rec, i) => {
          console.log(`      ${i + 1}. ${rec}`);
        });
      }
    }
    
    // Log collection errors
    if (signals.errors && signals.errors.length > 0) {
      signals.errors.forEach(err => {
        console.log(`⚠️ Collector error (${err.collector}): ${err.error}`);
      });
    }
    
    const scanTime = Date.now() - scanStart;
    
    // Status line
    const uptime = Math.floor((Date.now() - stats.startTime) / 1000);
    console.log(`\n✅ Scan #${stats.scansCompleted} completed in ${scanTime}ms | Uptime: ${formatUptime(uptime)} | Threats: ${stats.threatsDetected} detected, ${stats.threatsBlocked} blocked`);
    
  } catch (error) {
    console.error("❌ Scan error:", error.message);
    
    // Notify on agent errors
    await notificationService.send({
      title: "⚠️ Agent Error",
      message: `Scan failed: ${error.message}`,
      severity: "high"
    });
  }
}

function formatUptime(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  return `${h}h ${m}m ${s}s`;
}

// Graceful shutdown
process.on('SIGINT', () => {
  console.log("\n\n🛑 Shutting down Anti-Hacker Agent...");
  console.log("📊 Session Statistics:");
  console.log(`   ├─ Scans Completed: ${stats.scansCompleted}`);
  console.log(`   ├─ Threats Detected: ${stats.threatsDetected}`);
  console.log(`   ├─ Threats Blocked: ${stats.threatsBlocked}`);
  console.log(`   └─ Miners Killed: ${stats.minersKilled}`);
  console.log("\n👋 Goodbye! Stay secure!\n");
  process.exit(0);
});

// Start agent
async function main() {
  showBanner();
  
  console.log("🚀 Starting initial scan...\n");
  await runScan();
  
  console.log(`\n⏰ Scheduling scans every ${config.interval / 1000} seconds...\n`);
  setInterval(runScan, config.interval);
}

main().catch(console.error);
