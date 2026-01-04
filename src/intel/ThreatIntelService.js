/**
 * 🌐 Threat Intelligence Service
 * รันเป็น background service อัพเดททุก 6 ชั่วโมง
 */

const ThreatIntel = require('./ThreatIntel');

const intel = new ThreatIntel();

// Start auto-update
intel.startAutoUpdate();

// Graceful shutdown
process.on('SIGINT', () => {
  console.log('\n🌐 Stopping Threat Intelligence...');
  intel.stopAutoUpdate();
  process.exit(0);
});

process.on('SIGTERM', () => {
  console.log('\n🌐 Stopping Threat Intelligence...');
  intel.stopAutoUpdate();
  process.exit(0);
});

console.log('🌐 Threat Intelligence Service running...');
console.log('   - Update interval: 6 hours');
console.log('   - Sources: ' + intel.freeSources.length);
