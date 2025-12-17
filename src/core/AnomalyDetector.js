// AI-Powered Anomaly Detection Engine
const { exec } = require('child_process');
const util = require('util');
const execPromise = util.promisify(exec);

class AnomalyDetector {
  constructor() {
    this.baseline = {
      cpu: { mean: 0, std: 10, samples: [] },
      memory: { mean: 0, std: 10, samples: [] },
      connections: { mean: 0, std: 5, samples: [] },
      processCount: { mean: 0, std: 10, samples: [] },
      diskIO: { mean: 0, std: 100, samples: [] }
    };
    this.anomalyThreshold = 2.5; // Z-score threshold
    this.maxSamples = 100;
    this.alerts = [];
    this.lastAnalysis = null;
    
    // Start background learning
    this.startLearning();
  }
  
  async startLearning() {
    setInterval(() => this.collectSample(), 5000);
    console.log('[AI] Anomaly Detector started - learning baseline...');
  }
  
  async collectSample() {
    try {
      const metrics = await this.getSystemMetrics();
      
      // Add to samples
      Object.keys(metrics).forEach(key => {
        if (this.baseline[key]) {
          this.baseline[key].samples.push(metrics[key]);
          if (this.baseline[key].samples.length > this.maxSamples) {
            this.baseline[key].samples.shift();
          }
          
          // Recalculate mean and std
          const samples = this.baseline[key].samples;
          if (samples.length >= 10) {
            this.baseline[key].mean = samples.reduce((a, b) => a + b, 0) / samples.length;
            const variance = samples.reduce((a, b) => a + Math.pow(b - this.baseline[key].mean, 2), 0) / samples.length;
            this.baseline[key].std = Math.sqrt(variance) || 1;
          }
        }
      });
    } catch (err) {
      console.error('[AI] Sample collection error:', err.message);
    }
  }
  
  async getSystemMetrics() {
    const metrics = {};
    
    try {
      // CPU usage
      const cpuResult = await execPromise("top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | cut -d'%' -f1");
      metrics.cpu = parseFloat(cpuResult.stdout.trim()) || 0;
      
      // Memory usage
      const memResult = await execPromise("free | grep Mem | awk '{print ($3/$2)*100}'");
      metrics.memory = parseFloat(memResult.stdout.trim()) || 0;
      
      // Network connections
      const connResult = await execPromise("ss -tun | wc -l");
      metrics.connections = parseInt(connResult.stdout.trim()) || 0;
      
      // Process count
      const procResult = await execPromise("ps aux | wc -l");
      metrics.processCount = parseInt(procResult.stdout.trim()) || 0;
      
      // Disk I/O (simplified)
      const ioResult = await execPromise("cat /proc/diskstats | awk '{io+=$4+$8} END {print io}'");
      metrics.diskIO = parseInt(ioResult.stdout.trim()) || 0;
      
    } catch (err) {
      // Return defaults on error
      metrics.cpu = metrics.cpu || 0;
      metrics.memory = metrics.memory || 0;
      metrics.connections = metrics.connections || 0;
      metrics.processCount = metrics.processCount || 0;
      metrics.diskIO = metrics.diskIO || 0;
    }
    
    return metrics;
  }
  
  calculateZScore(value, mean, std) {
    if (std === 0) return 0;
    return (value - mean) / std;
  }
  
  async analyzeSystem() {
    const metrics = await this.getSystemMetrics();
    const analysis = {
      timestamp: new Date().toISOString(),
      metrics: {},
      anomalies: [],
      overallAnomaly: 0,
      baselineSamples: Math.min(...Object.values(this.baseline).map(b => b.samples.length))
    };
    
    let anomalyScore = 0;
    
    Object.keys(metrics).forEach(key => {
      if (this.baseline[key]) {
        const zScore = this.calculateZScore(metrics[key], this.baseline[key].mean, this.baseline[key].std);
        const isAnomaly = Math.abs(zScore) > this.anomalyThreshold;
        
        analysis.metrics[key] = {
          current: metrics[key],
          mean: this.baseline[key].mean,
          std: this.baseline[key].std,
          zScore: zScore,
          isAnomaly: isAnomaly
        };
        
        if (isAnomaly) {
          anomalyScore += Math.abs(zScore) * 10;
          analysis.anomalies.push({
            metric: key,
            value: metrics[key],
            expected: this.baseline[key].mean,
            zScore: zScore,
            severity: Math.abs(zScore) > 3 ? 'high' : 'medium'
          });
        }
      }
    });
    
    analysis.overallAnomaly = Math.min(anomalyScore, 100);
    this.lastAnalysis = analysis;
    
    return analysis;
  }
  
  getInsights() {
    return this.lastAnalysis || {
      timestamp: new Date().toISOString(),
      metrics: {},
      anomalies: [],
      overallAnomaly: 0,
      baselineSamples: 0
    };
  }
  
  async detectAnomalies() {
    const analysis = await this.analyzeSystem();
    return analysis.anomalies;
  }
  
  async predictThreats() {
    const analysis = await this.analyzeSystem();
    const predictions = [];
    
    // Predict based on anomalies
    if (analysis.metrics.cpu?.isAnomaly && analysis.metrics.cpu.zScore > 2) {
      predictions.push({
        type: 'CPU Spike Attack',
        probability: Math.min(90, 50 + analysis.metrics.cpu.zScore * 10),
        reason: 'Unusual CPU usage detected - possible crypto mining or DDoS'
      });
    }
    
    if (analysis.metrics.connections?.isAnomaly && analysis.metrics.connections.zScore > 2) {
      predictions.push({
        type: 'Connection Flood',
        probability: Math.min(90, 50 + analysis.metrics.connections.zScore * 10),
        reason: 'Unusual number of network connections - possible DDoS or port scan'
      });
    }
    
    if (analysis.metrics.processCount?.isAnomaly && analysis.metrics.processCount.zScore > 2) {
      predictions.push({
        type: 'Process Injection',
        probability: Math.min(90, 50 + analysis.metrics.processCount.zScore * 10),
        reason: 'Unusual number of processes - possible malware activity'
      });
    }
    
    if (analysis.metrics.memory?.isAnomaly && analysis.metrics.memory.zScore > 2) {
      predictions.push({
        type: 'Memory Exhaustion',
        probability: Math.min(90, 50 + analysis.metrics.memory.zScore * 10),
        reason: 'Unusual memory usage - possible memory leak or attack'
      });
    }
    
    return predictions;
  }
}

module.exports = AnomalyDetector;
