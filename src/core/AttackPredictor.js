/**
 * AttackPredictor.js - AI-Powered Attack Prediction Engine
 * ทำนายการโจมตีล่วงหน้าด้วย Machine Learning
 * 
 * 🧠 UNIQUE FEATURES (ไม่มีใครมี!):
 * - Pattern Recognition: เรียนรู้ patterns ของ attacker
 * - Time-Series Analysis: วิเคราะห์ trends ของการโจมตี
 * - Behavioral Prediction: ทำนายจาก behavior ที่ผิดปกติ
 * - Attack Chain Detection: จับ multi-stage attacks
 * - Risk Forecasting: พยากรณ์ความเสี่ยง 24-72 ชั่วโมง
 */

const fs = require('fs');
const path = require('path');
const EventEmitter = require('events');
const { execSync } = require('child_process');

class AttackPredictor extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/predictions');
    this.modelDir = path.join(__dirname, '../../data/models');
    
    // Attack patterns database
    this.patterns = new Map();
    this.predictions = [];
    this.historicalData = [];
    
    // Time windows
    this.timeWindows = {
      short: 3600 * 1000,      // 1 hour
      medium: 24 * 3600 * 1000, // 24 hours
      long: 72 * 3600 * 1000    // 72 hours
    };
    
    // Attack signatures & weights
    this.attackSignatures = {
      reconnaissance: {
        patterns: ['port_scan', 'service_probe', 'os_fingerprint', 'user_enum'],
        weight: 0.3,
        nextPhase: 'weaponization'
      },
      weaponization: {
        patterns: ['vuln_scan', 'exploit_attempt', 'payload_download'],
        weight: 0.5,
        nextPhase: 'delivery'
      },
      delivery: {
        patterns: ['phishing', 'drive_by', 'malware_upload', 'watering_hole'],
        weight: 0.7,
        nextPhase: 'exploitation'
      },
      exploitation: {
        patterns: ['buffer_overflow', 'sql_injection', 'rce_attempt', 'lfi_rfi'],
        weight: 0.85,
        nextPhase: 'installation'
      },
      installation: {
        patterns: ['backdoor', 'rootkit', 'persistence', 'cron_job'],
        weight: 0.9,
        nextPhase: 'command_control'
      },
      command_control: {
        patterns: ['c2_beacon', 'reverse_shell', 'encrypted_channel', 'dns_tunnel'],
        weight: 0.95,
        nextPhase: 'actions'
      },
      actions: {
        patterns: ['data_exfil', 'crypto_miner', 'ransomware', 'lateral_movement'],
        weight: 1.0,
        nextPhase: null
      }
    };
    
    // Behavioral baselines
    this.baselines = {
      connections_per_minute: { mean: 10, std: 5 },
      failed_logins_per_hour: { mean: 2, std: 3 },
      new_processes_per_hour: { mean: 5, std: 3 },
      outbound_connections: { mean: 20, std: 10 },
      dns_queries_per_minute: { mean: 5, std: 3 }
    };
    
    // Prediction model state
    this.model = {
      weights: {},
      bias: 0,
      learningRate: 0.01,
      trained: false
    };
    
    // Initialize directories
    [this.dataDir, this.modelDir].forEach(dir => {
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
    });
    
    // Load existing model
    this.loadModel();
    
    console.log('[AttackPredictor] 🧠 AI Attack Prediction Engine initialized');
  }

  /**
   * Record an event for pattern learning
   */
  recordEvent(event) {
    const timestamp = Date.now();
    const enrichedEvent = {
      ...event,
      timestamp,
      hour: new Date().getHours(),
      dayOfWeek: new Date().getDay(),
      features: this.extractFeatures(event)
    };
    
    this.historicalData.push(enrichedEvent);
    
    // Keep only last 7 days of data
    const weekAgo = timestamp - (7 * 24 * 3600 * 1000);
    this.historicalData = this.historicalData.filter(e => e.timestamp > weekAgo);
    
    // Update patterns
    this.updatePatterns(enrichedEvent);
    
    // Check for attack chain
    this.detectAttackChain(enrichedEvent);
    
    return enrichedEvent;
  }

  /**
   * Extract features from event
   */
  extractFeatures(event) {
    const features = {
      // Time features
      isNightTime: new Date().getHours() >= 22 || new Date().getHours() <= 5,
      isWeekend: [0, 6].includes(new Date().getDay()),
      
      // Source features
      isInternalIP: event.sourceIP?.startsWith('192.168.') || 
                    event.sourceIP?.startsWith('10.') ||
                    event.sourceIP?.startsWith('172.'),
      isKnownBadIP: event.reputation === 'malicious',
      
      // Event features
      severity: this.severityToNumber(event.severity),
      category: event.category || 'unknown',
      
      // Behavioral features
      isAnomalous: event.anomalyScore > 2,
      repeatCount: this.getRepeatCount(event),
      
      // Context features
      hasPrivilegedAccess: event.user === 'root' || event.uid === 0,
      targetsCriticalService: ['ssh', 'mysql', 'postgres', 'redis'].includes(event.service)
    };
    
    return features;
  }

  /**
   * Convert severity to number
   */
  severityToNumber(severity) {
    const map = { low: 0.25, medium: 0.5, high: 0.75, critical: 1.0 };
    return map[severity] || 0.5;
  }

  /**
   * Get repeat count for similar events
   */
  getRepeatCount(event) {
    const hourAgo = Date.now() - 3600000;
    return this.historicalData.filter(e => 
      e.timestamp > hourAgo &&
      e.sourceIP === event.sourceIP &&
      e.category === event.category
    ).length;
  }

  /**
   * Update pattern database
   */
  updatePatterns(event) {
    const key = `${event.sourceIP}_${event.category}`;
    
    if (!this.patterns.has(key)) {
      this.patterns.set(key, {
        sourceIP: event.sourceIP,
        category: event.category,
        firstSeen: event.timestamp,
        lastSeen: event.timestamp,
        count: 1,
        events: []
      });
    }
    
    const pattern = this.patterns.get(key);
    pattern.lastSeen = event.timestamp;
    pattern.count++;
    pattern.events.push({
      timestamp: event.timestamp,
      type: event.type,
      severity: event.severity
    });
    
    // Keep last 100 events per pattern
    if (pattern.events.length > 100) {
      pattern.events = pattern.events.slice(-100);
    }
  }

  /**
   * Detect attack chain (Cyber Kill Chain)
   */
  detectAttackChain(event) {
    const sourceIP = event.sourceIP;
    if (!sourceIP) return;
    
    // Get all events from this IP in last 24 hours
    const dayAgo = Date.now() - this.timeWindows.medium;
    const ipEvents = this.historicalData.filter(e => 
      e.sourceIP === sourceIP && e.timestamp > dayAgo
    );
    
    // Map events to attack phases
    const detectedPhases = new Set();
    
    for (const evt of ipEvents) {
      for (const [phase, config] of Object.entries(this.attackSignatures)) {
        if (config.patterns.some(p => 
          evt.type?.includes(p) || 
          evt.category?.includes(p) ||
          evt.description?.toLowerCase().includes(p.replace('_', ' '))
        )) {
          detectedPhases.add(phase);
        }
      }
    }
    
    // Calculate attack progress
    const phases = Object.keys(this.attackSignatures);
    const progress = phases.filter(p => detectedPhases.has(p)).length / phases.length;
    
    if (detectedPhases.size >= 2) {
      const chainAlert = {
        type: 'attack_chain',
        sourceIP,
        phases: Array.from(detectedPhases),
        progress: Math.round(progress * 100),
        severity: progress > 0.5 ? 'critical' : progress > 0.3 ? 'high' : 'medium',
        prediction: this.predictNextPhase(detectedPhases),
        timestamp: new Date().toISOString()
      };
      
      this.emit('attack_chain', chainAlert);
      console.log(`[AttackPredictor] ⚠️ Attack chain detected from ${sourceIP}: ${Array.from(detectedPhases).join(' → ')} (${chainAlert.progress}%)`);
      
      return chainAlert;
    }
    
    return null;
  }

  /**
   * Predict next attack phase
   */
  predictNextPhase(detectedPhases) {
    const phases = Object.keys(this.attackSignatures);
    let latestPhase = null;
    let latestIndex = -1;
    
    for (const phase of detectedPhases) {
      const index = phases.indexOf(phase);
      if (index > latestIndex) {
        latestIndex = index;
        latestPhase = phase;
      }
    }
    
    if (latestPhase && this.attackSignatures[latestPhase].nextPhase) {
      const nextPhase = this.attackSignatures[latestPhase].nextPhase;
      return {
        phase: nextPhase,
        probability: 0.7 + (latestIndex * 0.05),
        expectedPatterns: this.attackSignatures[nextPhase].patterns,
        timeframe: '1-4 hours'
      };
    }
    
    return null;
  }

  /**
   * Run full prediction analysis
   */
  async predict() {
    console.log('[AttackPredictor] Running attack prediction analysis...');
    const startTime = Date.now();
    
    const predictions = {
      timestamp: new Date().toISOString(),
      timeframe: '24-72 hours',
      predictions: [],
      riskScore: 0,
      insights: []
    };
    
    // 1. Analyze time-based patterns
    const timePatterns = this.analyzeTimePatterns();
    if (timePatterns.prediction) {
      predictions.predictions.push(timePatterns.prediction);
    }
    
    // 2. Analyze source IP patterns
    const ipPatterns = this.analyzeIPPatterns();
    predictions.predictions.push(...ipPatterns);
    
    // 3. Analyze behavioral anomalies
    const behavioralPredictions = this.analyzeBehavioralTrends();
    predictions.predictions.push(...behavioralPredictions);
    
    // 4. Detect pre-attack indicators
    const preAttackIndicators = this.detectPreAttackIndicators();
    predictions.predictions.push(...preAttackIndicators);
    
    // 5. Calculate overall risk score
    predictions.riskScore = this.calculateRiskScore(predictions.predictions);
    
    // 6. Generate insights
    predictions.insights = this.generateInsights(predictions);
    
    // 7. Generate recommendations
    predictions.recommendations = this.generateRecommendations(predictions);
    
    predictions.duration = Date.now() - startTime;
    
    // Store prediction
    this.predictions.push(predictions);
    if (this.predictions.length > 100) this.predictions.shift();
    
    // Save to file
    this.savePrediction(predictions);
    
    // Emit if high risk
    if (predictions.riskScore >= 70) {
      this.emit('high_risk', predictions);
      console.log(`[AttackPredictor] 🚨 HIGH RISK PREDICTION: Score ${predictions.riskScore}/100`);
    }
    
    console.log(`[AttackPredictor] Analysis complete in ${predictions.duration}ms - Risk: ${predictions.riskScore}/100`);
    
    return predictions;
  }

  /**
   * Analyze time-based patterns
   */
  analyzeTimePatterns() {
    const hourCounts = new Array(24).fill(0);
    const dayCounts = new Array(7).fill(0);
    
    for (const event of this.historicalData) {
      hourCounts[event.hour]++;
      dayCounts[event.dayOfWeek]++;
    }
    
    // Find peak hours
    const maxHourCount = Math.max(...hourCounts);
    const peakHours = hourCounts
      .map((count, hour) => ({ hour, count }))
      .filter(h => h.count > maxHourCount * 0.7)
      .map(h => h.hour);
    
    const currentHour = new Date().getHours();
    const isInPeakWindow = peakHours.some(h => Math.abs(h - currentHour) <= 2);
    
    return {
      peakHours,
      peakDays: dayCounts.map((count, day) => ({ day, count }))
        .sort((a, b) => b.count - a.count)
        .slice(0, 3)
        .map(d => d.day),
      prediction: isInPeakWindow ? {
        type: 'time_pattern',
        description: 'Currently in high-activity time window based on historical patterns',
        probability: 0.65,
        severity: 'medium',
        timeframe: 'next 2-4 hours'
      } : null
    };
  }

  /**
   * Analyze IP-based patterns
   */
  analyzeIPPatterns() {
    const predictions = [];
    const now = Date.now();
    
    for (const [key, pattern] of this.patterns) {
      // Check for escalating activity
      const recentEvents = pattern.events.filter(e => 
        e.timestamp > now - this.timeWindows.short
      );
      
      const olderEvents = pattern.events.filter(e =>
        e.timestamp <= now - this.timeWindows.short &&
        e.timestamp > now - this.timeWindows.medium
      );
      
      // Calculate rate change
      const recentRate = recentEvents.length;
      const avgOlderRate = olderEvents.length / 24; // per hour average
      
      if (recentRate > avgOlderRate * 3 && recentRate >= 5) {
        predictions.push({
          type: 'escalation',
          sourceIP: pattern.sourceIP,
          category: pattern.category,
          description: `Activity from ${pattern.sourceIP} increased ${Math.round(recentRate / (avgOlderRate || 1))}x in last hour`,
          probability: Math.min(0.9, 0.5 + (recentRate / 20)),
          severity: recentRate > 20 ? 'high' : 'medium',
          timeframe: 'next 1-2 hours',
          evidence: {
            recentCount: recentEvents.length,
            historicalAvg: avgOlderRate.toFixed(1)
          }
        });
      }
      
      // Check for reconnaissance patterns
      const uniqueEventTypes = new Set(pattern.events.map(e => e.type)).size;
      if (uniqueEventTypes >= 3 && pattern.count >= 10) {
        predictions.push({
          type: 'reconnaissance',
          sourceIP: pattern.sourceIP,
          description: `${pattern.sourceIP} showing reconnaissance behavior (${uniqueEventTypes} different activities)`,
          probability: 0.75,
          severity: 'medium',
          timeframe: 'next 4-8 hours',
          nextLikelyAction: 'exploitation_attempt'
        });
      }
    }
    
    return predictions;
  }

  /**
   * Analyze behavioral trends
   */
  analyzeBehavioralTrends() {
    const predictions = [];
    const now = Date.now();
    
    // Get current metrics
    try {
      // Check connection count
      const connections = parseInt(execSync('ss -tn | wc -l', { encoding: 'utf8' })) || 0;
      const connBaseline = this.baselines.connections_per_minute;
      
      if (connections > connBaseline.mean + (3 * connBaseline.std)) {
        predictions.push({
          type: 'anomaly',
          metric: 'connections',
          description: `Abnormally high connection count: ${connections} (baseline: ${connBaseline.mean})`,
          probability: 0.7,
          severity: 'high',
          timeframe: 'immediate',
          possibleCause: 'DDoS preparation or active attack'
        });
      }
      
      // Check for unusual outbound
      const outbound = execSync("ss -tn | grep -v '127.0.0.1' | wc -l", { encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] }).trim();
      if (parseInt(outbound) > 50) {
        predictions.push({
          type: 'anomaly',
          metric: 'outbound_connections',
          description: `High outbound connections: ${outbound}`,
          probability: 0.6,
          severity: 'medium',
          timeframe: 'next 1-2 hours',
          possibleCause: 'Data exfiltration or botnet activity'
        });
      }
    } catch (e) {
      // Ignore errors
    }
    
    return predictions;
  }

  /**
   * Detect pre-attack indicators
   */
  detectPreAttackIndicators() {
    const predictions = [];
    const now = Date.now();
    const hourAgo = now - 3600000;
    
    // Check for failed login surge
    const failedLogins = this.historicalData.filter(e =>
      e.timestamp > hourAgo &&
      (e.type?.includes('auth_fail') || e.category?.includes('brute'))
    ).length;
    
    if (failedLogins > 10) {
      predictions.push({
        type: 'pre_attack',
        indicator: 'brute_force_preparation',
        description: `${failedLogins} failed authentication attempts in last hour`,
        probability: 0.8,
        severity: 'high',
        timeframe: 'next 30 minutes',
        recommendation: 'Consider temporary IP blocking'
      });
    }
    
    // Check for port scanning activity
    const portScans = this.historicalData.filter(e =>
      e.timestamp > hourAgo &&
      (e.type?.includes('port_scan') || e.type?.includes('probe'))
    ).length;
    
    if (portScans > 5) {
      predictions.push({
        type: 'pre_attack',
        indicator: 'reconnaissance',
        description: `${portScans} port scanning events detected`,
        probability: 0.7,
        severity: 'medium',
        timeframe: 'next 2-6 hours',
        recommendation: 'Monitor for exploitation attempts'
      });
    }
    
    // Check for vulnerability scanning
    const vulnScans = this.historicalData.filter(e =>
      e.timestamp > hourAgo &&
      (e.type?.includes('vuln') || e.type?.includes('exploit'))
    ).length;
    
    if (vulnScans > 0) {
      predictions.push({
        type: 'pre_attack',
        indicator: 'vulnerability_scan',
        description: `${vulnScans} vulnerability scanning attempts detected`,
        probability: 0.85,
        severity: 'high',
        timeframe: 'next 1-4 hours',
        recommendation: 'Prepare incident response team'
      });
    }
    
    return predictions;
  }

  /**
   * Calculate overall risk score
   */
  calculateRiskScore(predictions) {
    if (predictions.length === 0) return 10;
    
    let totalScore = 0;
    let totalWeight = 0;
    
    const severityWeights = {
      critical: 1.0,
      high: 0.8,
      medium: 0.5,
      low: 0.2
    };
    
    for (const pred of predictions) {
      const weight = severityWeights[pred.severity] || 0.5;
      const score = (pred.probability || 0.5) * 100 * weight;
      totalScore += score;
      totalWeight += weight;
    }
    
    const baseScore = totalWeight > 0 ? totalScore / totalWeight : 10;
    
    // Add bonus for multiple predictions
    const multiplier = Math.min(1.5, 1 + (predictions.length * 0.1));
    
    return Math.min(100, Math.round(baseScore * multiplier));
  }

  /**
   * Generate insights
   */
  generateInsights(predictions) {
    const insights = [];
    
    // Count by type
    const typeCounts = {};
    for (const pred of predictions.predictions) {
      typeCounts[pred.type] = (typeCounts[pred.type] || 0) + 1;
    }
    
    if (typeCounts.escalation > 0) {
      insights.push({
        type: 'warning',
        message: `${typeCounts.escalation} source(s) showing escalating activity patterns`
      });
    }
    
    if (typeCounts.reconnaissance > 0) {
      insights.push({
        type: 'info',
        message: 'Reconnaissance activity detected - potential attack planning in progress'
      });
    }
    
    if (typeCounts.pre_attack > 0) {
      insights.push({
        type: 'alert',
        message: 'Pre-attack indicators present - attack may be imminent'
      });
    }
    
    if (predictions.riskScore >= 70) {
      insights.push({
        type: 'critical',
        message: 'HIGH RISK: Multiple threat indicators suggest active targeting'
      });
    }
    
    return insights;
  }

  /**
   * Generate recommendations
   */
  generateRecommendations(predictions) {
    const recommendations = [];
    
    if (predictions.riskScore >= 80) {
      recommendations.push({
        priority: 'critical',
        action: 'Enable enhanced monitoring and prepare incident response'
      });
      recommendations.push({
        priority: 'high',
        action: 'Review and temporarily restrict external access'
      });
    } else if (predictions.riskScore >= 50) {
      recommendations.push({
        priority: 'high',
        action: 'Increase log verbosity and monitoring frequency'
      });
    }
    
    // Check for specific threat types
    const hasRecon = predictions.predictions.some(p => p.type === 'reconnaissance');
    if (hasRecon) {
      recommendations.push({
        priority: 'medium',
        action: 'Block scanning IPs and enable port knocking'
      });
    }
    
    const hasBruteForce = predictions.predictions.some(p => 
      p.indicator === 'brute_force_preparation'
    );
    if (hasBruteForce) {
      recommendations.push({
        priority: 'high',
        action: 'Temporarily increase fail2ban strictness'
      });
    }
    
    return recommendations;
  }

  /**
   * Train model with feedback
   */
  trainWithFeedback(predictionId, wasAccurate) {
    // Simple reinforcement learning
    const prediction = this.predictions.find(p => p.id === predictionId);
    if (!prediction) return;
    
    const adjustment = wasAccurate ? 0.05 : -0.05;
    
    for (const pred of prediction.predictions) {
      const key = `${pred.type}_${pred.severity}`;
      if (!this.model.weights[key]) this.model.weights[key] = 1.0;
      this.model.weights[key] = Math.max(0.1, Math.min(2.0, 
        this.model.weights[key] + (adjustment * this.model.learningRate)
      ));
    }
    
    this.model.trained = true;
    this.saveModel();
    
    console.log(`[AttackPredictor] Model updated with feedback: ${wasAccurate ? 'positive' : 'negative'}`);
  }

  /**
   * Save prediction to file
   */
  savePrediction(prediction) {
    const filename = `prediction_${Date.now()}.json`;
    fs.writeFileSync(
      path.join(this.dataDir, filename),
      JSON.stringify(prediction, null, 2)
    );
  }

  /**
   * Load model
   */
  loadModel() {
    const modelPath = path.join(this.modelDir, 'predictor_model.json');
    if (fs.existsSync(modelPath)) {
      try {
        this.model = JSON.parse(fs.readFileSync(modelPath, 'utf8'));
        console.log('[AttackPredictor] Loaded trained model');
      } catch (e) {
        console.log('[AttackPredictor] Using default model');
      }
    }
  }

  /**
   * Save model
   */
  saveModel() {
    const modelPath = path.join(this.modelDir, 'predictor_model.json');
    fs.writeFileSync(modelPath, JSON.stringify(this.model, null, 2));
  }

  /**
   * Get prediction history
   */
  getHistory(limit = 10) {
    return this.predictions.slice(-limit);
  }

  /**
   * Get current threat level
   */
  getThreatLevel() {
    const latestPrediction = this.predictions[this.predictions.length - 1];
    if (!latestPrediction) return { level: 'unknown', score: 0 };
    
    const score = latestPrediction.riskScore;
    let level;
    
    if (score >= 80) level = 'critical';
    else if (score >= 60) level = 'high';
    else if (score >= 40) level = 'medium';
    else if (score >= 20) level = 'low';
    else level = 'minimal';
    
    return { level, score, timestamp: latestPrediction.timestamp };
  }
}

module.exports = AttackPredictor;
