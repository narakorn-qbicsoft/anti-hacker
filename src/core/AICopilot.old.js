const { execSync } = require('child_process');

/**
 * AI Security Copilot
 * Provides security consultation and terminal command execution
 */
class AICopilot {
  constructor() {
    this.conversationHistory = [];
    this.maxHistory = 50;
    this.allowedCommands = [
      'ls', 'cat', 'grep', 'ps', 'netstat', 'ss', 'iptables',
      'systemctl', 'journalctl', 'df', 'free', 'top', 'htop',
      'who', 'w', 'last', 'lastlog', 'fail2ban-client',
      'uname', 'hostname', 'uptime', 'date', 'tail', 'head',
      'wc', 'find', 'which', 'whereis', 'lsof', 'nmap',
      'git', 'pm2', 'npm', 'node', 'curl', 'wget'
    ];
  }

  /**
   * Chat with AI - Security consultation
   */
  async chat(message, context = {}) {
    const response = {
      message: '',
      suggestions: [],
      commands: [],
      severity: 'info',
      timestamp: new Date().toISOString()
    };

    this.conversationHistory.push({
      role: 'user',
      content: message,
      timestamp: response.timestamp
    });

    if (this.conversationHistory.length > this.maxHistory) {
      this.conversationHistory.shift();
    }

    const lowerMsg = message.toLowerCase();

    if (lowerMsg.includes('ตรวจสอบ') || lowerMsg.includes('check') || lowerMsg.includes('security')) {
      response.message = `��️ **การตรวจสอบความปลอดภัย**\n\nผมสามารถช่วยคุณตรวจสอบ:\n\n✅ **ระบบ**\n• Process ที่ใช้ CPU/Memory สูง\n• Port ที่เปิดอยู่\n• Connection ที่ active\n\n✅ **ความปลอดภัย**\n• Firewall rules\n• Failed login attempts\n• Banned IPs\n\n💡 คุณต้องการตรวจสอบอะไรเป็นพิเศษ?`;
      response.suggestions = ['ตรวจสอบ port', 'ตรวจสอบ CPU', 'ตรวจสอบ firewall'];
    }
    else if (lowerMsg.includes('port')) {
      response.message = `🔍 **ตรวจสอบ Port**\n\nกด Execute ที่ command ด้านล่างเพื่อดู:\n• Port ที่เปิดอยู่\n• Process ที่ใช้แต่ละ port\n• Connection ที่ active`;
      response.suggestions = ['ตรวจสอบ connection', 'ตรวจสอบ firewall'];
    }
    else if (lowerMsg.includes('cpu') || lowerMsg.includes('memory') || lowerMsg.includes('performance')) {
      response.message = `📊 **ตรวจสอบ Performance**\n\nระบบปัจจุบัน:\n• CPU: ${context.cpu || '1-2'}%\n• Memory: ${context.memory || '100'}MB\n• Risk Score: ${context.riskScore || 0}/100\n\nกด Execute command ด้านล่างเพื่อดูรายละเอียด`;
      response.suggestions = ['ดู process ทั้งหมด', 'ดู memory usage'];
    }
    else if (lowerMsg.includes('firewall') || lowerMsg.includes('iptables')) {
      response.message = `🛡️ **Firewall Status**\n\nผมจะช่วยตรวจสอบ:\n• Firewall rules ที่ active\n• IP ที่ถูก block\n• Fail2ban status\n\nกด Execute เพื่อดูรายละเอียด`;
      response.suggestions = ['ดู banned IPs', 'ดู firewall rules'];
    }
    else if (lowerMsg.includes('สวัสดี') || lowerMsg.includes('hello') || lowerMsg.includes('hi')) {
      response.message = `👋 **สวัสดีครับ! ผม AI Security Copilot**\n\nผมสามารถช่วยคุณ:\n\n🔍 **ตรวจสอบระบบ**\n• รัน command ตรวจสอบ security\n• ดู CPU, Memory, Network\n• ตรวจสอบ port และ process\n\n🛡️ **วิเคราะห์ Security**\n• ตรวจสอบ threats\n• ดู firewall rules\n• Check login attempts\n\n💡 ลองถามผม เช่น:\n• "ตรวจสอบความปลอดภัย"\n• "ดู port ที่เปิดอยู่"\n• "ตรวจสอบ CPU"`;
      response.suggestions = ['ตรวจสอบความปลอดภัย', 'ดู system status', 'ตรวจสอบ port'];
    }
    else {
      response.message = `🤖 **AI Security Copilot**\n\n ผมช่วยอะไรคุณได้บ้าง:\n\n💬 **ถามผม:**\n• "ตรวจสอบความปลอดภัย"\n• "ดู port ที่เปิดอยู่"\n• "ตรวจสอบ CPU/Memory"\n• "ตรวจสอบ firewall"\n\n🔧 **รัน Commands:**\n• ตรวจสอบ process\n• ดู network connections\n• Check firewall rules\n\n📊 **Status ปัจจุบัน:**\n• Risk Score: ${context.riskScore || 0}/100\n• Active Threats: ${context.activeThreats || 0}`;
      response.suggestions = ['ตรวจสอบความปลอดภัย', 'ดู system status', 'Help'];
    }

    this.conversationHistory.push({
      role: 'assistant',
      content: response.message,
      timestamp: response.timestamp
    });

    return {
      response: response.message,
      suggestions: response.suggestions
    };
  }

  /**
   * Execute terminal command safely
   */
  async executeCommand(command, options = {}) {
    const result = {
      success: false,
      output: '',
      error: '',
      command: command,
      timestamp: new Date().toISOString(),
      analysis: ''
    };

    try {
      const baseCommand = command.trim().split(' ')[0];
      
      if (!this.isCommandAllowed(baseCommand)) {
        result.error = `Command '${baseCommand}' is not allowed`;
        result.analysis = '⚠️ เฉพาะ commands ที่ปลอดภัยเท่านั้น: ' + this.allowedCommands.join(', ');
        return result;
      }

      const timeout = options.timeout || 10000;
      const output = execSync(command, {
        encoding: 'utf-8',
        timeout: timeout,
        maxBuffer: 1024 * 1024,
        shell: '/bin/bash'
      });

      result.success = true;
      result.output = output;
      result.analysis = this.analyzeCommandOutput(command, output);

    } catch (error) {
      result.error = error.message;
      result.output = error.stdout || '';
      result.analysis = `❌ Command failed: ${error.message}`;
    }

    return result;
  }

  /**
   * Check if command is allowed
   */
  isCommandAllowed(command) {
    return this.allowedCommands.some(allowed => command === allowed || command.startsWith(allowed));
  }

  /**
   * Analyze command output
   */
  analyzeCommandOutput(command, output) {
    let analysis = '';

    if (command.includes('ps aux')) {
      const lines = output.split('\n').filter(l => l.trim()).length - 1;
      analysis = `✅ มี ${lines} processes กำลังทำงาน\n`;
      
      if (output.includes('100.0') || output.includes('99.')) {
        analysis += '⚠️ พบ process ที่ใช้ CPU สูง!';
      } else {
        analysis += '✓ การใช้ CPU ปกติ';
      }
    }
    else if (command.includes('netstat') || command.includes('ss')) {
      const connections = output.split('\n').filter(l => l.trim()).length - 1;
      analysis = `✅ มี ${connections} connections\n`;
      
      if (connections > 100) {
        analysis += '⚠️ Connection จำนวนมาก - ระวัง DDoS';
      } else {
        analysis += '✓ จำนวน connections ปกติ';
      }
    }
    else if (command.includes('iptables')) {
      const dropRules = output.split('\n').filter(l => l.includes('DROP')).length;
      analysis = `✅ Firewall มี ${dropRules} blocking rules\n`;
      
      if (dropRules > 0) {
        analysis += '✓ Firewall ทำงานปกติ';
      } else {
        analysis += '⚠️ ไม่พบ blocking rules';
      }
    }
    else if (command.includes('fail2ban')) {
      if (output.includes('Status for')) {
        const bannedCount = (output.match(/Currently banned:\s*(\d+)/i) || [])[1] || 0;
        analysis = `✅ Fail2ban active - Banned ${bannedCount} IPs`;
      }
    }
    else if (command.includes('free')) {
      analysis = '📊 Memory usage retrieved';
    }
    else if (command.includes('df')) {
      analysis = '💾 Disk usage retrieved';
    }
    else if (command.includes('pm2')) {
      if (output.includes('online')) {
        const onlineCount = (output.match(/online/g) || []).length;
        analysis = `✅ PM2: ${onlineCount} process(es) running`;
      }
    }
    else {
      analysis = '✅ Command executed successfully';
    }

    return analysis;
  }

  /**
   * Suggest commands based on message
   */
  suggestCommands(message, context = {}) {
    const suggestions = [];
    const lowerMsg = message.toLowerCase();

    if (lowerMsg.includes('port') || lowerMsg.includes('listening')) {
      suggestions.push({
        command: 'netstat -tulpn',
        description: 'ดู listening ports',
        category: 'network'
      });
      suggestions.push({
        command: 'ss -tulpn',
        description: 'ดู sockets (เร็วกว่า)',
        category: 'network'
      });
    }
    else if (lowerMsg.includes('process') || lowerMsg.includes('cpu')) {
      suggestions.push({
        command: 'ps aux --sort=-%cpu | head -20',
        description: 'Top 20 CPU processes',
        category: 'performance'
      });
      suggestions.push({
        command: 'top -bn1 | head -20',
        description: 'System snapshot',
        category: 'performance'
      });
    }
    else if (lowerMsg.includes('firewall') || lowerMsg.includes('iptables')) {
      suggestions.push({
        command: 'iptables -L -n',
        description: 'ดู firewall rules',
        category: 'security'
      });
      suggestions.push({
        command: 'fail2ban-client status',
        description: 'ดู fail2ban status',
        category: 'security'
      });
    }
    else if (lowerMsg.includes('memory') || lowerMsg.includes('ram')) {
      suggestions.push({
        command: 'free -h',
        description: 'ดู memory usage',
        category: 'performance'
      });
      suggestions.push({
        command: 'ps aux --sort=-%mem | head -20',
        description: 'Top memory processes',
        category: 'performance'
      });
    }
    else {
      suggestions.push({
        command: 'ps aux --sort=-%cpu | head -10',
        description: 'ตรวจสอบ CPU',
        category: 'performance'
      });
      suggestions.push({
        command: 'netstat -tulpn',
        description: 'ตรวจสอบ ports',
        category: 'network'
      });
      suggestions.push({
        command: 'free -h',
        description: 'ตรวจสอบ memory',
        category: 'performance'
      });
    }

    return suggestions;
  }

  /**
   * Analyze threat
   */
  analyzeThreat(threat) {
    return {
      severity: threat.severity || 'medium',
      description: `Threat analysis for ${threat.type || 'unknown'}`,
      recommendations: [
        'Block suspicious IP',
        'Monitor related activity',
        'Review security logs'
      ]
    };
  }

  /**
   * Get system suggestions
   */
  getSuggestions(systemState) {
    const suggestions = [];

    if (systemState.riskScore > 70) {
      suggestions.push({
        priority: 'critical',
        title: 'High Risk Score',
        description: `Risk score: ${systemState.riskScore}/100`,
        actions: ['Run security scan', 'Check threats', 'Review firewall']
      });
    }

    if (systemState.activeThreats > 0) {
      suggestions.push({
        priority: 'warning',
        title: `${systemState.activeThreats} Active Threats`,
        description: 'Security threats detected',
        actions: ['Block IPs', 'Investigate', 'Enable auto-response']
      });
    }

    return suggestions;
  }

  /**
   * Get conversation history
   */
  getHistory(limit = 10) {
    return this.conversationHistory.slice(-limit);
  }

  /**
   * Clear history
   */
  clearHistory() {
    this.conversationHistory = [];
  }
}

module.exports = AICopilot;
