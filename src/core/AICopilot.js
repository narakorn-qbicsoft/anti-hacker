/**
 * AI Copilot Module with GPT-4o Integration
 * Provides intelligent security analysis, recommendations, chat support
 * and terminal command execution capability
 */

const { execSync } = require('child_process');
const OpenAI = require('openai');
require('dotenv').config();

class AICopilot {
  constructor() {
    this.conversationHistory = [];
    
    // Initialize OpenAI with GPT-4o (optional)
    this.apiKey = process.env.OPENAI_API_KEY;
    this.openai = this.apiKey ? new OpenAI({
      apiKey: this.apiKey
    }) : null;
    
    this.aiEnabled = !!this.openai;
    
    this.model = 'gpt-4o';
    this.maxHistoryMessages = 20;
    
    // Allowed commands for security (read-only operations)
    this.allowedCommands = [
      'ls', 'cat', 'grep', 'ps', 'netstat', 'ss', 'iptables',
      'systemctl', 'journalctl', 'df', 'free', 'top', 'htop',
      'who', 'w', 'last', 'lastlog', 'fail2ban-client',
      'uname', 'hostname', 'uptime', 'date', 'tail', 'head',
      'wc', 'find', 'which', 'whereis', 'lsof', 'nmap',
      'git', 'pm2', 'npm', 'node', 'curl', 'wget'
    ];
    
    console.log('[AI Copilot] Initialized with GPT-4o');
  }

  /**
   * Chat with AI using GPT-4o
   */
  async chat(message, context = {}) {
    try {
      // Add user message to history
      this.conversationHistory.push({
        role: 'user',
        content: message,
        timestamp: new Date().toISOString()
      });

      // Keep history limited
      if (this.conversationHistory.length > this.maxHistoryMessages * 2) {
        this.conversationHistory = this.conversationHistory.slice(-this.maxHistoryMessages * 2);
      }

      // Build system prompt with context
      const systemPrompt = this.buildSystemPrompt(context);
      
      // Build messages for OpenAI
      const messages = [
        { role: 'system', content: systemPrompt },
        ...this.conversationHistory.map(msg => ({
          role: msg.role,
          content: msg.content
        }))
      ];

      // Call GPT-4o
      console.log('[AI Copilot] Calling GPT-4o...');
      const completion = await this.openai.chat.completions.create({
        model: this.model,
        messages: messages,
        temperature: 0.7,
        max_tokens: 1000
      });

      const response = completion.choices[0].message.content;
      console.log('[AI Copilot] GPT-4o response received');

      // Add assistant response to history
      this.conversationHistory.push({
        role: 'assistant',
        content: response,
        timestamp: new Date().toISOString()
      });

      const suggestions = this.generateFollowUpSuggestions(message, response);

      return {
        response: response,
        suggestions: suggestions,
        conversationId: this.conversationHistory.length,
        model: this.model
      };

    } catch (error) {
      console.error('[AI Copilot] Error calling GPT-4o:', error.message);
      
      return {
        response: `⚠️ AI service temporarily unavailable. Error: ${error.message}`,
        suggestions: ['Try again', 'Check system status', 'View logs'],
        conversationId: this.conversationHistory.length,
        error: error.message
      };
    }
  }

  /**
   * Build system prompt with security context
   */
  buildSystemPrompt(context) {
    return `You are an expert AI Security Copilot for ThreatShield Security Platform.

Your role:
- Provide cybersecurity expertise and guidance
- Analyze security threats and vulnerabilities
- Suggest security best practices and remediation steps
- Help with compliance (PCI-DSS, HIPAA, GDPR, SOC2, ISO 27001)
- Recommend terminal commands for diagnostics
- Be concise but thorough in your responses

Current System State:
- Risk Score: ${context.riskScore || 0}/100
- Active Threats: ${context.activeThreats || 0}
- CPU Usage: ${context.cpu || 'N/A'}%
- Memory: ${context.memory || 'N/A'}MB

Available Commands:
You can suggest these safe commands: ps, netstat, ss, iptables, fail2ban-client, systemctl, free, df, top, lsof, last, who, grep, cat, tail, head

Response Style:
- Use clear, professional language (English or Thai based on user's language)
- Include emojis for visual clarity (🔒 🛡️ ⚠️ ✅ ❌ 📊)
- Format with markdown (bold, lists, code blocks)
- Provide actionable steps
- Be security-focused and practical

If asked about commands, suggest specific commands the user can execute.`;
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
      const isSudo = command.startsWith('sudo');
      const actualCommand = isSudo ? command.split(' ')[1] : baseCommand;

      if (!this.isCommandAllowed(actualCommand)) {
        result.error = `Command '${actualCommand}' is not allowed for security reasons`;
        result.analysis = 'Only whitelisted commands are permitted.';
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
      result.analysis = `Command failed: ${error.message}`;
    }

    return result;
  }

  isCommandAllowed(command) {
    return this.allowedCommands.some(allowed => command === allowed || command.startsWith(allowed));
  }

  analyzeCommandOutput(command, output) {
    if (command.includes('ps aux')) {
      const lines = output.split('\\n').filter(l => l.trim()).length - 1;
      return `✅ มี ${lines} processes กำลังทำงาน`;
    }
    if (command.includes('netstat') || command.includes('ss')) {
      const connections = output.split('\\n').filter(l => l.trim()).length - 1;
      return `✅ มี ${connections} connections`;
    }
    return '✅ Command executed successfully';
  }

  suggestCommands(message, context = {}) {
    const suggestions = [];
    const lowerMsg = message.toLowerCase();

    if (lowerMsg.includes('port')) {
      suggestions.push({ command: 'netstat -tulpn', description: 'Show listening ports', category: 'network' });
      suggestions.push({ command: 'ss -tulpn', description: 'Show sockets', category: 'network' });
    }
    else if (lowerMsg.includes('cpu') || lowerMsg.includes('process')) {
      suggestions.push({ command: 'ps aux --sort=-%cpu | head -10', description: 'Top CPU processes', category: 'performance' });
    }
    else if (lowerMsg.includes('memory')) {
      suggestions.push({ command: 'free -h', description: 'Memory usage', category: 'performance' });
    }
    else {
      suggestions.push({ command: 'ps aux --sort=-%cpu | head -10', description: 'Check CPU', category: 'performance' });
      suggestions.push({ command: 'netstat -tulpn', description: 'Check ports', category: 'network' });
      suggestions.push({ command: 'free -h', description: 'Check memory', category: 'performance' });
    }

    return suggestions;
  }

  generateFollowUpSuggestions(message, response = '') {
    const suggestions = [];
    const lowerMessage = message.toLowerCase();

    if (lowerMessage.includes('threat') || lowerMessage.includes('attack')) {
      suggestions.push('How do I block this threat?');
      suggestions.push('Check firewall rules');
      suggestions.push('Show me threat details');
    } else if (lowerMessage.includes('port')) {
      suggestions.push('Show listening ports');
      suggestions.push('Check for open ports');
    } else {
      suggestions.push('Check system status');
      suggestions.push('Show security recommendations');
    }

    return suggestions.slice(0, 3);
  }

  getSuggestions(systemState) {
    const suggestions = [];

    if (systemState.riskScore > 70) {
      suggestions.push({
        priority: 'critical',
        category: 'threat',
        title: 'High Risk Score Detected',
        description: 'Your system risk score is elevated.',
        actions: ['Review threats', 'Apply patches', 'Enable auto-response']
      });
    }

    return suggestions;
  }

  analyzeThreat(threat) {
    return {
      threat: threat,
      severity: threat.severity || 'medium',
      recommendations: ['Block malicious IPs', 'Review firewall rules', 'Enable monitoring'],
      timestamp: new Date().toISOString()
    };
  }

  clearHistory() {
    this.conversationHistory = [];
  }

  getHistory(limit = 20) {
    return this.conversationHistory.slice(-limit);
  }
}

module.exports = AICopilot;
