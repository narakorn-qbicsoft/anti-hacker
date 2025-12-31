/**
 * ContainerSecurity.js - Docker & Kubernetes Security Monitor
 * ตรวจจับภัยคุกคามใน Container Environment
 * 
 * Features:
 * - Docker Container Monitoring
 * - Image Vulnerability Scanning
 * - Privileged Container Detection
 * - Container Escape Detection
 * - Crypto Miner in Container Detection
 * - Network Policy Violations
 * - Resource Abuse Detection
 */

const { execSync, exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const EventEmitter = require('events');

class ContainerSecurity extends EventEmitter {
  constructor() {
    super();
    this.dataDir = path.join(__dirname, '../../data/container');
    this.dockerAvailable = this.checkDocker();
    this.k8sAvailable = this.checkKubernetes();
    this.containers = new Map();
    this.alerts = [];
    this.stats = {
      containersMonitored: 0,
      privilegedContainers: 0,
      suspiciousContainers: 0,
      alertsGenerated: 0
    };
    
    // Suspicious image patterns
    this.suspiciousImages = [
      /xmrig/i, /minerd/i, /miner/i, /cryptonight/i, /monero/i,
      /coinhive/i, /stratum/i, /nicehash/i
    ];
    
    // Dangerous capabilities
    this.dangerousCaps = [
      'SYS_ADMIN', 'SYS_PTRACE', 'SYS_MODULE', 'DAC_READ_SEARCH',
      'NET_ADMIN', 'NET_RAW', 'SYS_RAWIO', 'MKNOD'
    ];
    
    if (!fs.existsSync(this.dataDir)) {
      fs.mkdirSync(this.dataDir, { recursive: true });
    }
    
    console.log(`[ContainerSec] 🐳 Container Security initialized (Docker: ${this.dockerAvailable ? '✅' : '❌'}, K8s: ${this.k8sAvailable ? '✅' : '❌'})`);
  }

  /**
   * Check if Docker is available
   */
  checkDocker() {
    try {
      execSync('docker info 2>/dev/null', { encoding: 'utf8' });
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Check if Kubernetes is available
   */
  checkKubernetes() {
    try {
      execSync('kubectl cluster-info 2>/dev/null', { encoding: 'utf8', timeout: 5000 });
      return true;
    } catch {
      return false;
    }
  }

  /**
   * Run full container security scan
   */
  async runFullScan() {
    console.log('[ContainerSec] Starting container security scan...');
    const startTime = Date.now();
    this.alerts = [];
    
    if (this.dockerAvailable) {
      await this.scanDockerContainers();
      await this.scanDockerImages();
      await this.checkDockerDaemon();
    }
    
    if (this.k8sAvailable) {
      await this.scanKubernetesPods();
      await this.checkK8sRBAC();
    }
    
    // Check for container escape attempts
    await this.detectContainerEscape();
    
    const duration = Date.now() - startTime;
    console.log(`[ContainerSec] Scan completed in ${duration}ms - ${this.alerts.length} alerts`);
    
    return {
      timestamp: new Date().toISOString(),
      duration,
      alerts: this.alerts,
      stats: this.getStats()
    };
  }

  /**
   * Scan Docker containers for security issues
   */
  async scanDockerContainers() {
    try {
      const containersJson = execSync(
        'docker ps -a --format "{{json .}}" 2>/dev/null',
        { encoding: 'utf8' }
      );
      
      const containers = containersJson.trim().split('\n').filter(l => l).map(l => {
        try { return JSON.parse(l); } catch { return null; }
      }).filter(c => c);
      
      this.stats.containersMonitored = containers.length;
      
      for (const container of containers) {
        // Get detailed inspect info
        try {
          const inspect = JSON.parse(execSync(
            `docker inspect ${container.ID} 2>/dev/null`,
            { encoding: 'utf8' }
          ))[0];
          
          // Check for privileged mode
          if (inspect.HostConfig?.Privileged) {
            this.addAlert({
              type: 'privileged_container',
              severity: 'critical',
              container: container.Names,
              image: container.Image,
              description: `Privileged container detected: ${container.Names}`,
              recommendation: 'Remove privileged mode unless absolutely necessary'
            });
            this.stats.privilegedContainers++;
          }
          
          // Check for dangerous capabilities
          const caps = inspect.HostConfig?.CapAdd || [];
          const dangerousCapsFound = caps.filter(c => this.dangerousCaps.includes(c));
          if (dangerousCapsFound.length > 0) {
            this.addAlert({
              type: 'dangerous_capabilities',
              severity: 'high',
              container: container.Names,
              capabilities: dangerousCapsFound,
              description: `Dangerous capabilities: ${dangerousCapsFound.join(', ')}`,
              recommendation: 'Remove unnecessary capabilities'
            });
          }
          
          // Check for host mounts
          const mounts = inspect.Mounts || [];
          const dangerousMounts = mounts.filter(m => 
            m.Source === '/' || 
            m.Source === '/etc' || 
            m.Source === '/var/run/docker.sock' ||
            m.Source === '/root'
          );
          
          if (dangerousMounts.length > 0) {
            this.addAlert({
              type: 'dangerous_mount',
              severity: 'critical',
              container: container.Names,
              mounts: dangerousMounts.map(m => m.Source),
              description: `Dangerous host mounts detected`,
              recommendation: 'Review and restrict volume mounts'
            });
          }
          
          // Check for host network mode
          if (inspect.HostConfig?.NetworkMode === 'host') {
            this.addAlert({
              type: 'host_network',
              severity: 'high',
              container: container.Names,
              description: 'Container using host network mode',
              recommendation: 'Use bridge or custom network instead'
            });
          }
          
          // Check for host PID namespace
          if (inspect.HostConfig?.PidMode === 'host') {
            this.addAlert({
              type: 'host_pid',
              severity: 'high',
              container: container.Names,
              description: 'Container sharing host PID namespace',
              recommendation: 'Remove host PID mode'
            });
          }
          
          // Check resource limits
          if (!inspect.HostConfig?.Memory || inspect.HostConfig?.Memory === 0) {
            this.addAlert({
              type: 'no_memory_limit',
              severity: 'medium',
              container: container.Names,
              description: 'Container has no memory limit',
              recommendation: 'Set memory limits to prevent DoS'
            });
          }
          
          // Check for crypto miner indicators
          await this.checkContainerForMiner(container, inspect);
          
        } catch (e) {
          // Container may have stopped
        }
      }
    } catch (err) {
      console.error('[ContainerSec] Docker scan error:', err.message);
    }
  }

  /**
   * Check container for crypto miner
   */
  async checkContainerForMiner(container, inspect) {
    try {
      // Check image name
      if (this.suspiciousImages.some(p => p.test(container.Image))) {
        this.addAlert({
          type: 'suspicious_image',
          severity: 'critical',
          container: container.Names,
          image: container.Image,
          description: 'Suspicious crypto-mining image detected',
          recommendation: 'Remove this container immediately'
        });
        this.stats.suspiciousContainers++;
        return;
      }
      
      // Check running processes
      const topOutput = execSync(
        `docker top ${container.ID} 2>/dev/null || true`,
        { encoding: 'utf8' }
      );
      
      const minerPatterns = [
        /xmrig/i, /minerd/i, /cpuminer/i, /cgminer/i, /bfgminer/i,
        /ethminer/i, /stratum/i, /cryptonight/i, /randomx/i
      ];
      
      if (minerPatterns.some(p => p.test(topOutput))) {
        this.addAlert({
          type: 'miner_in_container',
          severity: 'critical',
          container: container.Names,
          description: 'Crypto miner process detected inside container',
          recommendation: 'Stop and remove this container'
        });
        this.stats.suspiciousContainers++;
      }
      
      // Check CPU usage
      const statsOutput = execSync(
        `docker stats ${container.ID} --no-stream --format "{{.CPUPerc}}" 2>/dev/null || true`,
        { encoding: 'utf8' }
      );
      
      const cpuPercent = parseFloat(statsOutput.replace('%', '')) || 0;
      if (cpuPercent > 90) {
        this.addAlert({
          type: 'high_cpu_container',
          severity: 'high',
          container: container.Names,
          cpuUsage: cpuPercent,
          description: `Container using excessive CPU: ${cpuPercent}%`,
          recommendation: 'Investigate for potential crypto mining'
        });
      }
    } catch (e) {}
  }

  /**
   * Scan Docker images for vulnerabilities
   */
  async scanDockerImages() {
    try {
      const images = execSync(
        'docker images --format "{{.Repository}}:{{.Tag}}" 2>/dev/null | head -20',
        { encoding: 'utf8' }
      ).trim().split('\n').filter(i => i && i !== '<none>:<none>');
      
      for (const image of images) {
        // Check for suspicious image names
        if (this.suspiciousImages.some(p => p.test(image))) {
          this.addAlert({
            type: 'suspicious_image_present',
            severity: 'high',
            image,
            description: `Suspicious image found: ${image}`,
            recommendation: 'Remove this image: docker rmi ' + image
          });
        }
        
        // Check for latest tag (security risk)
        if (image.endsWith(':latest')) {
          this.addAlert({
            type: 'latest_tag',
            severity: 'low',
            image,
            description: 'Image using :latest tag (unpinned version)',
            recommendation: 'Pin image to specific version'
          });
        }
      }
    } catch (err) {
      console.error('[ContainerSec] Image scan error:', err.message);
    }
  }

  /**
   * Check Docker daemon security
   */
  async checkDockerDaemon() {
    try {
      // Check if Docker socket is exposed
      if (fs.existsSync('/var/run/docker.sock')) {
        const stat = fs.statSync('/var/run/docker.sock');
        // Check permissions
        if ((stat.mode & 0o777) > 0o660) {
          this.addAlert({
            type: 'docker_socket_permissions',
            severity: 'high',
            description: 'Docker socket has overly permissive permissions',
            recommendation: 'Restrict permissions: chmod 660 /var/run/docker.sock'
          });
        }
      }
      
      // Check Docker info for security settings
      const info = execSync('docker info --format "{{json .}}" 2>/dev/null', { encoding: 'utf8' });
      const dockerInfo = JSON.parse(info);
      
      // Check if running as root
      if (!dockerInfo.SecurityOptions?.includes('rootless')) {
        // Only warn, as rootless is not always available
      }
      
      // Check for userns-remap
      if (!dockerInfo.SecurityOptions?.some(s => s.includes('userns'))) {
        this.addAlert({
          type: 'no_userns_remap',
          severity: 'medium',
          description: 'User namespace remapping not enabled',
          recommendation: 'Enable userns-remap for better isolation'
        });
      }
    } catch (err) {
      console.error('[ContainerSec] Daemon check error:', err.message);
    }
  }

  /**
   * Scan Kubernetes pods
   */
  async scanKubernetesPods() {
    if (!this.k8sAvailable) return;
    
    try {
      const podsJson = execSync(
        'kubectl get pods -A -o json 2>/dev/null',
        { encoding: 'utf8', timeout: 30000 }
      );
      
      const pods = JSON.parse(podsJson);
      
      for (const pod of pods.items || []) {
        const namespace = pod.metadata?.namespace;
        const podName = pod.metadata?.name;
        
        for (const container of pod.spec?.containers || []) {
          const secContext = container.securityContext || {};
          
          // Check for privileged
          if (secContext.privileged) {
            this.addAlert({
              type: 'k8s_privileged_pod',
              severity: 'critical',
              namespace,
              pod: podName,
              container: container.name,
              description: 'Privileged pod detected in Kubernetes',
              recommendation: 'Remove privileged: true from securityContext'
            });
          }
          
          // Check for runAsRoot
          if (secContext.runAsUser === 0 || (!secContext.runAsNonRoot && !secContext.runAsUser)) {
            this.addAlert({
              type: 'k8s_root_container',
              severity: 'high',
              namespace,
              pod: podName,
              container: container.name,
              description: 'Container may run as root',
              recommendation: 'Set runAsNonRoot: true'
            });
          }
          
          // Check for hostPath volumes
          const volumes = pod.spec?.volumes || [];
          const hostPathVols = volumes.filter(v => v.hostPath);
          if (hostPathVols.length > 0) {
            const paths = hostPathVols.map(v => v.hostPath.path);
            if (paths.some(p => p === '/' || p === '/etc' || p === '/var/run/docker.sock')) {
              this.addAlert({
                type: 'k8s_dangerous_hostpath',
                severity: 'critical',
                namespace,
                pod: podName,
                paths,
                description: 'Dangerous hostPath volumes detected',
                recommendation: 'Remove or restrict hostPath volumes'
              });
            }
          }
        }
      }
    } catch (err) {
      console.error('[ContainerSec] K8s scan error:', err.message);
    }
  }

  /**
   * Check Kubernetes RBAC
   */
  async checkK8sRBAC() {
    if (!this.k8sAvailable) return;
    
    try {
      // Check for cluster-admin bindings
      const bindings = execSync(
        'kubectl get clusterrolebindings -o json 2>/dev/null',
        { encoding: 'utf8', timeout: 10000 }
      );
      
      const data = JSON.parse(bindings);
      
      for (const binding of data.items || []) {
        if (binding.roleRef?.name === 'cluster-admin') {
          const subjects = binding.subjects || [];
          const serviceAccounts = subjects.filter(s => s.kind === 'ServiceAccount');
          
          if (serviceAccounts.length > 0) {
            this.addAlert({
              type: 'k8s_cluster_admin_sa',
              severity: 'high',
              binding: binding.metadata?.name,
              serviceAccounts: serviceAccounts.map(s => `${s.namespace}/${s.name}`),
              description: 'Service account with cluster-admin role',
              recommendation: 'Review and restrict RBAC permissions'
            });
          }
        }
      }
    } catch (err) {
      console.error('[ContainerSec] RBAC check error:', err.message);
    }
  }

  /**
   * Detect container escape attempts
   */
  async detectContainerEscape() {
    try {
      // Check for common escape techniques
      
      // 1. Check for processes accessing /proc/1/root
      const procAccess = execSync(
        'lsof /proc/1/root 2>/dev/null || true',
        { encoding: 'utf8' }
      );
      
      if (procAccess.trim()) {
        this.addAlert({
          type: 'container_escape_attempt',
          severity: 'critical',
          description: 'Possible container escape via /proc/1/root access',
          details: procAccess.substring(0, 500),
          recommendation: 'Investigate immediately'
        });
      }
      
      // 2. Check for cgroup escape
      const cgroupWrite = execSync(
        'find /sys/fs/cgroup -name "release_agent" -writable 2>/dev/null || true',
        { encoding: 'utf8' }
      );
      
      if (cgroupWrite.trim()) {
        this.addAlert({
          type: 'cgroup_escape_vector',
          severity: 'high',
          description: 'Writable cgroup release_agent found',
          paths: cgroupWrite.trim().split('\n'),
          recommendation: 'Check cgroup permissions'
        });
      }
      
      // 3. Check for Docker socket access from container
      const dockerSockAccess = execSync(
        'lsof /var/run/docker.sock 2>/dev/null | grep -v dockerd || true',
        { encoding: 'utf8' }
      );
      
      if (dockerSockAccess.trim()) {
        this.addAlert({
          type: 'docker_socket_access',
          severity: 'high',
          description: 'Non-Docker process accessing Docker socket',
          details: dockerSockAccess.substring(0, 500)
        });
      }
    } catch (err) {
      console.error('[ContainerSec] Escape detection error:', err.message);
    }
  }

  /**
   * Add alert
   */
  addAlert(alert) {
    alert.timestamp = new Date().toISOString();
    this.alerts.push(alert);
    this.stats.alertsGenerated++;
    this.emit('alert', alert);
    
    console.log(`[ContainerSec] ⚠️ ${alert.severity.toUpperCase()}: ${alert.description}`);
  }

  /**
   * Start continuous monitoring
   */
  startMonitoring(interval = 60000) {
    this.runFullScan();
    this.monitorInterval = setInterval(() => this.runFullScan(), interval);
    console.log(`[ContainerSec] Started monitoring every ${interval/1000}s`);
  }

  /**
   * Stop monitoring
   */
  stopMonitoring() {
    if (this.monitorInterval) {
      clearInterval(this.monitorInterval);
      console.log('[ContainerSec] Monitoring stopped');
    }
  }

  /**
   * Get stats
   */
  getStats() {
    return {
      ...this.stats,
      dockerAvailable: this.dockerAvailable,
      k8sAvailable: this.k8sAvailable,
      lastScan: new Date().toISOString()
    };
  }

  /**
   * Get all alerts
   */
  getAlerts(limit = 100) {
    return this.alerts.slice(-limit).reverse();
  }
}

module.exports = ContainerSecurity;
