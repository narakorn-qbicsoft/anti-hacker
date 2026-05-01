// Auto-generate placeholder pages for nav items without a dedicated <div class="page">
const mainEl = document.querySelector('main.main');
const ctaBox = mainEl.querySelector('.cta-box');
const navData = [
  ['audit-logs','📋','Audit Logs','Searchable audit trail of every admin action and security event','log'],
  ['reports','📑','Reports','Auto-generated security reports — PDF, HTML, JSON exports','report'],
  ['ai-insights','💡','AI Insights','GPT-4o powered security insights & recommendations','ai'],
  ['file-monitor','📁','File Monitor','Real-time FIM (File Integrity Monitoring) for critical paths','fim'],
  ['analytics','📊','Analytics','Visual analytics dashboard for threat patterns & trends','chart'],
  ['threat-intel','🌐','Threat Intel','OSINT feeds: AbuseIPDB, AlienVault OTX, VirusTotal, MISP','feed'],
  ['auto-response','⚡','Auto Response','Automated playbook execution for detected threats','playbook'],
  ['security-score','💯','Security Score','Overall security posture score (0-100)','score'],
  ['siem','📊','SIEM','Centralized log aggregation & correlation (ELK-style)','log'],
  ['multi-server','🖥️','Multi-Server','Manage multiple servers from one dashboard','servers'],
  ['alerts','🔔','Alerts','All security alerts across all modules','alert'],
  ['updates','🔄','Updates','Auto-update engine — patches, signatures, AI models','update'],
  ['threat-feed','🌐','Threat Feed','Live feed of global threat intelligence','feed'],
  ['email-alerts','📧','Email Alerts','SMTP-based email notifications & digest','email'],
  ['agents','📡','Agents','All deployed anti-hacker agents (lightweight clients)','agent'],
  ['edr','🛡️','EDR — Endpoint Detection','Real-time process behavior monitoring on every endpoint','edr'],
  ['isolation','🔒','Isolation','Network isolation of compromised endpoints','isolation'],
  ['memory-scan','🧠','Memory Scan','In-memory malware detection (YARA + custom rules)','memory'],
  ['behavioral','👁️','Behavioral Analysis','User & Entity Behavior Analytics (UEBA)','behavior'],
  ['threat-hunt','🎯','Threat Hunting','Proactive threat hunting workspace','hunt'],
  ['sec-intel','📊','Security Intelligence','Aggregated intelligence from all sources','intel'],
  ['mitre','🎯','MITRE ATT&CK','Map detections to MITRE ATT&CK tactics & techniques','mitre'],
  ['agent-health','💚','Agent Health','Health & connectivity status of all agents','health'],
  ['playbooks','📖','Playbooks','Pre-built incident response playbooks','playbook'],
  ['sec-score-2','📊','Security Score','Detailed security posture breakdown','score'],
  ['threat-map','🗺️','Threat Map','Live world map of attacks in real-time','map'],
  ['threat-trends','📈','Threat Trends','30/60/90-day threat trend analysis','chart'],
  ['telegram','📱','Telegram Alerts','Real-time Telegram bot notifications','telegram'],
  ['ssl','🔒','SSL Monitor','SSL/TLS certificate monitoring & expiry alerts','ssl'],
  ['attack-sim','🎯','Attack Simulator','Safely simulate attacks to test defenses','simulator'],
  ['forensics','🔬','Forensics','Digital forensics tools — timeline, artifacts','forensics'],
  ['threat-map-2','🗺️','Threat Map','Geographic threat visualization','map'],
];
const navMeta = Object.fromEntries(navData.map(r=>[r[0],r]));

const STAT_PRESETS = {
  log:[['48,231','Events (24h)',''],['234','Errors','danger'],['1,847','Warnings','warning'],['46,150','Info','success']],
  report:[['142','Total Reports',''],['5','Standards',''],['8','Pending','warning'],['134','Completed','success']],
  ai:[['312','AI Queries','purple'],['99.2%','Accuracy','success'],['47ms','Avg Latency',''],['$2.34','Cost Today','warning']],
  fim:[['8,234','Files Watched',''],['3','Modified','warning'],['1','Critical','danger'],['100%','Coverage','success']],
  chart:[['+12%','Threats vs Last Week','danger'],['-34%','Auto-Blocked Up','success'],['847','Total Detections',''],['98.4%','Resolution Rate','success']],
  feed:[['24','Active Sources','success'],['8.2K','IOCs Today',''],['142','New CVEs','warning'],['15min','Refresh','']],
  playbook:[['14','Active','success'],['847','Executions',''],['98.4%','Success Rate','success'],['1.2s','Avg Runtime','']],
  score:[['87','Overall Score','success'],['A-','Grade','success'],['5','Critical Issues','danger'],['+3','Improved Today','success']],
  servers:[['14','Total','success'],['12','Healthy','success'],['1','Warning','warning'],['1','Offline','danger']],
  alert:[['23','Active','danger'],['156','Today','warning'],['98','Acknowledged','success'],['2,847','Total','']],
  update:[['v5.3.0','Current',''],['v5.3.1','Available','warning'],['14d','Last Update',''],['Auto','Mode','success']],
  email:[['1,234','Sent (30d)',''],['99.4%','Delivered','success'],['5','Bounced','warning'],['12','Recipients','']],
  agent:[['14','Total','success'],['13','Online','success'],['1','Offline','danger'],['v5.3.0','Build','']],
  edr:[['14','Endpoints',''],['847','Events Today',''],['3','Blocked','warning'],['100%','Coverage','success']],
  isolation:[['0','Currently Isolated','success'],['5','Total (30d)',''],['100%','Containment','success'],['avg 4m','Time to Isolate','']],
  memory:[['14','Hosts','success'],['128GB','RAM Inspected',''],['0','Threats','success'],['YARA','Engine','']],
  behavior:[['1,234','Baselines',''],['23','Anomalies','warning'],['5','Critical','danger'],['UEBA','Engine','']],
  hunt:[['14','Active Hunts',''],['847','Indicators',''],['5','Confirmed','danger'],['142','Hours Saved','success']],
  intel:[['24','Sources','success'],['48,234','IOCs',''],['142','Actors',''],['Live','Status','success']],
  mitre:[['14','Tactics',''],['234','Techniques',''],['87%','Coverage','success'],['45','Detections','']],
  health:[['13','Healthy','success'],['1','Warning','warning'],['0','Critical','success'],['99.8%','Uptime','success']],
  map:[['1,847','Live Attacks',''],['142','Countries',''],['🇨🇳','Top Origin','danger'],['🇺🇸','Top Target','']],
  telegram:[['1,847','Messages (30d)',''],['5','Active Chats','success'],['99.9%','Delivery','success'],['2s','Latency','']],
  ssl:[['14','Certificates','success'],['2','Expiring Soon','warning'],['0','Expired','success'],['100%','TLS 1.3','success']],
  simulator:[['14','Scenarios',''],['847','Runs',''],['92%','Detection','success'],['Safe','Mode','success']],
  forensics:[['14','Cases Open',''],['234','Artifacts',''],['48GB','Evidence',''],['OK','Chain-of-Custody','success']],
};

function statCardHTML(val, lbl, cls){
  const colorMap = {danger:'danger', warning:'warning', success:'success', purple:'purple'};
  const col = colorMap[cls];
  const clsAttr = cls ? ' '+cls : '';
  const styleAttr = col ? ' style="color:var(--'+col+')"' : '';
  return '<div class="stat-card'+clsAttr+'"><div class="stat-value"'+styleAttr+'>'+val+'</div><div class="stat-label">'+lbl+'</div></div>';
}

function buildPage(id){
  const meta = navMeta[id];
  if(!meta) return null;
  const icon=meta[1], title=meta[2], desc=meta[3], kind=meta[4];
  const div = document.createElement('div');
  div.className='page'; div.dataset.page=id;

  const presets = STAT_PRESETS[kind] || [['—','Coming Soon','']];
  const statsHtml = presets.map(p=>statCardHTML(p[0],p[1],p[2])).join('');

  let body='';
  const tag=(t,c)=>'<span class="tag '+c+'">'+t+'</span>';
  const row=(...c)=>'<tr>'+c.map(x=>'<td>'+x+'</td>').join('')+'</tr>';

  if(kind==='map'){
    body='<div class="card"><div class="card-header"><span class="card-title">🌍 Live Attack Map</span><a class="card-action">Full screen →</a></div>'+
      '<div style="background:radial-gradient(circle at 50% 40%,rgba(88,166,255,.15),transparent 70%),var(--bg-input);height:380px;border-radius:8px;position:relative;overflow:hidden">'+
      '<div style="position:absolute;top:30%;left:70%;font-size:24px">🔴</div>'+
      '<div style="position:absolute;top:35%;left:25%;font-size:20px">🟡</div>'+
      '<div style="position:absolute;top:55%;left:55%;font-size:22px">🔴</div>'+
      '<div style="position:absolute;top:45%;left:80%;font-size:18px">🔴</div>'+
      '<div style="position:absolute;top:60%;left:15%;font-size:16px">🟢</div>'+
      '<div style="position:absolute;top:25%;left:50%;font-size:14px">🟡</div>'+
      '<div style="position:absolute;bottom:14px;left:14px;font-size:11px;color:var(--text-dim)">🔴 Active · 🟡 Recon · 🟢 Defense</div>'+
      '</div></div>'+
      '<div class="card"><div class="card-header"><span class="card-title">🌐 Top Source Countries</span></div><div style="display:grid;gap:10px">'+
      [['🇨🇳 China','847',90,'danger'],['🇷🇺 Russia','524',62,'danger'],['🇰🇵 N. Korea','312',38,'danger'],['🇮🇷 Iran','187',24,'']].map(c=>
        '<div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>'+c[0]+'</span><span class="mono">'+c[1]+' attacks</span></div><div class="progress"><div class="progress-bar '+c[3]+'" style="width:'+c[2]+'%"></div></div></div>'
      ).join('')+'</div></div>';
  } else if(kind==='mitre'){
    const tactics=[['Initial Access',12,'danger'],['Execution',23,'danger'],['Persistence',8,'warning'],['Privilege Escalation',5,'warning'],['Defense Evasion',18,'danger'],['Credential Access',31,'danger'],['Discovery',14,'warning'],['Lateral Movement',3,'success'],['Collection',7,'warning'],['Exfiltration',2,'success'],['Command & Control',9,'warning'],['Impact',1,'success']];
    body='<div class="card"><div class="card-header"><span class="card-title">🎯 MITRE ATT&CK Coverage Matrix</span></div><div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:8px">'+
      tactics.map(t=>'<div style="background:var(--bg-input);padding:12px;border-radius:6px;border-left:3px solid var(--'+t[2]+')"><div style="font-size:12px;font-weight:600">'+t[0]+'</div><div style="font-size:20px;font-weight:700;color:var(--'+t[2]+');margin-top:4px">'+t[1]+'</div><div style="font-size:10px;color:var(--text-dim)">techniques</div></div>').join('')+'</div></div>';
  } else if(kind==='servers'){
    const srv=[['web-prod-01','10.0.1.10','Ubuntu 22.04','HEALTHY','success',0,'12s'],['db-master','10.0.1.20','Debian 12','HEALTHY','success',2,'8s'],['api-gateway','10.0.1.30','Alpine 3.19','HEALTHY','success',0,'15s'],['cache-01','10.0.1.40','Ubuntu 22.04','WARNING','warning',5,'32s'],['backup-srv','10.0.2.10','RHEL 9','HEALTHY','success',0,'45s'],['dev-staging','10.0.3.5','Debian 12','OFFLINE','danger','—','14m']];
    body='<div class="card"><div class="card-header"><span class="card-title">🖥️ Connected Servers</span><a class="card-action">+ Add Server</a></div><table><thead><tr><th>Server</th><th>IP</th><th>OS</th><th>Status</th><th>Threats</th><th>Last Sync</th></tr></thead><tbody>'+
      srv.map(s=>row('<b>'+s[0]+'</b>','<span class="mono">'+s[1]+'</span>',s[2],tag(s[3],s[4]),s[5],s[6]+' ago')).join('')+'</tbody></table></div>';
  } else if(kind==='agent'||kind==='health'){
    const ag=[['ag-7f2a','web-prod-01','5.3.0','ONLINE','success','1.2%','48 MB','3s'],['ag-9c4b','db-master','5.3.0','ONLINE','success','0.8%','52 MB','5s'],['ag-3e8d','api-gateway','5.3.0','ONLINE','success','1.5%','44 MB','2s'],['ag-1a5f','cache-01','5.2.9','UPDATE','warning','0.6%','40 MB','12s'],['ag-6b2e','dev-staging','5.3.0','OFFLINE','danger','—','—','14m']];
    body='<div class="card"><div class="card-header"><span class="card-title">📡 Deployed Agents</span></div><table><thead><tr><th>Agent</th><th>Hostname</th><th>Version</th><th>Status</th><th>CPU</th><th>RAM</th><th>Heartbeat</th></tr></thead><tbody>'+
      ag.map(a=>row('<span class="mono">'+a[0]+'</span>',a[1],a[2],tag(a[3],a[4]),a[5],a[6],a[7]+' ago')).join('')+'</tbody></table></div>';
  } else if(kind==='log'){
    const msgs=['user admin logged in from 10.0.0.5','config changed by root: firewall.rules','authentication failure: invalid token','scan completed: 847 files OK','API key rotated: openai','module enabled: rootkit-scanner','threat blocked: 185.220.101.42','report generated: pci-dss-2026q1','agent reconnected: ag-1a5f','webhook fired: telegram-bot','TLS handshake from 142.250.185.46','cron job: backup-daily','cache invalidated: threat-intel','db backup verified (1.2 GB)'];
    const lvls=[['INFO','info'],['WARN','warn'],['ERROR','err'],['OK','ok']];
    let logs='';
    for(let i=0;i<14;i++){
      const lv=lvls[i%4];
      const t=new Date(Date.now()-i*45000).toISOString().replace('T',' ').slice(0,19);
      logs+='<div class="log-line"><span class="log-time">'+t+'</span><span class="log-level '+lv[1]+'">'+lv[0]+'</span><span>'+msgs[i]+'</span></div>';
    }
    body='<div class="card"><div class="card-header"><span class="card-title">📋 '+title+' Stream</span></div>'+
      '<div class="input-row"><input placeholder="🔍 Search..."><select><option>All</option><option>Last hour</option><option>Last 24h</option></select></div>'+
      '<div style="background:var(--bg-input);border-radius:6px;max-height:480px;overflow-y:auto">'+logs+'</div></div>';
  } else if(kind==='ai'||kind==='intel'){
    body='<div class="card" style="border-left:4px solid var(--purple)"><div class="card-header"><span class="card-title">🤖 AI Insights — Latest Analysis</span></div><div class="threat-list">'+
      '<div class="threat-item"><span class="threat-icon">💡</span><div class="threat-body"><div class="threat-title">Recommendation: Enable HSTS on nginx</div><div class="threat-meta">Increases security score by +4 · Effort: 2 minutes · GPT-4o confidence 0.94</div></div></div>'+
      '<div class="threat-item warn"><span class="threat-icon">⚠️</span><div class="threat-body"><div class="threat-title">Pattern: Sustained brute-force from CN/RU subnets</div><div class="threat-meta">Recommend: temporary geo-block · Will reduce noise by ~78%</div></div></div>'+
      '<div class="threat-item info"><span class="threat-icon">📊</span><div class="threat-body"><div class="threat-title">Trend: Container vulns increased +23% vs last week</div><div class="threat-meta">Action: rebuild legacy-app from latest base image</div></div></div>'+
      '<div class="threat-item ok"><span class="threat-icon">✅</span><div class="threat-body"><div class="threat-title">Compliance ready: PCI-DSS audit can pass today</div><div class="threat-meta">All 12 mandatory controls verified · Generate report</div></div></div>'+
      '</div></div>';
  } else if(kind==='fim'){
    const f=[['/etc/passwd','MODIFIED','warning','23m','a3f2e8...','Diff →'],['/etc/shadow','OK','success','1m','7b1c9d...','—'],['/etc/sudoers','OK','success','1m','2e4f8a...','—'],['/etc/ssh/sshd_config','OK','success','2m','9c5b3e...','—'],['/var/www/html/.htaccess','DELETED','danger','5m','—','Restore →'],['/usr/bin/ps','TROJAN','danger','12m','⚠️ malware','Quarantine →']];
    body='<div class="card"><div class="card-header"><span class="card-title">📁 File Integrity Monitor</span></div><table><thead><tr><th>Path</th><th>Status</th><th>Last Check</th><th>Hash</th><th>Action</th></tr></thead><tbody>'+
      f.map(x=>row('<span class="mono">'+x[0]+'</span>',tag(x[1],x[2]),x[3]+' ago','<span class="mono">'+x[4]+'</span>','<a class="card-action">'+x[5]+'</a>')).join('')+'</tbody></table></div>';
  } else if(kind==='playbook'){
    const pb=[['SSH Brute Force Response','5+ failed logins / 1min','ban-ip, alert-telegram, log','2m','234/234'],['Cryptominer Quarantine','Process CPU >80% + suspicious','kill-pid, isolate, snapshot','5m','12/12'],['SQL Injection Block','WAF rule match','ban-ip-7d, alert-soc, capture','31m','89/89'],['Ransomware Containment','Mass file encryption','isolate-host, snapshot, alert','never','—'],['Insider Threat — Mass Download','>1GB / 5min','throttle, alert-manager, audit','2h','3/3']];
    body='<div class="card"><div class="card-header"><span class="card-title">📖 Available Playbooks</span><a class="card-action">+ New</a></div><table><thead><tr><th>Name</th><th>Trigger</th><th>Actions</th><th>Last Run</th><th>Success</th><th>Status</th></tr></thead><tbody>'+
      pb.map(p=>row('<b>'+p[0]+'</b>',p[1],'<span class="mono">'+p[2]+'</span>',p[3]+' ago',p[4],tag('ENABLED','success'))).join('')+'</tbody></table></div>';
  } else if(kind==='ssl'){
    const c=[['example.com','Let&#39;s Encrypt','2026-08-12','102','success','1.3','A+','success'],['api.example.com','Let&#39;s Encrypt','2026-08-12','102','success','1.3','A+','success'],['old.example.com','Sectigo','2026-05-25','23','warning','1.2','B','warning'],['legacy.example.com','GoDaddy','2026-05-12','10','danger','1.2','C','warning']];
    body='<div class="card"><div class="card-header"><span class="card-title">🔒 Monitored Certificates</span></div><table><thead><tr><th>Domain</th><th>Issuer</th><th>Expires</th><th>Days Left</th><th>TLS</th><th>Grade</th></tr></thead><tbody>'+
      c.map(x=>row('<span class="mono">'+x[0]+'</span>',x[1],x[2],tag(x[3],x[4]),x[5],tag(x[6],x[7]))).join('')+'</tbody></table></div>';
  } else if(kind==='isolation'){
    body='<div class="card"><div class="card-header"><span class="card-title">🔒 Network Isolation Controls</span></div>'+
      '<p style="color:var(--text-dim);font-size:13px;margin-bottom:16px">Isolate compromised endpoints with one click. Maintain SSH access for forensics.</p>'+
      '<div class="feature-grid">'+['web-prod-01','db-master','api-gateway','cache-01','backup-srv','dev-staging'].map(h=>'<div class="feature-row"><span class="feature-name"><span class="dot green"></span>'+h+'</span><button class="btn">🔒 Isolate</button></div>').join('')+'</div></div>';
  } else if(kind==='memory'||kind==='behavior'){
    body='<div class="card"><div class="card-header"><span class="card-title">'+icon+' '+title+' — Recent Findings</span></div><div class="threat-list">'+
      '<div class="threat-item ok"><span class="threat-icon">✅</span><div class="threat-body"><div class="threat-title">Baseline established for 14 hosts</div><div class="threat-meta">Profile updated · 1,234 normal patterns recorded</div></div></div>'+
      '<div class="threat-item warn"><span class="threat-icon">⚠️</span><div class="threat-body"><div class="threat-title">Anomaly: user admin logged in from new geolocation</div><div class="threat-meta">Usually 🇹🇭 Bangkok, now 🇷🇺 Moscow · MFA challenge sent</div></div></div>'+
      '<div class="threat-item"><span class="threat-icon">🔴</span><div class="threat-body"><div class="threat-title">Suspicious in-memory pattern detected (PID 31204)</div><div class="threat-meta">YARA rule shellcode_x86 matched · Process quarantined</div></div></div>'+
      '</div></div>';
  } else if(kind==='hunt'||kind==='forensics'){
    const ind=[['a3f2e8b91c4d...','SHA256','2d','3','HIGH','danger'],['185.220.101.42','IPv4','1d','234','HIGH','danger'],['evil.cn','Domain','3h','12','MED','warning'],['CVE-2024-3094','CVE','2h','1','CRITICAL','danger']];
    body='<div class="card"><div class="card-header"><span class="card-title">'+icon+' '+title+' Workspace</span></div>'+
      '<div class="input-row"><input placeholder="🔍 IOC, hash, IP, domain..."><button class="btn btn-primary">🔍 Hunt</button></div>'+
      '<table><thead><tr><th>Indicator</th><th>Type</th><th>First Seen</th><th>Hits</th><th>Confidence</th></tr></thead><tbody>'+
      ind.map(x=>row('<span class="mono">'+x[0]+'</span>',x[1],x[2]+' ago',x[3],tag(x[4],x[5]))).join('')+'</tbody></table></div>';
  } else if(kind==='telegram'||kind==='email'){
    const m=['🔴 CRITICAL: SSH brute force from 185.220.101.42','⚠️ Process xmrig (PID 23451) quarantined','🔴 SQL injection blocked from 192.241.220.44','✅ Daily backup completed (1.2 GB)','📊 Weekly compliance report ready'];
    body='<div class="card"><div class="card-header"><span class="card-title">'+icon+' Recent '+title+'</span></div><div style="display:grid;gap:10px">'+
      m.map((x,i)=>'<div style="background:var(--bg-input);padding:12px;border-radius:6px"><div style="font-size:13px">'+x+'</div><div style="font-size:11px;color:var(--text-dim);margin-top:4px">'+(i*7+2)+'m ago · delivered ✓</div></div>').join('')+'</div></div>';
  } else if(kind==='simulator'){
    const sc=[['🔓 SSH Brute Force','Test fail2ban'],['💉 SQL Injection','Test WAF'],['🦠 Malware Drop','Test EDR'],['🌊 DDoS','Test rate limit'],['🎣 Phishing','Test email filter'],['⛏️ Cryptominer','Test process monitor'],['📡 C2 Beacon','Test net anomaly'],['🔑 Cred Stuffing','Test login throttle']];
    body='<div class="card"><div class="card-header"><span class="card-title">🎯 Attack Scenarios</span><a class="card-action">+ Custom</a></div><div class="feature-grid">'+
      sc.map(x=>'<div class="feature-row"><span class="feature-name"><b>'+x[0]+'</b><br><small style="color:var(--text-dim)">'+x[1]+'</small></span><button class="btn btn-primary">▶️ Run</button></div>').join('')+'</div></div>';
  } else if(kind==='update'){
    body='<div class="card"><div class="card-header"><span class="card-title">🔄 Available Updates</span></div><div class="threat-list">'+
      '<div class="threat-item warn"><span class="threat-icon">📦</span><div class="threat-body"><div class="threat-title">anti-hacker v5.3.1 available</div><div class="threat-meta">Security fixes + new MITRE coverage · Released 2 days ago</div></div></div>'+
      '<div class="threat-item info"><span class="threat-icon">🛡️</span><div class="threat-body"><div class="threat-title">Threat signatures: 8,234 new IOCs</div><div class="threat-meta">Auto-updated · Last sync: 15m ago</div></div></div>'+
      '<div class="threat-item ok"><span class="threat-icon">🤖</span><div class="threat-body"><div class="threat-title">AI model: gpt-4o-2026-04-15 active</div><div class="threat-meta">Latest stable · No updates needed</div></div></div>'+
      '</div></div>';
  } else if(kind==='alert'){
    const al=[['CRITICAL','danger','SSH','Brute force from 185.220.101.42 (234 attempts)','2m'],['CRITICAL','danger','EDR','Cryptominer xmrig detected on web-prod-01','5m'],['HIGH','warning','WAF','SQL injection attempt blocked','31m'],['HIGH','warning','FIM','/etc/passwd modified outside change window','23m'],['MED','info','SSL','Cert legacy.example.com expires in 10 days','1h']];
    body='<div class="card"><div class="card-header"><span class="card-title">🔔 All Active Alerts</span><a class="card-action">Acknowledge All →</a></div><table><thead><tr><th>Severity</th><th>Source</th><th>Message</th><th>Time</th><th>Action</th></tr></thead><tbody>'+
      al.map(a=>row(tag(a[0],a[1]),a[2],a[3],a[4],'<a class="card-action">Ack →</a>')).join('')+'</tbody></table></div>';
  } else if(kind==='score'){
    const sb=[['🔥 Firewall & Network',95,'success'],['🔐 Auth & Access',92,'success'],['🛡️ Endpoint Protection',88,'success'],['📋 Compliance',85,''],['🔄 Patch Management',78,''],['📊 Monitoring',91,'success'],['🚨 Incident Response',82,''],['💾 Backup & Recovery',74,'danger']];
    body='<div class="card"><div class="card-header"><span class="card-title">💯 Security Score Breakdown</span></div>'+
      '<div style="text-align:center;padding:30px 0"><div style="font-size:72px;font-weight:800;color:var(--success);line-height:1">87</div><div style="font-size:14px;color:var(--text-dim);margin-top:8px">Grade A- · Top 8% of similar systems</div></div>'+
      '<div style="display:grid;gap:14px">'+sb.map(x=>'<div><div style="display:flex;justify-content:space-between;font-size:13px;margin-bottom:4px"><span>'+x[0]+'</span><span><b>'+x[1]+'</b>/100</span></div><div class="progress"><div class="progress-bar '+x[2]+'" style="width:'+x[1]+'%"></div></div></div>').join('')+'</div></div>';
  } else if(kind==='chart'){
    let bars='';
    for(let i=0;i<30;i++){bars+='<div class="bar" style="height:'+(20+Math.floor(Math.random()*70))+'%"></div>';}
    body='<div class="card"><div class="card-header"><span class="card-title">📈 '+title+' — Last 30 days</span></div>'+
      '<div class="chart-container">'+bars+'</div>'+
      '<div style="display:flex;justify-content:space-between;font-size:10px;color:var(--text-dim);margin-top:8px"><span>30d ago</span><span>20d</span><span>10d</span><span>now</span></div></div>';
  } else if(kind==='report'){
    const rp=[['PCI-DSS Q1 2026','Compliance','2h','HTML, PDF'],['Weekly Security Summary','Operations','1d','HTML, JSON'],['Incident Report — IR-2026-0142','Incident','3d','PDF'],['Vulnerability Assessment','Technical','5d','HTML, CSV'],['HIPAA Audit Trail','Compliance','1w','PDF'],['Monthly Executive Summary','Management','2w','PDF']];
    body='<div class="card"><div class="card-header"><span class="card-title">📑 Recent Reports</span><a class="card-action">+ Generate New</a></div><table><thead><tr><th>Report</th><th>Type</th><th>Generated</th><th>Format</th><th>Action</th></tr></thead><tbody>'+
      rp.map(r=>row(r[0],r[1],r[2]+' ago',r[3],'<a class="card-action">📄 Download</a>')).join('')+'</tbody></table></div>';
  } else if(kind==='edr'){
    const ev=[['2s','web-prod-01','process_create','nginx → php-fpm','ALLOWED','success'],['5s','db-master','file_write','mysqld → /var/lib/mysql/...','ALLOWED','success'],['12s','web-prod-01','net_connect','curl → 185.220.101.42:80','BLOCKED','danger'],['23s','cache-01','process_create','bash → /tmp/.x/.bash','QUARANTINED','danger'],['34s','api-gateway','file_read','node → /etc/shadow','FLAGGED','warning'],['45s','web-prod-01','kmod_load','insmod hide_proc.ko','BLOCKED','danger']];
    body='<div class="card"><div class="card-header"><span class="card-title">🛡️ EDR — Endpoint Activity (Live)</span></div><table><thead><tr><th>Time</th><th>Endpoint</th><th>Event</th><th>Process</th><th>Action</th></tr></thead><tbody>'+
      ev.map(e=>row(e[0],e[1],e[2],'<span class="mono">'+e[3]+'</span>',tag(e[4],e[5]))).join('')+'</tbody></table></div>';
  } else if(kind==='feed'){
    const fd=[['AbuseIPDB','IP reputation','24,531','ACTIVE','success'],['AlienVault OTX','OSINT pulses','8,234','ACTIVE','success'],['VirusTotal','File hashes','142,847','ACTIVE','success'],['MISP','Threat sharing','1,234','ACTIVE','success'],['Shodan','Exposed services','847','ACTIVE','success'],['CISA KEV','Known exploited','389','ACTIVE','success']];
    body='<div class="card"><div class="card-header"><span class="card-title">🌐 Configured Threat Intel Feeds</span></div><table><thead><tr><th>Source</th><th>Type</th><th>IOCs</th><th>Status</th></tr></thead><tbody>'+
      fd.map(f=>row('<b>'+f[0]+'</b>',f[1],f[2],tag(f[3],f[4]))).join('')+'</tbody></table></div>';
  } else {
    body='<div class="card"><div class="card-header"><span class="card-title">'+icon+' '+title+' — Quick View</span></div>'+
      '<p style="color:var(--text-dim);font-size:13px">'+desc+'</p>'+
      '<div class="threat-list" style="margin-top:14px">'+
      '<div class="threat-item ok"><span class="threat-icon">✅</span><div class="threat-body"><div class="threat-title">Module is healthy and active</div><div class="threat-meta">Last check: 30s ago · 0 errors</div></div></div>'+
      '<div class="threat-item info"><span class="threat-icon">📊</span><div class="threat-body"><div class="threat-title">View detailed metrics</div><div class="threat-meta">Click to expand · Configurable thresholds</div></div></div>'+
      '</div></div>';
  }

  div.innerHTML =
    '<div class="page-header">'+
      '<div><h2 class="page-title">'+icon+' '+title+'</h2>'+
      '<p style="color:var(--text-dim);font-size:13px;margin-top:4px">'+desc+'</p></div>'+
      '<div><button class="btn">🔄 Refresh</button> <button class="btn btn-primary">⚙️ Configure</button></div>'+
    '</div>'+
    '<div class="stats">'+statsHtml+'</div>'+
    body;

  if(ctaBox) mainEl.insertBefore(div, ctaBox);
  else mainEl.appendChild(div);
  return div;
}

document.querySelectorAll('.nav-item').forEach(function(n){
  const id = n.dataset.page;
  if(id && !document.querySelector('.page[data-page="'+id+'"]')) buildPage(id);
});

if(!document.querySelector('.nav-item.active')){
  const first = document.querySelector('.nav-item[data-page="dashboard"]');
  if(first) first.classList.add('active');
}

const searchInput = document.getElementById('navSearch');
if(searchInput){
  searchInput.addEventListener('input', function(e){
    const q = e.target.value.toLowerCase().trim();
    document.querySelectorAll('.nav-item').forEach(function(n){
      const txt = n.textContent.toLowerCase();
      n.classList.toggle('dim', q && !txt.includes(q));
    });
  });
}

