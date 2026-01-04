# 🐧 Linux Security Commands Reference

## Network Commands

### ss (Socket Statistics)
```bash
# List all connections
ss -tuln

# Show processes
ss -tulnp

# TCP connections
ss -t state established

# Specific port
ss -tlnp | grep :22
```

### netstat
```bash
# All connections
netstat -an

# With process names
netstat -tulpn

# Specific port
netstat -an | grep :80
```

### iptables
```bash
# List rules
iptables -L -n -v

# Block IP
iptables -A INPUT -s 1.2.3.4 -j DROP

# Allow port
iptables -A INPUT -p tcp --dport 22 -j ACCEPT

# Save rules
iptables-save > /etc/iptables.rules
```

### tcpdump
```bash
# Capture all
tcpdump -i eth0

# Specific IP
tcpdump -i eth0 host 1.2.3.4

# Specific port
tcpdump -i eth0 port 22
```

## Process Commands

### ps
```bash
# All processes
ps aux

# Specific user
ps -u root

# With tree
ps axjf
```

### top/htop
```bash
# Interactive
top

# Batch mode
top -b -n 1

# Sort by memory
top -o %MEM
```

### kill
```bash
# Kill by PID
kill 1234

# Force kill
kill -9 1234

# Kill by name
pkill -f "process_name"

# Kill all of name
killall httpd
```

## File Commands

### find
```bash
# Files modified today
find / -mtime -1

# Executable files
find /tmp -type f -executable

# SUID files
find / -perm -4000 -type f

# World writable
find / -perm -002 -type f
```

### lsof
```bash
# Open files by process
lsof -p 1234

# Files on port
lsof -i :22

# Deleted files still open
lsof +L1
```

### stat
```bash
# File info
stat /etc/passwd

# Access time
stat -c %x /etc/passwd
```

## User Commands

### who/w
```bash
# Logged in users
who
w

# Login history
last

# Bad logins
lastb
```

### passwd/shadow
```bash
# List users
cat /etc/passwd

# Check password age
chage -l username

# Lock account
usermod -L username
```

## Log Commands

### journalctl
```bash
# All logs
journalctl

# Specific service
journalctl -u sshd

# Since time
journalctl --since "1 hour ago"

# Follow live
journalctl -f
```

### grep in logs
```bash
# Failed SSH
grep "Failed password" /var/log/auth.log

# Accepted SSH
grep "Accepted" /var/log/auth.log

# Multiple patterns
grep -E "Failed|Accepted" /var/log/auth.log
```

## Fail2ban Commands

### Status
```bash
# Overall status
fail2ban-client status

# Specific jail
fail2ban-client status sshd
```

### Ban/Unban
```bash
# Ban IP
fail2ban-client set sshd banip 1.2.3.4

# Unban IP
fail2ban-client set sshd unbanip 1.2.3.4

# List banned
fail2ban-client get sshd banned
```

## Docker Commands

### Container Management
```bash
# List containers
docker ps -a

# Logs
docker logs container_name

# Shell access
docker exec -it container_name bash

# Inspect
docker inspect container_name
```

### Security
```bash
# Running as root?
docker inspect --format='{{.Config.User}}' container_name

# Privileges
docker inspect --format='{{.HostConfig.Privileged}}' container_name
```

## System Info

### Resources
```bash
# Memory
free -h

# Disk
df -h

# CPU
mpstat
nproc

# Load
uptime
cat /proc/loadavg
```

### Services
```bash
# List services
systemctl list-units --type=service

# Status
systemctl status nginx

# Restart
systemctl restart nginx
```

## Security Scanning

### rkhunter
```bash
# Full scan
rkhunter --check

# Update database
rkhunter --update
```

### chkrootkit
```bash
# Run check
chkrootkit

# Quiet mode
chkrootkit -q
```

### Lynis
```bash
# Audit system
lynis audit system
```

## Quick Cheatsheet

| Task | Command |
|------|---------|
| Who's logged in | `w` |
| Open ports | `ss -tulnp` |
| Active connections | `netstat -an` |
| Process list | `ps aux` |
| Kill process | `kill -9 PID` |
| Block IP | `iptables -A INPUT -s IP -j DROP` |
| Ban with fail2ban | `fail2ban-client set sshd banip IP` |
| Check logs | `journalctl -f` |
| Find recent files | `find / -mtime -1` |
| Docker status | `docker ps` |
| Memory usage | `free -h` |
| Disk usage | `df -h` |
