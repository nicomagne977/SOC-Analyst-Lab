# Incident 03 — Lateral Movement + Privilege Escalation

| | |
|---|---|
| **Status** | 🚧 In progress |
| **MITRE ATT&CK** | [T1046](https://attack.mitre.org/techniques/T1046/), [T1018](https://attack.mitre.org/techniques/T1018/), [T1021.004](https://attack.mitre.org/techniques/T1021/004/), [T1548.003](https://attack.mitre.org/techniques/T1548/003/), [T1003.007](https://attack.mitre.org/techniques/T1003/007/), [T1003.008](https://attack.mitre.org/techniques/T1003/008/) |
| **Severity** | Critical — root on a second host + credential dump |
| **Difficulty** | Advanced |
| **Estimated duration** | ~3 h |
| **Missing** | Reproduction script (`attack/`), queries in `detection/kibana_queries.md` (currently inline below), NIST incident report (`report/incident_report.md`) — its timeline is ready: [`report/timeline.md`](report/timeline.md). |

> Checklist: [definition of done](../../notes/scenario-definition-of-done.md)

## Scenario Overview

After gaining initial access on a low-privilege user account (from Incident 01 or 02), the attacker pivots through the internal network. They discover a second host, exploit a misconfigured sudo rule, escalate to root, and dump credentials from memory.

## MITRE ATT&CK Mapping

| Tactic | Technique | ID |
|--------|-----------|-----|
| Discovery | Network Service Discovery | T1046 |
| Discovery | Remote System Discovery | T1018 |
| Lateral Movement | Remote Services: SSH | T1021.004 |
| Privilege Escalation | Sudo and Sudo Caching | T1548.003 |
| Credential Access | OS Credential Dumping: Proc Filesystem | T1003.007 |
| Credential Access | OS Credential Dumping: /etc/passwd and /etc/shadow | T1003.008 |

## Attack Flow

> Timestamped timeline of the attack across both hosts, rebuilt from the sample logs: [`report/timeline.md`](report/timeline.md).

```
[Attacker on ubuntu-victim as john]
        ↓
[1] nmap internal scan → discovers 172.16.0.30 (second host)
        ↓
[2] SSH into 172.16.0.30 with reused credentials
        ↓
[3] sudo -l → finds misconfigured: NOPASSWD: /usr/bin/find
        ↓
[4] sudo find / -exec /bin/bash \; → root shell
        ↓
[5] cat /etc/shadow + dd /proc/<sshd>/mem → dump password hashes and memory
        ↓
[6] Exfiltrate hashes to attacker C2
```

## Sudo Misconfiguration (GTFOBins Exploit)

The victim has this in `/etc/sudoers` (intentionally misconfigured for the lab):
```
john ALL=(ALL) NOPASSWD: /usr/bin/find
```

This allows privilege escalation via:
```bash
sudo find / -exec /bin/bash -p \; -quit
# Now running as root
```

## What You'll Learn

- Internal network scanning and pivoting
- Detecting lateral movement in SIEM
- Identifying sudo misconfiguration as an attack vector
- Understanding GTFOBins techniques
- Credential dumping detection

## Lab Setup for This Scenario

```bash
# Add intentional sudo misconfiguration on victim
echo "john ALL=(ALL) NOPASSWD: /usr/bin/find" | sudo tee -a /etc/sudoers.d/john-lab

# Create second VM or use same VM with a second user
sudo useradd -m -s /bin/bash victim2
echo "victim2:password123" | sudo chpasswd
```

## Key Files

| File | Description |
|------|-------------|
| `logs/kern.log.sample` | UFW entries on `ubuntu-target` (172.16.0.30): SYN scan from `ubuntu-victim` |
| `logs/auth.log.sample` | `ubuntu-target` auth.log: SSH pivot, `sudo -l`, `sudo find -exec` |
| `logs/audit.log.sample` | auditd on both hosts: `nmap`/`ssh` on the victim, `/etc/shadow` and `/proc/PID/mem` reads on the target |
| `detection/wazuh_rule.xml` | Wazuh custom rules (cascade 100301 → 100308) |
| `detection/test_wazuh_rule.py` | Checks the Wazuh rules against the sample logs (no Wazuh needed) |
| `timeline_rules.json` | Patterns → event, ATT&CK technique and phase used to build the timeline |
| [`report/timeline.md`](report/timeline.md) | Incident timeline generated from the sample logs by `tools/build_timeline.py` |

All sample data is fictitious: lab addresses in 172.16.0.0/24, Internet noise and the exfiltration server in documentation ranges (198.51.100.0/24, 203.0.113.0/24).

## Detection Logic

The rules in `detection/wazuh_rule.xml` follow the attack flow and correlate the two hosts:

| Rule | Level | Trigger | MITRE |
|------|-------|---------|-------|
| 100301 | 3 | TCP SYN from an internal (RFC 1918) host blocked by UFW | T1046 |
| 100302 | 10 | 10 × 100301 from the same source within 20 s = internal port scan | T1046, T1018 |
| 100303 | 13 | Successful SSH login from a host that triggered 100302 less than 10 min ago = lateral movement | T1021.004 |
| 100304 | 5 | `sudo -l` (logged as `COMMAND=list`) | T1548.003 |
| 100305 | 12 | Sudo rule abused to spawn a shell (GTFOBins: `find -exec`, `vim -c :!`, `awk system()`, `env`) | T1548.003 |
| 100306 | 12 | `/etc/shadow` read (auditd key `shadow_read`) by anything other than `sshd`, `unix_chkpwd`, `passwd`, `chpasswd` | T1003.008 |
| 100307 | 12 | `/proc/PID/mem` read (e.g. `dd if=/proc/702/mem`) | T1003.007 |
| 100308 | 15 | 100306 or 100307 less than 10 min after 100305 = escalation followed by credential dumping | T1548.003, T1003.007, T1003.008 |

auditd prerequisites on the monitored hosts:

```bash
sudo auditctl -w /etc/shadow -p r -k shadow_read
sudo auditctl -a always,exit -F arch=b64 -S execve -k exec
```

The sample logs also contain legitimate events (admin SSH login without scan, `sudo find … -delete`, `/etc/shadow` read by `sshd` and `unix_chkpwd`, Internet scanner, mDNS) that must not raise any alert.

```bash
python3 detection/test_wazuh_rule.py   # validates the patterns and correlations against logs/*.sample
```

## Investigation Queries

```kql
# Detect nmap scan
message: "portscan" OR (message: "SYN" AND network.direction: "inbound" AND destination.port_range: "1-65535")

# Detect sudo abuse
program: "sudo" AND message: "/usr/bin/find"

# Detect shadow file access
message: "/etc/shadow" AND (program: "cat" OR program: "find")
```
