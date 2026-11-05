# Incident report CASE-03: Linux web server compromise

> All data is synthetic. Victim "Northwind Logistics" is fictional.

|  |  |
| --- | --- |
| Classification | TLP:AMBER |
| Severity | HIGH |
| Incident type | Web server compromise via unrestricted file upload |
| Lead analyst | JP Scirica (Tier 2 lab exercise) |
| Detection source | Outbound netflow to a mining-pool port |
| Status | Not over - persistence present |
| Report generated (UTC) | 2026-11-01T00:00:00Z |

## 1. Executive summary

On 2026-10-19, an attacker abused an unrestricted file-upload endpoint on the public web server web01 to drop a web shell, then ran 4 discovery commands as the web-service account, escalated to root through a sudo misconfiguration, and installed SSH-key and cron persistence plus a crypto-miner beaconing to 203[.]0[.]113[.]77:3333. A single attempt to pivot to a second internal host over SSH failed and that host is not compromised. A public-facing customer portal host was fully compromised to root and used for crypto-mining, degrading service and incurring resource cost. The attacker read /etc/passwd and installed persistence, so the host must be treated as untrusted and rebuilt. No evidence of customer-data access on this host, and the one attempt to pivot deeper into the internal network failed.

## 2. Scope

Answers to the investigation's scoping questions, each computed from the evidence:

| Scope | Question | Answer | Evidence refs |
| --- | --- | --- | --- |
| how | Which HTTP request gave the attacker initial access? | POST /app/upload.php | 1 |
| how | Where on disk is the web shell? | /var/www/html/uploads/inv_8842.php | 1 |
| how | Which URL did the attacker use to drive it? | /uploads/inv_8842.php | 1 |
| who | Every external IP that uploaded to or invoked the web shell. | 203[.]0[.]113[.]113 | 3 |
| how far | Every discovery command run as www-data, in order. | id; uname -a; whoami; cat /etc/passwd | 4 |
| how far | How did the attacker get from www-data to root? | sudo /usr/bin/tar by www-data | 2 |
| how far | Every persistence artifact to remove (cron, SSH keys, dropped binaries). | authorized_keys:/root/.ssh/authorized_keys; cron:/tmp/.sysupd/kworkerd; file:/tmp/.sysupd/kworkerd | 3 |
| how far | The outbound mining-pool / C2 destination (ip:port). | 203[.]0[.]113[.]77:3333 | 3 |
| how far | Did the attacker try to reach another internal host? Which one? | 10[.]0[.]10[.]9 | 3 |
| how far | Did that attempt succeed? Prove it from the target host's auth log. | no | 3 |
| how far | What log-tampering action was attempted? | truncate -s0 /var/log/nginx/access.log | 1 |
| is it over | Is attacker persistence or outbound mining still active? | yes | 6 |

## 3. Root cause

The Tier 1 ticket guessed an SSH brute force and suggested app02 was also compromised. The investigation shows the entry point was an unrestricted file upload on web01 that dropped a web shell - not SSH. The SSH failures on app02 were the attacker attempting lateral movement FROM web01, and those attempts failed (no Accepted line on app02 for 10.0.10.5), so app02 was targeted but is not compromised.

**Correction to the escalation ticket.** Entry was an unrestricted file upload, not an SSH brute force, and the second host was targeted but not compromised.

## 4. Technical timeline (UTC)

| Time (UTC) | Source | Action | Actor | Src IP | Outcome | Target |
| --- | --- | --- | --- | --- | --- | --- |
| 2025-10-21T06:05:00Z | auditd | execve | www-data |  | success | /usr/bin/sudo |
| 2026-10-19T06:01:30Z | weblog | GET |  | 203.0.113.113 | 200 | /uploads/inv_8842.php?cmd=id |
| 2026-10-19T06:02:30Z | weblog | GET |  | 203.0.113.113 | 200 | /uploads/inv_8842.php?cmd=uname%20-a |
| 2026-10-19T06:03:30Z | weblog | GET |  | 203.0.113.113 | 200 | /uploads/inv_8842.php?cmd=whoami |
| 2026-10-19T06:04:30Z | weblog | GET |  | 203.0.113.113 | 200 | /uploads/inv_8842.php?cmd=cat%20/etc/passwd |
| 2026-10-19T06:10:00Z | weblog | GET |  | 203.0.113.113 | 200 | /uploads/inv_8842.php?cmd=download%20[redacted] |
| 2026-10-19T06:15:00Z | authlog | sudo | www-data |  | success | web01 |
| 2026-10-19T06:27:00Z | netflow | flow |  | 10.0.10.5 | allow | 203.0.113.77:3333 |
| 2026-10-19T06:30:00Z | weblog | GET |  | 203.0.113.113 | 200 | /uploads/inv_8842.php?cmd=truncate%20-s0%20/var/log/nginx/access.log |
| 2026-10-19T06:37:00Z | netflow | flow |  | 10.0.10.5 | allow | 203.0.113.77:3333 |
| 2026-10-19T06:40:00Z | authlog | ssh_login | root | 10.0.10.5 | failure | app02 |
| 2026-10-19T06:40:01Z | authlog | ssh_login | root | 10.0.10.5 | failure | app02 |
| 2026-10-19T06:40:02Z | authlog | ssh_login | root | 10.0.10.5 | failure | app02 |
| 2026-10-19T06:47:00Z | netflow | flow |  | 10.0.10.5 | allow | 203.0.113.77:3333 |

## 5. Indicators of compromise

All indicators are defanged.

| Type | Indicator (defanged) | Class | Context |
| --- | --- | --- | --- |
| ip | 203[.]0[.]113[.]113 | documentation | attacker web + SSH source |
| path | /var/www/html/uploads/inv_8842[.]php |  | web shell |
| ip | 203[.]0[.]113[.]77 | documentation | crypto-mining pool |
| path | /tmp/[.]sysupd/kworkerd |  | crypto-miner binary |

## 6. ATT&CK mapping

| Technique | Name | Tactic |
| --- | --- | --- |
| T1190 | Exploit Public-Facing Application | Initial Access |
| T1505.003 | Server Software Component: Web Shell | Persistence |
| T1059.004 | Command and Scripting Interpreter: Unix Shell | Execution |
| T1082 | System Information Discovery | Discovery |
| T1087.001 | Account Discovery: Local Account | Discovery |
| T1548.003 | Abuse Elevation Control Mechanism: Sudo and Sudo Caching | Privilege Escalation |
| T1098.004 | Account Manipulation: SSH Authorized Keys | Persistence |
| T1053.003 | Scheduled Task/Job: Cron | Persistence |
| T1021.004 | Remote Services: SSH | Lateral Movement |
| T1070.002 | Indicator Removal: Clear Linux or Mac System Logs | Defense Evasion |

## 7. Containment and eradication

| Action | Rationale | Tradeoff |
| --- | --- | --- |
| Network-isolate web01 immediately (egress block + pull from the LB pool). | Stops mining traffic and any further pivot while preserving the host for forensics. | Isolating vs. powering off: isolation preserves volatile memory and running state for forensics, power-off guarantees the miner stops but destroys that evidence. Isolation is preferred here because the second host was not reached.  |
| Block outbound to the mining pool (203.0.113.77:3333) at the firewall. | Defence in depth in case isolation is lifted early. | None. |
| Remove the web shell, cron job, dropped miner and the attacker's authorized_keys entry. | These are the persistence set; all must go together or the host reinfects. | Capture file hashes and the cron/key contents for the report before deletion. |
| Do NOT reset app02 SSH blindly; confirm first that no Accepted login occurred. | The ticket's app02 assumption is wrong; unnecessary resets waste time and trust. | Still rotate the deploy key that was abused, since it was added by the attacker. |

## 8. Recovery

- Rebuild web01 from a known-good image; do not try to clean in place (root compromise).
- {'Fix the upload endpoint': 'validate content type, store outside the web root, deny exec.'}
- Remove the sudoers entry that let www-data run a binary as root.
- Rotate the deploy SSH key and audit authorized_keys across the fleet.
- Restore data from backup taken before 2026-10-19 06:00 UTC.

## 9. Lessons learned

- Unrestricted upload + executable web root is the whole kill chain's foundation.
- A service account with any sudo-as-root entry is a privilege-escalation primitive.
- Prove lateral movement failed from the TARGET host's logs, not the source host's intent.
- Netflow to a mining port is a good trailing indicator but a late one; catch the upload earlier.

## 10. Detection gaps and new detection rules

| Gap | New rule |
| --- | --- |
| No alert on a new executable file appearing under an uploads directory. | detections/webshell_upload.sigma.yml |
| No auditd rule flagging a web-service account invoking sudo. | detections/www_data_sudo.auditd.rules |
| No alert on a request to a /uploads/ path carrying a cmd= parameter. | detections/webshell_cmd_param.sigma.yml |

See the case `detections/` directory for the full rule text. Each rule is evaluated in the test suite against both the incident evidence (must fire) and the benign look-alike events (must stay quiet).

