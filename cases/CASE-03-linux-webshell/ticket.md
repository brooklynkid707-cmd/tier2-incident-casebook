# Ticket SOC-2026-10-4488 (escalated from Tier 1)

> Synthetic ticket for a fictional company. Reproduced as received.

| Field | Value |
| --- | --- |
| Opened | 2026-10-19 07:15 UTC |
| Source | Netflow alert: web01 (10.0.10.5) outbound to 203.0.113.77:3333 |
| Host | web01 - public customer portal (nginx + PHP) |
| Priority | P2 |

**Summary.** web01 is talking to a known mining-pool port. CPU is pegged. Also seeing
SSH failures on app02 at 06:40.

**Tier 1 assessment.** Probably brute-forced over SSH (failed logins on app02 look like
the same attacker). Recommend blocking the pool IP and resetting SSH passwords on both
hosts.

**Ask for Tier 2.** Confirm entry point, check whether app02 is also compromised.
