# Ticket SOC-2026-09-3920 (escalated from Tier 1)

> Synthetic ticket for a fictional company. Reproduced as received.

| Field | Value |
| --- | --- |
| Opened | 2026-09-30 07:20 UTC |
| Source | GuardDuty (3 high-severity findings) + secret-scanning email |
| Account | 111122223333 (prod) |
| Priority | P1 |

**Summary.** GuardDuty flagged API calls from a malicious IP using developer
dev-jchen's access key, then a CryptoCurrency finding on EC2. Secret scanning says the
key was pushed to a public GitHub repo on 2026-09-27.

**Tier 1 actions.** Deactivated dev-jchen's access key AKIAEXAMPLEDEVKEY001 at 07:18 UTC.

**Tier 1 assessment.** Crypto-mining only, in us-east-1. No data access seen.
Need the instances found and killed.

**Ask for Tier 2.** Scope, clean up, and a cost estimate for finance.
