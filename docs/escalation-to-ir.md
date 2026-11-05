# Escalation to IR lead - handoff template

Fill this out when an incident crosses one of the decision points in
`methodology.md`. Keep it to one page. Everything here should already be in your
notes from the scoping loop.

---

**Incident ID:** `____`  **Date/time (UTC):** `____`  **Handing analyst:** `____`

**One-line summary:** `____`

**Classification / severity:** `TLP:____` / `____`

## Why this is being escalated now
_(Which decision point tripped: confirmed PII exfil, fraud in flight, standing
admin creds, scope beyond one shift, customer notification. One or two lines.)_

## Current scope (as proven, with evidence)
| Scope question | Answer | Evidence |
| --- | --- | --- |
| Who (identities/hosts/IPs) | | |
| Initial access vector | | |
| How far (data/mailboxes/hosts) | | |
| Persistence present | | |
| Is it over | | |

## Containment already performed
| Action | Time (UTC) | Effect | Reversible? |
| --- | --- | --- | --- |
| | | | |

## Containment NOT yet performed (and why)
_(e.g. holding off on token revocation to watch the attacker - or the opposite.
State the tradeoff you are leaving for the IR lead to decide.)_

## Immediate risks if we do nothing in the next hour
- `____`

## Recommended next actions
1. `____`
2. `____`

## Stakeholders to notify
- [ ] IR lead
- [ ] Legal / DPO (if regulated data involved)
- [ ] Affected business owner (Finance / AP / product)
- [ ] Customer / vendor (if contractual or fraud exposure)
- [ ] Cloud / platform owner (if cloud account affected)

## Evidence location
_(Where the raw logs, exported findings and report live. Chain-of-custody note if
this may become a legal matter.)_

---
> Synthetic template for a fictional company. No real data.
