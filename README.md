![Tier 2 Incident Casebook](docs/images/cover.png)

# Tier 2 Incident Casebook (`casebook`)

Three end-to-end Tier 2 SOC investigations - from Tier 1 escalation to scoped root cause, containment and lessons learned - reproducible from raw synthetic evidence.

![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue) ![License: MIT](https://img.shields.io/badge/license-MIT-green) ![Tests](https://img.shields.io/badge/tests-139%20passing-brightgreen) ![Dependencies](https://img.shields.io/badge/deps-stdlib%20%2B%20pyyaml-lightgrey)

## Why this project exists

A Tier 1 analyst escalates a ticket that is short, partial and - often - wrong in a
detail or two. The Tier 2 analyst has to take the raw logs from several systems and
answer the questions that actually scope an incident: who, what, when, how did they
get in, how far did they get, and is it over. Then they have to make containment
decisions with real tradeoffs and write it up for two audiences at once - an
executive who needs the business impact in five sentences and an engineer who needs
the exact artifacts to remove. This repo works three such incidents from raw
synthetic evidence. The point is not that the tooling is novel; it is that **every
conclusion in every report is computed from the evidence by code**, with a reference
back to the log line that proves it, and the test-suite checks each answer against a
planted ground truth the analytics never see.

## What it demonstrates

- Multi-source log parsing to a common event model: Entra ID sign-ins, M365
  Unified Audit Log, message trace, proxy logs, AWS CloudTrail (management + S3
  data events), VPC flow logs, GuardDuty findings, nginx access logs, `auth.log`,
  auditd EXECVE/SYSCALL, cron logs, netflow and AIDE file-integrity diffs
- Scoping logic that distinguishes the attacker from benign look-alikes:
  stolen-session replay vs. legitimate travel, a hidden BEC inbox rule vs. a real
  newsletter filter, a leaked key's use vs. the developer's own, a web-shell
  `cmd=` request vs. a vulnerability scanner's 404s
- Correct handling of the hard cases: users who clicked a phishing link but were
  **not** compromised (ruled out explicitly), exact exfiltrated byte counts, a
  lateral-movement attempt proven **failed** from the target host's own log
- Ground-truth scoring with per-question precision/recall (100% on all three cases)
- Incident reports with an executive summary, scope table, UTC timeline, defanged
  IOC table, ATT&CK mapping, containment with tradeoffs, recovery and lessons
- New detection rules written from each case's lessons - KQL, Sigma, a
  CloudTrail/Athena SQL query, an EventBridge pattern and an auditd rule - with a
  minimal Sigma evaluator that proves each rule fires on the incident and stays
  quiet on the benign noise
- 139 pytest tests: parsers, every analytic answer, benign exclusions, determinism,
  scoring, reports, detections and the CLI

## For hiring managers (30-second version)

| Tier 2 SOC job requirement | Where it is proven in this repo |
| --- | --- |
| Investigate escalated incidents end to end | `cases/CASE-0N-*/` - ticket -> evidence -> report, three times |
| Determine scope and root cause from raw logs | `casebook/analytics/case0N.py` answers each `questions.yaml` item from evidence |
| Correct a wrong Tier 1 assessment | Each `ticket.md` has a planted error; "Root cause" in each `report.md` corrects it |
| Work across identity, cloud and endpoint sources | 14 parsers in `casebook/parsers/` normalise to one event model |
| Separate true positives from benign look-alikes | Benign-exclusion tests in `tests/test_case0N.py` |
| Quantify impact (data, cost) | Exact exfil bytes (CASE-02), illustrative mining cost, affected-mailbox counts |
| Make containment decisions with tradeoffs | "Containment and eradication" table in each report (`narrative.yaml`) |
| Write for executives and engineers | Executive summary + technical body in each `report.md` |
| Close the loop with detections | `cases/CASE-0N-*/detections/` + firing tests in `tests/test_detections.py` |
| Know when to escalate (IR lead / legal / customer) | `docs/methodology.md` and `docs/escalation-to-ir.md` |

## Framework mapping

| Area | Security+ SY0-701 | MITRE ATT&CK | NIST CSF 2.0 | NIST SP 800-61 |
| --- | --- | --- | --- | --- |
| CASE-01 M365 BEC / AiTM | 2.2 social engineering (BEC); 3.2 email security (SPF/DKIM/DMARC); 4.6 IAM (MFA, conditional access) | T1566.002, T1557, T1539, T1550.004, T1114.003, T1564.008, T1078.004 | DE.AE, DE.CM, RS.AN | Detection & analysis, Containment |
| CASE-02 AWS leaked key | 2.4 indicators; 3.1 cloud; 4.9 investigation sources; 5.3 data/evidence | T1552.001, T1087.004, T1530, T1537, T1136.003, T1098.001, T1496, T1562.008 | ID.RA, DE.AE, RS.MI | Analysis, Containment & eradication |
| CASE-03 Linux web shell | 2.3 app attacks (upload, web shell); 2.4 LOTL; 4.8 IR | T1190, T1505.003, T1059.004, T1548.003, T1098.004, T1053.003, T1070.002 | DE.CM, RS.AN, RC.RP | Detection, Eradication & recovery |
| Scoring, reporting, detections | 4.8 IR process; 5.1 reporting | technique table per report | RS.CO, RC.IM, GV.RM | Post-incident activity |

## Architecture

```mermaid
flowchart LR
    subgraph gen [scripts/generate_evidence.py - deterministic, seeded]
        G[raw synthetic evidence + ground_truth.json]
    end

    subgraph ev [cases/CASE-0N/evidence]
        E1[Entra / UAL / msg trace / proxy]
        E2[CloudTrail / VPC flow / GuardDuty / git]
        E3[nginx / auth.log / auditd / cron / netflow / AIDE]
    end
    G --> E1 & E2 & E3

    subgraph pkg [python -m casebook]
        P[parsers -> common event model]
        A[analytics: answer each scoping question from evidence]
        T[timeline / iocs / attack]
        R[report: findings + narrative.yaml -> report.md]
        SC[score: findings vs ground_truth.json]
        SI[sigma: evaluate new detections]
    end
    E1 & E2 & E3 --> P --> A --> T --> R
    A --> SC
    E1 & E2 & E3 --> SI

    A --> F[findings.json]
    R --> Rep[report.md]
    SC --> Tests[(pytest: 100% precision/recall)]
    SI --> Tests
    D[cases/CASE-0N/detections: KQL / Sigma / SQL / auditd] --> SI
```

## Quickstart

```bash
git clone https://github.com/brooklynkid707-cmd/tier2-incident-casebook.git
cd tier2-incident-casebook
pip install -r requirements.txt   # pyyaml + pytest

python -m pytest -q            # 139 passed
make demo                      # run the CLI against the committed evidence
```

Individual commands (every subcommand has `--help`):

```bash
python -m casebook list                         # the three cases
python -m casebook investigate CASE-01          # answer every scoping question
python -m casebook investigate CASE-01 --json   # machine-readable findings
python -m casebook score CASE-02                # precision/recall vs ground truth
python -m casebook report CASE-03 --out output/CASE-03.md
python -m casebook all                          # score every case
```

Regenerate the synthetic evidence (already committed) or the demo reports:

```bash
make data       # scripts/generate_evidence.py - byte-for-byte reproducible
make reports    # scripts/build_outputs.py - rewrites each report.md + findings.json
```

## Sample output

### Scoring - every scoping answer matches the planted ground truth

```
$ python -m casebook all
CASE-01  precision=100%  recall=100%  PASS
CASE-02  precision=100%  recall=100%  PASS
CASE-03  precision=100%  recall=100%  PASS
```

Per-question for CASE-02 (`python -m casebook score CASE-02`):

```
CASE-02: precision=100% recall=100% f1=100% exact_all=True

  question                prec  recall  exact
  leaked_key              100%   100%  yes
  first_malicious_call    100%   100%  yes
  attacker_ips            100%   100%  yes
  attacker_user_agents    100%   100%  yes
  exfil_objects           100%   100%  yes
  exfil_bytes             100%   100%  yes
  persistence_artifacts   100%   100%  yes
  instances_to_terminate  100%   100%  yes
  mining_pool_ip          100%   100%  yes
  estimated_cost_usd      100%   100%  yes
  anti_forensics          100%   100%  yes
  ongoing                 100%   100%  yes
```

### CASE-02 executive summary (generated into `cases/CASE-02-aws-leaked-key/report.md`)

> On 2026-09-30, an attacker used a developer IAM access key that had been committed
> to a public GitHub repository three days earlier to access the Northwind
> production AWS account. Within minutes they exfiltrated 3 objects totalling
> 141,534,154 bytes - including customer PII and payment tokens - from the
> customer-data bucket, then created a rogue administrator IAM user for persistence
> and launched four large GPU instances for crypto-mining at an estimated
> illustrative cost of $783.36. An attempt to delete CloudTrail was denied, but
> logging was briefly stopped. Customer PII and payment-token data left the account,
> which is a reportable data-exfiltration event, not just a billing problem, and the
> rogue admin user meant the attacker kept access even after Tier 1 disabled the
> leaked key. This is a data-breach-grade incident with legal and
> customer-notification implications.

The full report continues with the scope table (each answer + evidence-reference
count), the root-cause correction to the Tier 1 ticket, the UTC timeline, a
defanged IOC table, the ATT&CK mapping, containment actions with their tradeoffs,
recovery steps, lessons learned and the new detection rules.

## The three cases

| Case | Scenario | The Tier 1 ticket got this wrong | Key scoped facts |
| --- | --- | --- | --- |
| **CASE-01** | M365 BEC via adversary-in-the-middle phishing | "Single account, password reset = contained" | 2 accounts compromised via stolen session cookie; 3 more clicked but not compromised; 2 hidden inbox rules; 1 OAuth grant; 1 fraudulent vendor email |
| **CASE-02** | AWS leaked IAM access key | "Mining only, us-east-1, no data access" | ~141 MB of customer PII + payment tokens exfiltrated first; rogue admin IAM user; 4 GPU instances in ap-south-1; CloudTrail StopLogging succeeded, DeleteTrail denied |
| **CASE-03** | Linux web server compromise | "SSH brute force; app02 also compromised" | Entry was an unrestricted file upload -> web shell; www-data -> root via sudo misconfig; cron + SSH-key persistence; miner to a pool on tcp/3333; pivot to app02 **failed** |

## Project layout

```
tier2-incident-casebook/
├── casebook/                     # the package: python -m casebook <cmd>
│   ├── cli.py  __main__.py       # list / investigate / report / score / all
│   ├── common.py                 # timestamps, defang, IP classification, tables
│   ├── parsers/                  # 14 source parsers -> one common event model
│   ├── analytics/case0N.py       # answer each scoping question from evidence
│   ├── timeline.py iocs.py attack.py
│   ├── report.py                 # findings + narrative.yaml -> report.md
│   ├── score.py                  # findings vs ground_truth.json (tests only)
│   └── sigma.py                  # minimal Sigma evaluator for the new rules
├── cases/CASE-0N-<slug>/
│   ├── ticket.md                 # the escalation as received (with a planted error)
│   ├── evidence/                 # raw synthetic logs (committed)
│   ├── questions.yaml            # the scoping checklist
│   ├── ground_truth.json         # planted truth - used ONLY by the scorer/tests
│   ├── narrative.yaml            # the human-judgment parts (containment, lessons)
│   ├── report.md  findings.json  # generated outputs (committed)
│   └── detections/               # new rules: KQL / Sigma / SQL / EventBridge / auditd
├── docs/methodology.md           # how a Tier 2 analyst works an escalation
├── docs/escalation-to-ir.md      # handoff template
├── scripts/generate_evidence.py  # deterministic evidence + ground truth
├── scripts/build_outputs.py      # regenerate committed reports/findings
├── tests/                        # 139 pytest tests
├── Makefile  requirements.txt  LICENSE  .gitignore
└── .github/workflows/tests.yml   # CI on Python 3.11 and 3.12
```

## How the analytics stay honest

- The functions in `casebook/analytics/` never read `ground_truth.json`. They
  compute each answer from the parsed evidence and attach the file + record index
  that proves it. Only `casebook/score.py` (used by tests and the `score` command)
  reads the ground truth, and it compares the two independently.
- Benign look-alikes are planted in every case precisely so the analytics can be
  tested for staying quiet: legitimate travel sign-ins and a real newsletter rule
  in CASE-01, the developer's own key use and the CI role in CASE-02, scanner 404s
  and normal admin SSH/cron in CASE-03.
- Each new detection rule is evaluated in the test-suite against both the incident
  evidence (must fire) and the benign events (must not), so "this rule would have
  caught it" is a checked claim, not an assertion.

## Limitations and honest notes

- **All data is synthetic.** The company "Northwind Logistics" is fictional;
  external IPs use the RFC 5737 documentation ranges; fake AWS keys use the literal
  word `EXAMPLE` that AWS documents; no real people, domains or credentials appear.
- **The logs are simplified.** Real Entra/UAL/CloudTrail records carry far more
  fields and noise; these keep the fields an investigation actually pivots on. A
  real environment also has volume, gaps, clock skew and out-of-order delivery that
  are only lightly represented here.
- **No malware, no exploit code.** The evidence *describes* attacker activity
  (requests, command lines, API calls) as logs; nothing in the repo is a usable
  attack tool. The web-shell case shows only the log artifacts of a shell, never
  shell code.
- **The Sigma evaluator is minimal.** It implements just enough of Sigma to prove
  the rules fire on this evidence; it is not a drop-in replacement for a real Sigma
  backend. The KQL/SQL/EventBridge rules are written for real platforms but are
  checked here only for structure and fields, since those engines are not present.
- **The cost figure is illustrative.** It is computed from a stated per-hour price
  table in the evidence, labeled illustrative, not live AWS pricing.
- **Human judgment is separated from computed fact.** Containment rationale and
  lessons live in `narrative.yaml`; everything factual in a report is computed. A
  real incident would fold in analyst notes, interviews and business context that a
  log-only pipeline cannot produce.

## License

MIT - see [LICENSE](LICENSE). Copyright 2026 JP Scirica.
