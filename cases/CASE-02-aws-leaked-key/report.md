# Incident report CASE-02: AWS leaked access key

> All data is synthetic. Victim "Northwind Logistics" is fictional.

|  |  |
| --- | --- |
| Classification | TLP:AMBER |
| Severity | CRITICAL |
| Incident type | Cloud account compromise via leaked IAM access key |
| Lead analyst | JP Scirica (Tier 2 lab exercise) |
| Detection source | GuardDuty + GitHub secret scanning |
| Status | Not over - persistence present |
| Report generated (UTC) | 2026-11-01T00:00:00Z |

## 1. Executive summary

On 2026-09-30, an attacker used a developer IAM access key that had been committed to a public GitHub repository three days earlier to access the Northwind production AWS account. Within minutes they exfiltrated 3 objects totalling 141,534,154 bytes - including customer PII and payment tokens - from the customer-data bucket, then created a rogue administrator IAM user for persistence and launched four large GPU instances for crypto-mining at an estimated illustrative cost of $783.36. An attempt to delete CloudTrail was denied, but logging was briefly stopped. Customer PII and payment-token data left the account, which is a reportable data-exfiltration event, not just a billing problem, and the rogue admin user meant the attacker kept access even after Tier 1 disabled the leaked key. This is a data-breach-grade incident with legal and customer-notification implications.

## 2. Scope

Answers to the investigation's scoping questions, each computed from the evidence:

| Scope | Question | Answer | Evidence refs |
| --- | --- | --- | --- |
| how | Which access key was exposed, and where? | AKIAEXAMPLEDEVKEY001 | 1 |
| when | What was the first API call made by the attacker (eventName@eventTime)? | GetCallerIdentity@2026-09-30T06:14:22Z | 1 |
| who | Every source IP that used the leaked key from outside office/CI ranges. | 203[.]0[.]113[.]200 | 3 |
| who | Every user agent seen from attacker IPs. | Boto3/1.26.0 Python/3.9.2 Linux/5.4.0 Botocore/1.29.0 | 2 |
| how far | Exactly which S3 objects did the attacker read from the customer-data bucket? | northwind-customer-exports/exports/customers_2026Q3.csv.gz; northwind-customer-exports/exports/customers_pii_full.csv.gz; northwind-customer-exports/exports/payment_tokens.json | 3 |
| how far | Total bytes transferred out by those reads. | 141,534,154 | 3 |
| how far | Every IAM user, access key and policy attachment the attacker created. | access-key:AKIAEXAMPLEPERSIST01; iam-user:support-svc; policy:support-svc:arn:aws:iam::aws:policy/AdministratorAccess | 3 |
| how far | Every EC2 instance the attacker launched. | i-0ab11110examplea1; i-0ab11110exampleb2; i-0ab11110examplec3; i-0ab11110exampled4 | 1 |
| impact | Estimated compute cost of the mining instances (illustrative price table). | 783.36 | 1 |
| how far | The external mining-pool address the instances talked to. | 203[.]0[.]113[.]77 | 1 |
| how far | Did the attacker try to stop or delete CloudTrail, and did it work? | DeleteTrail:failure; StopLogging:success | 2 |
| is it over | Does the attacker still hold working credentials or running resources? | yes | 4 |

## 3. Root cause

The Tier 1 ticket characterised this as crypto-mining only, in us-east-1, with no data access. The investigation shows the attacker first exfiltrated three objects (~141 MB) including customer PII and payment tokens from northwind-customer-exports BEFORE mining, created a rogue admin IAM user for persistence, and launched the GPU fleet in ap-south-1, not us-east-1. Deactivating the developer key did not remove the attacker's own access key.

**Correction to the escalation ticket.** This was a data-exfiltration and persistence incident, not 'mining only', and the mining ran in ap-south-1, not us-east-1.

## 4. Technical timeline (UTC)

| Time (UTC) | Source | Action | Actor | Src IP | Outcome | Target |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-09-30T06:14:22Z | cloudtrail | GetCallerIdentity | dev-jchen | 203.0.113.200 | success |  |
| 2026-09-30T06:15:05Z | cloudtrail | ListBuckets | dev-jchen | 203.0.113.200 | success |  |
| 2026-09-30T06:15:40Z | cloudtrail | ListUsers | dev-jchen | 203.0.113.200 | success |  |
| 2026-09-30T06:16:02Z | cloudtrail | DescribeInstances | dev-jchen | 203.0.113.200 | failure |  |
| 2026-09-30T06:16:55Z | cloudtrail | GetBucketAcl | dev-jchen | 203.0.113.200 | success | northwind-customer-exports |
| 2026-09-30T06:17:30Z | cloudtrail | ListObjects | dev-jchen | 203.0.113.200 | success | northwind-customer-exports |
| 2026-09-30T06:20:10Z | cloudtrail | GetObject | dev-jchen | 203.0.113.200 | success | northwind-customer-exports/exports/customers_2026Q3.csv.gz |
| 2026-09-30T06:21:10Z | cloudtrail | GetObject | dev-jchen | 203.0.113.200 | success | northwind-customer-exports/exports/customers_pii_full.csv.gz |
| 2026-09-30T06:22:10Z | cloudtrail | GetObject | dev-jchen | 203.0.113.200 | success | northwind-customer-exports/exports/payment_tokens.json |
| 2026-09-30T06:24:00Z | cloudtrail | GetObject | dev-jchen | 203.0.113.200 | failure | northwind-hr-private/salaries.xlsx |
| 2026-09-30T06:30:00Z | cloudtrail | CreateUser | dev-jchen | 203.0.113.200 | success | support-svc |
| 2026-09-30T06:30:30Z | cloudtrail | CreateAccessKey | dev-jchen | 203.0.113.200 | success | support-svc |
| 2026-09-30T06:31:10Z | cloudtrail | AttachUserPolicy | dev-jchen | 203.0.113.200 | success | support-svc |
| 2026-09-30T06:50:00Z | cloudtrail | RunInstances | dev-jchen | 203.0.113.200 | success | p3.16xlarge |
| 2026-09-30T07:05:00Z | cloudtrail | StopLogging | dev-jchen | 203.0.113.200 | success |  |
| 2026-09-30T07:05:30Z | cloudtrail | DeleteTrail | dev-jchen | 203.0.113.200 | failure |  |

## 5. Indicators of compromise

All indicators are defanged.

| Type | Indicator (defanged) | Class | Context |
| --- | --- | --- | --- |
| ip | 203[.]0[.]113[.]200 | documentation | attacker API source |
| user_agent | Boto3/1[.]26[.]0 Python/3[.]9[.]2 Linux/5[.]4[.]0 Botocore/1[.]29[.]0 |  | attacker tooling |
| aws_access_key | AKIAEXAMPLEDEVKEY001 |  | leaked developer key (revoke) |
| ip | 203[.]0[.]113[.]77 | documentation | crypto-mining pool |

## 6. ATT&CK mapping

| Technique | Name | Tactic |
| --- | --- | --- |
| T1552.001 | Unsecured Credentials: Credentials In Files | Credential Access |
| T1078.004 | Valid Accounts: Cloud Accounts | Defense Evasion |
| T1087.004 | Account Discovery: Cloud Account | Discovery |
| T1580 | Cloud Infrastructure Discovery | Discovery |
| T1619 | Cloud Storage Object Discovery | Discovery |
| T1530 | Data from Cloud Storage | Collection |
| T1537 | Transfer Data to Cloud Account | Exfiltration |
| T1136.003 | Create Account: Cloud Account | Persistence |
| T1098.001 | Account Manipulation: Additional Cloud Credentials | Persistence |
| T1496 | Resource Hijacking | Impact |
| T1562.008 | Impair Defenses: Disable Cloud Logs | Defense Evasion |

## 7. Containment and eradication

| Action | Rationale | Tradeoff |
| --- | --- | --- |
| Deactivate then delete the leaked key AND the attacker-created access key. | The rogue key (support-svc) is independent of the developer's key; both must go. | Delete rather than just deactivate once captured, to prevent re-enable. |
| Delete the rogue IAM user support-svc and detach AdministratorAccess. | It is pure persistence with full privileges. | Snapshot the IAM config first for the forensic record. |
| Terminate the four GPU instances - but snapshot volumes first if forensics is needed. | Stops the cost bleed and any staged tooling. | Immediate termination stops cost fastest; snapshotting the root volumes first preserves evidence of what was deployed at a small extra cost and delay. For a crypto-miner the staging is low-value, so snapshot-then- terminate is a reasonable, cheap insurance step.  |
| Re-enable CloudTrail logging (StopLogging succeeded) and confirm the trail is intact. | Visibility must be restored before any further action. | None. |

## 8. Recovery

- Rotate every access key for dev-jchen and audit all keys older than 90 days.
- {'Block the public repo exposure': 'rewrite history / invalidate, not just delete the file.'}
- Review S3 bucket policies; enable Block Public Access and default-deny on the data bucket.
- Scope the data exfil for breach notification; engage legal and the DPO.
- Add an SCP denying iam:CreateUser / CreateAccessKey outside a break-glass path.

## 9. Lessons learned

- A single leaked long-lived key gave read access to a customer-data bucket - least privilege failed.
- No automated key rotation and no detection on keys committed to source control.
- GuardDuty caught the symptoms late; CloudTrail analytics would have caught the recon in minutes.
- "Mining only" is a dangerous early assumption; always check for exfil and persistence first.

## 10. Detection gaps and new detection rules

| Gap | New rule |
| --- | --- |
| No alert on first use of an IAM user key from a new IP + first-seen user agent. | detections/new_ip_useragent_key_use.sigma.yml |
| No alert on CreateUser -> CreateAccessKey -> AttachUserPolicy(AdministratorAccess) in a short window. | detections/iam_persistence_chain.athena.sql |
| No EventBridge rule for StopLogging / DeleteTrail. | detections/cloudtrail_tamper.eventbridge.json |

See the case `detections/` directory for the full rule text. Each rule is evaluated in the test suite against both the incident evidence (must fire) and the benign look-alike events (must stay quiet).

