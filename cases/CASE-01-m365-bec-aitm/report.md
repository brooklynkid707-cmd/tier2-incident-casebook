# Incident report CASE-01: Microsoft 365 business email compromise via AiTM phishing

> All data is synthetic. Victim "Northwind Logistics" is fictional.

|  |  |
| --- | --- |
| Classification | TLP:AMBER |
| Severity | HIGH |
| Incident type | Business email compromise via adversary-in-the-middle phishing |
| Lead analyst | JP Scirica (Tier 2 lab exercise) |
| Detection source | Vendor callback + Entra ID risky sign-in |
| Status | Not over - persistence present |
| Report generated (UTC) | 2026-11-01T00:00:00Z |

## 1. Executive summary

On 2026-10-19, an adversary-in-the-middle phishing page captured a live Microsoft 365 session cookie and signed into 2 Northwind mailboxes (dkhan[at]northwind[.]example, mrivera[at]northwind[.]example) from 2 foreign IP addresses, satisfying MFA with the stolen token. The attacker created hidden inbox rules to bury finance email, read finance threads, granted an OAuth app for persistence, and sent 1 fraudulent bank-detail-change message to a vendor. Three further users clicked the link but were not compromised and were ruled out explicitly. A fraudulent bank-detail-change email reached a real vendor contact from a trusted internal mailbox, putting at least one outbound payment at risk of misdirection. Finance correspondence in two mailboxes was readable by the attacker for several hours, and the hidden rules were actively concealing new invoice and wire emails from their owners.

## 2. Scope

Answers to the investigation's scoping questions, each computed from the evidence:

| Scope | Question | Answer | Evidence refs |
| --- | --- | --- | --- |
| how | Which host served the AiTM phishing page, and how was the lure delivered? | account-verify[.]northwind-sso[.]example | 1 |
| who | Which accounts did the attacker actually sign in to? | dkhan[at]northwind[.]example; mrivera[at]northwind[.]example | 3 |
| who | Which users clicked the link but show no attacker sign-in (rule them out explicitly)? | jlee[at]northwind[.]example; swright[at]northwind[.]example; tosei[at]northwind[.]example | 3 |
| who | Every source IP the attacker used against the tenant. | 203[.]0[.]113[.]66; 203[.]0[.]113[.]91 | 3 |
| how far | Every inbox rule created or changed by the attacker (mailbox:rule name). | dkhan@northwind.example:RSS; mrivera@northwind.example:. | 2 |
| how far | Every mailbox the attacker read (MailItemsAccessed from attacker IPs). | dkhan[at]northwind[.]example; mrivera[at]northwind[.]example | 4 |
| how far | Every message sent by the attacker (recipient:subject). | ap@globex-vendor.example:Updated remittance details - account change | 1 |
| how far | Any OAuth application consent granted from an attacker session. | MailSync Pro | 1 |
| is it over | Does the attacker still have access that a password reset alone would not remove? | yes | 3 |

## 3. Root cause

The Tier 1 ticket called this a single compromised account (mrivera) that a password reset had contained. The investigation shows a second compromised account (dkhan) and, more importantly, that the attacker authenticated with a stolen session cookie - not a password - so the password reset did not end the attacker's access. Hidden inbox rules and an illicit OAuth grant remained in place, so the incident was NOT contained at escalation.

**Correction to the escalation ticket.** The reset password did not contain the incident - the entry vector was a stolen session cookie, and a second account plus hidden persistence were missed.

## 4. Technical timeline (UTC)

| Time (UTC) | Source | Action | Actor | Src IP | Outcome | Target |
| --- | --- | --- | --- | --- | --- | --- |
| 2026-10-19T09:48:33Z | entra | signin | mrivera@northwind.example | 203.0.113.66 | success | Office 365 Exchange Online |
| 2026-10-19T09:52:10Z | ual | New-InboxRule | mrivera@northwind.example | 203.0.113.66 | success | . |
| 2026-10-19T09:54:00Z | ual | MailItemsAccessed | mrivera@northwind.example | 203.0.113.66 | success | mrivera@northwind.example |
| 2026-10-19T09:58:30Z | ual | MailItemsAccessed | mrivera@northwind.example | 203.0.113.66 | success | mrivera@northwind.example |
| 2026-10-19T10:11:27Z | entra | signin | dkhan@northwind.example | 203.0.113.91 | success | Office 365 Exchange Online |
| 2026-10-19T10:13:40Z | ual | New-InboxRule | dkhan@northwind.example | 203.0.113.91 | success | RSS |
| 2026-10-19T10:16:00Z | ual | MailItemsAccessed | dkhan@northwind.example | 203.0.113.91 | success | dkhan@northwind.example |
| 2026-10-19T10:22:00Z | ual | Consent to application | mrivera@northwind.example | 203.0.113.66 | success | MailSync Pro |
| 2026-10-19T10:28:45Z | ual | Send | mrivera@northwind.example | 203.0.113.66 | success | mrivera@northwind.example |
| 2026-10-19T12:40:09Z | entra | signin | mrivera@northwind.example | 203.0.113.66 | success | Office 365 Exchange Online |
| 2026-10-19T12:41:00Z | ual | MailItemsAccessed | mrivera@northwind.example | 203.0.113.66 | success | mrivera@northwind.example |

## 5. Indicators of compromise

All indicators are defanged.

| Type | Indicator (defanged) | Class | Context |
| --- | --- | --- | --- |
| ip | 203[.]0[.]113[.]66 | documentation | attacker sign-in source |
| ip | 203[.]0[.]113[.]91 | documentation | attacker sign-in source |
| domain | account-verify[.]northwind-sso[.]example |  | AiTM phishing host |
| domain | northwind-sso[.]example |  | lure sender domain |
| oauth_app | MailSync Pro |  | illicit OAuth grant |

## 6. ATT&CK mapping

| Technique | Name | Tactic |
| --- | --- | --- |
| T1566.002 | Phishing: Spearphishing Link | Initial Access |
| T1557 | Adversary-in-the-Middle | Credential Access |
| T1539 | Steal Web Session Cookie | Credential Access |
| T1550.004 | Use Alternate Authentication Material: Web Session Cookie | Defense Evasion |
| T1078.004 | Valid Accounts: Cloud Accounts | Persistence |
| T1114.003 | Email Collection: Email Forwarding Rule | Collection |
| T1564.008 | Hide Artifacts: Email Hiding Rules | Defense Evasion |
| T1528 | Steal Application Access Token | Credential Access |
| T1098.002 | Account Manipulation: Additional Email Delegate Permissions | Persistence |
| T1534 | Internal Spearphishing | Lateral Movement |

## 7. Containment and eradication

| Action | Rationale | Tradeoff |
| --- | --- | --- |
| Revoke all refresh/session tokens for both compromised accounts (Entra "revoke sessions"). | A password reset does not invalidate a stolen session cookie; token revocation does. | Revoking tokens signs the attacker out immediately but also tips them off. Weigh a brief period of monitored access (to learn the full scope) against the live risk of another fraudulent send - here the active BEC send made immediate revocation the right call.  |
| Delete the two malicious inbox rules and remove the "MailSync Pro" OAuth grant. | These survive credential resets and are the attacker's persistence. | Capture the rule definitions and app id for the report before deleting. |
| Force password reset + re-registration of MFA for mrivera and dkhan. | Assume the password was also captured at the AiTM proxy. | None material; user friction is acceptable for confirmed compromise. |
| Recall/flag the fraudulent vendor email and call the vendor out-of-band. | Stop the payment before it is actioned; email recall alone is unreliable. | A phone call is slower but is the only trustworthy channel once email is suspect. |

## 8. Recovery

- Confirm no mail-forwarding or delegate permissions remain on either mailbox.
- Re-enable the accounts only after token revocation and MFA re-registration.
- Notify the three clicked-but-not-compromised users; no reset needed but watch their accounts.
- Brief AP to verify any recent bank-detail changes through a known-good phone number.

## 9. Lessons learned

- AiTM phishing defeats MFA by stealing the post-auth session; MFA presence is not proof of safety.
- Conditional Access should require a compliant/managed device or token-binding for finance roles.
- Inbox rules that move mail to RSS Feeds and mark-as-read are a high-fidelity BEC signal.
- Password reset is not containment when the entry vector is a session cookie.

## 10. Detection gaps and new detection rules

| Gap | New rule |
| --- | --- |
| No alert on inbox rules that hide finance keywords into RSS Feeds. | detections/inbox_rule_rss_hide.kql |
| No alert correlating a session id reused from a new ASN/country with CA "notApplied". | detections/session_replay_new_asn.kql |

See the case `detections/` directory for the full rule text. Each rule is evaluated in the test suite against both the incident evidence (must fire) and the benign look-alike events (must stay quiet).

