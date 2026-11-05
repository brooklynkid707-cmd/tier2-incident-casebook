"""Render a full incident report (Markdown) from computed findings + the analyst
narrative YAML.

The factual sections (scope, timeline, IOCs) come only from the analytics output;
the human-judgment sections (containment rationale, lessons) come from
``narrative.yaml``.  Every IOC is defanged.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from . import attack
from .cases import investigate, load_narrative, load_questions
from .common import CASE_TITLES, defang, fmt_ts, md_table, parse_ts
from .iocs import render_table as render_ioc_table
from .timeline import merge, render_markdown as render_timeline

REQUIRED_SECTIONS = [
    "Executive summary", "Scope", "Root cause", "Technical timeline",
    "Indicators of compromise", "ATT&CK mapping", "Containment and eradication",
    "Recovery", "Lessons learned", "Detection gaps",
]


def _fixed_now() -> str:
    # deterministic "generated" time so committed reports are reproducible
    return "2026-11-01T00:00:00Z"


def build_report(case_id: str, findings=None, narrative=None) -> str:
    case_id = case_id.upper()
    findings = findings if findings is not None else investigate(case_id)
    narrative = narrative if narrative is not None else load_narrative(case_id)
    questions = load_questions(case_id)
    meta = findings.get("_meta", {})

    lines: list[str] = []
    title = CASE_TITLES[case_id]
    lines.append(f"# Incident report {case_id}: {title}")
    lines.append("")
    lines.append("> All data is synthetic. Victim \"Northwind Logistics\" is fictional.")
    lines.append("")
    lines.append(md_table(["", ""], [
        ["Classification", narrative.get("classification", "TLP:AMBER")],
        ["Severity", narrative.get("severity", "")],
        ["Incident type", narrative.get("incident_type", "")],
        ["Lead analyst", narrative.get("lead_analyst", "")],
        ["Detection source", narrative.get("detection_source", "")],
        ["Status", "Not over - persistence present" if findings.get("ongoing", {}).get("answer") else "Contained"],
        ["Report generated (UTC)", _fixed_now()],
    ]))
    lines.append("")

    # --- Executive summary ---
    lines.append("## 1. Executive summary")
    lines.append("")
    lines.append(_exec_summary(case_id, findings, narrative))
    lines.append("")

    # --- Scope (the scoping questions, answered) ---
    lines.append("## 2. Scope")
    lines.append("")
    lines.append("Answers to the investigation's scoping questions, each computed from the evidence:")
    lines.append("")
    q_rows = []
    for q in questions.get("questions", []):
        qid = q["id"]
        if qid not in findings:
            continue
        ans = findings[qid]["answer"]
        q_rows.append([q.get("scope", ""), q["ask"], _fmt_answer(ans), str(len(findings[qid]["evidence"]))])
    lines.append(md_table(["Scope", "Question", "Answer", "Evidence refs"], q_rows))
    lines.append("")

    # --- Root cause ---
    lines.append("## 3. Root cause")
    lines.append("")
    lines.append(narrative.get("ticket_correction", "").strip())
    lines.append("")
    lines.append("**Correction to the escalation ticket.** " + _one_line_correction(case_id))
    lines.append("")

    # --- Technical timeline ---
    lines.append("## 4. Technical timeline (UTC)")
    lines.append("")
    key_events = meta.get("key_events", [])
    timeline = merge(key_events)
    lines.append(render_timeline(timeline))
    lines.append("")

    # --- IOCs ---
    lines.append("## 5. Indicators of compromise")
    lines.append("")
    lines.append("All indicators are defanged.")
    lines.append("")
    lines.append(render_ioc_table(meta.get("iocs", [])))
    lines.append("")

    # --- ATT&CK ---
    lines.append("## 6. ATT&CK mapping")
    lines.append("")
    lines.append(attack.render_table(meta.get("attack", [])))
    lines.append("")

    # --- Containment and eradication ---
    lines.append("## 7. Containment and eradication")
    lines.append("")
    c_rows = []
    for c in narrative.get("containment", []):
        c_rows.append([c.get("action", ""), c.get("rationale", ""), c.get("tradeoff", "")])
    lines.append(md_table(["Action", "Rationale", "Tradeoff"], c_rows))
    lines.append("")

    # --- Recovery ---
    lines.append("## 8. Recovery")
    lines.append("")
    for r in narrative.get("recovery", []):
        lines.append(f"- {r}")
    lines.append("")

    # --- Lessons learned ---
    lines.append("## 9. Lessons learned")
    lines.append("")
    for l in narrative.get("lessons_learned", []):
        lines.append(f"- {l}")
    lines.append("")

    # --- Detection gaps + new rules ---
    lines.append("## 10. Detection gaps and new detection rules")
    lines.append("")
    g_rows = []
    for g in narrative.get("detection_gaps", []):
        g_rows.append([g.get("gap", ""), g.get("rule", "")])
    lines.append(md_table(["Gap", "New rule"], g_rows))
    lines.append("")
    lines.append("See the case `detections/` directory for the full rule text. Each rule is "
                 "evaluated in the test suite against both the incident evidence (must fire) "
                 "and the benign look-alike events (must stay quiet).")
    lines.append("")

    return "\n".join(lines) + "\n"


_IOC_RE = re.compile(
    r"^(?:"
    r"[a-z][a-z0-9+.-]*://\S+"                               # URL
    r"|\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?"                     # IPv4[:port]
    r"|[^\s@]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+"            # email
    r"|(?:[A-Za-z0-9-]+\.)+(?:example|test|com|net|org|io|ru|cn|xyz|top|info|biz)"  # domain
    r")$",
    re.IGNORECASE,
)


def _fmt_value(value) -> str:
    """Defang only values that are network indicators; leave the rest readable."""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return f"{value:,}"
    if isinstance(value, float):
        return f"{value:,.2f}"
    text = str(value)
    return defang(text) if _IOC_RE.match(text.strip()) else text


def _fmt_answer(ans) -> str:
    if isinstance(ans, list):
        if not ans:
            return "(none)"
        return "; ".join(_fmt_value(x) for x in ans)
    return _fmt_value(ans)


def _exec_summary(case_id, findings, narrative) -> str:
    impact = narrative.get("business_impact", "").strip()
    if case_id == "CASE-01":
        comp = findings["compromised_users"]["answer"]
        ips = findings["attacker_ips"]["answer"]
        sent = findings["fraudulent_emails_sent"]["answer"]
        lead = (
            f"On 2026-10-19, an adversary-in-the-middle phishing page captured a live "
            f"Microsoft 365 session cookie and signed into {len(comp)} Northwind "
            f"mailboxes ({', '.join(defang(c) for c in comp)}) from {len(ips)} "
            f"foreign IP addresses, satisfying MFA with the stolen token. "
            f"The attacker created hidden inbox rules to bury finance email, read "
            f"finance threads, granted an OAuth app for persistence, and sent "
            f"{len(sent)} fraudulent bank-detail-change message to a vendor. "
            f"Three further users clicked the link but were not compromised and were "
            f"ruled out explicitly. "
        )
    elif case_id == "CASE-02":
        objs = findings["exfil_objects"]["answer"]
        nbytes = findings["exfil_bytes"]["answer"]
        cost = findings["estimated_cost_usd"]["answer"]
        lead = (
            f"On 2026-09-30, an attacker used a developer IAM access key that had been "
            f"committed to a public GitHub repository three days earlier to access the "
            f"Northwind production AWS account. Within minutes they exfiltrated "
            f"{len(objs)} objects totalling {nbytes:,} bytes - including customer PII "
            f"and payment tokens - from the customer-data bucket, then created a rogue "
            f"administrator IAM user for persistence and launched four large GPU "
            f"instances for crypto-mining at an estimated illustrative cost of "
            f"${cost:,.2f}. An attempt to delete CloudTrail was denied, but logging was "
            f"briefly stopped. "
        )
    else:
        cmds = findings["commands_run"]["answer"]
        pool = findings["c2_pool"]["answer"]
        lead = (
            f"On 2026-10-19, an attacker abused an unrestricted file-upload endpoint on "
            f"the public web server web01 to drop a web shell, then ran {len(cmds)} "
            f"discovery commands as the web-service account, escalated to root through a "
            f"sudo misconfiguration, and installed SSH-key and cron persistence plus a "
            f"crypto-miner beaconing to {defang(pool)}. A single attempt to pivot to a "
            f"second internal host over SSH failed and that host is not compromised. "
        )
    return lead + impact


def _one_line_correction(case_id) -> str:
    return {
        "CASE-01": "The reset password did not contain the incident - the entry vector "
                   "was a stolen session cookie, and a second account plus hidden "
                   "persistence were missed.",
        "CASE-02": "This was a data-exfiltration and persistence incident, not "
                   "'mining only', and the mining ran in ap-south-1, not us-east-1.",
        "CASE-03": "Entry was an unrestricted file upload, not an SSH brute force, and "
                   "the second host was targeted but not compromised.",
    }[case_id]


def check_required_sections(markdown: str) -> list[str]:
    """Return the list of required section headings missing from the report."""
    return [s for s in REQUIRED_SECTIONS if s not in markdown]
