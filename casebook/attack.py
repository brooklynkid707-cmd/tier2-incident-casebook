"""MITRE ATT&CK technique lookup table (subset used by the three cases)."""
from __future__ import annotations

from .common import md_table

TECHNIQUES = {
    # CASE-01 M365 BEC via AiTM
    "T1566.002": ("Phishing: Spearphishing Link", "Initial Access"),
    "T1557": ("Adversary-in-the-Middle", "Credential Access"),
    "T1539": ("Steal Web Session Cookie", "Credential Access"),
    "T1550.004": ("Use Alternate Authentication Material: Web Session Cookie", "Defense Evasion"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "Persistence"),
    "T1114.003": ("Email Collection: Email Forwarding Rule", "Collection"),
    "T1564.008": ("Hide Artifacts: Email Hiding Rules", "Defense Evasion"),
    "T1534": ("Internal Spearphishing", "Lateral Movement"),
    "T1098.002": ("Account Manipulation: Additional Email Delegate Permissions", "Persistence"),
    "T1528": ("Steal Application Access Token", "Credential Access"),
    # CASE-02 AWS key
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1078.004_aws": ("Valid Accounts: Cloud Accounts", "Defense Evasion"),
    "T1087.004": ("Account Discovery: Cloud Account", "Discovery"),
    "T1580": ("Cloud Infrastructure Discovery", "Discovery"),
    "T1619": ("Cloud Storage Object Discovery", "Discovery"),
    "T1530": ("Data from Cloud Storage", "Collection"),
    "T1537": ("Transfer Data to Cloud Account", "Exfiltration"),
    "T1136.003": ("Create Account: Cloud Account", "Persistence"),
    "T1098.001": ("Account Manipulation: Additional Cloud Credentials", "Persistence"),
    "T1496": ("Resource Hijacking", "Impact"),
    "T1562.008": ("Impair Defenses: Disable Cloud Logs", "Defense Evasion"),
    # CASE-03 Linux web shell
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1505.003": ("Server Software Component: Web Shell", "Persistence"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1087.001": ("Account Discovery: Local Account", "Discovery"),
    "T1548.003": ("Abuse Elevation Control Mechanism: Sudo and Sudo Caching", "Privilege Escalation"),
    "T1098.004": ("Account Manipulation: SSH Authorized Keys", "Persistence"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1070.002": ("Indicator Removal: Clear Linux or Mac System Logs", "Defense Evasion"),
}


def lookup(tid: str) -> tuple[str, str]:
    name, tactic = TECHNIQUES.get(tid, ("(unknown technique)", ""))
    return name, tactic


def render_table(tids) -> str:
    rows = []
    seen = set()
    for tid in tids:
        display = tid.split("_")[0]
        if display in seen:
            continue
        seen.add(display)
        name, tactic = lookup(tid)
        rows.append([display, name, tactic])
    return md_table(["Technique", "Name", "Tactic"], rows)
