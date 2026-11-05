"""Microsoft 365 Unified Audit Log parser.

Input: a JSON array of UAL records. Each record has a top-level envelope plus an
``AuditData`` object (in the real UAL this is a JSON string; here it is already an
object for readability). We normalise the operations the investigation cares about:
MailItemsAccessed, New-InboxRule, Set-InboxRule, UpdateInboxRules, Send,
Add-MailboxPermission, Consent to application.
"""
from __future__ import annotations

from pathlib import Path

from ._util import load_json, rel


def parse_ual(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    records = load_json(path)
    out = []
    for idx, r in enumerate(records):
        data = r.get("AuditData", {}) or {}
        op = r.get("Operation", data.get("Operation", ""))
        outcome = "success" if str(data.get("ResultStatus", "Succeeded")).lower().startswith(
            ("succ", "true")
        ) else "failure"
        target = _target_for(op, data)
        ev = event(
            ts=r.get("CreationTime", data.get("CreationTime", "")),
            source="ual",
            action=op,
            actor=r.get("UserId", data.get("UserId", "")),
            src_ip=data.get("ClientIP", r.get("ClientIP", "")),
            target=target,
            outcome=outcome,
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["workload"] = r.get("Workload", data.get("Workload", ""))
        ev["session_id"] = data.get("SessionId", "")
        ev["parameters"] = data.get("Parameters", [])
        ev["mailbox"] = data.get("MailboxOwnerUPN", "")
        ev["folders"] = data.get("Folders", [])
        out.append(ev)
    return out


def _target_for(op: str, data: dict) -> str:
    if op in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules"):
        return _param(data, "Name") or data.get("RuleName", "") or "(inbox rule)"
    if op == "MailItemsAccessed":
        return data.get("MailboxOwnerUPN", "")
    if op in ("Send", "SendAs", "SendOnBehalf"):
        return data.get("MailboxOwnerUPN", "")
    if op == "Add-MailboxPermission":
        return _param(data, "Identity") or data.get("MailboxOwnerUPN", "")
    if op in ("Consent to application", "Add OAuth2PermissionGrant.", "Add service principal."):
        return _param(data, "AppDisplayName") or data.get("ObjectId", "")
    return data.get("MailboxOwnerUPN", data.get("ObjectId", ""))


def _param(data: dict, name: str) -> str:
    for p in data.get("Parameters", []) or []:
        if p.get("Name") == name:
            return p.get("Value", "")
    return ""
