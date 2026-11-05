"""Entra ID (Azure AD) sign-in log parser.

Input: a JSON array of sign-in records shaped like the Microsoft Graph
``signIns`` schema (a subset of the real fields).
"""
from __future__ import annotations

from pathlib import Path

from ._util import load_json, rel


def parse_entra_signins(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    records = load_json(path)
    out = []
    for idx, r in enumerate(records):
        status = r.get("status", {}) or {}
        error_code = status.get("errorCode", 0)
        outcome = "success" if error_code == 0 else "failure"
        loc = r.get("location", {}) or {}
        device = r.get("deviceDetail", {}) or {}
        ev = event(
            ts=_norm_ts(r.get("createdDateTime", "")),
            source="entra",
            action="signin",
            actor=r.get("userPrincipalName", ""),
            src_ip=r.get("ipAddress", ""),
            target=r.get("appDisplayName", ""),
            outcome=outcome,
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        # carry the Entra-specific fields the analytics need
        ev["session_id"] = r.get("sessionId", "")
        ev["asn"] = r.get("autonomousSystemNumber")
        ev["country"] = loc.get("countryOrRegion", "")
        ev["city"] = loc.get("city", "")
        ev["auth_requirement"] = r.get("authenticationRequirement", "")
        ev["ca_status"] = r.get("conditionalAccessStatus", "")
        ev["client_app"] = r.get("clientAppUsed", "")
        ev["device_browser"] = device.get("browser", "")
        ev["device_os"] = device.get("operatingSystem", "")
        ev["error_code"] = error_code
        ev["risk_level"] = r.get("riskLevelDuringSignIn", "")
        out.append(ev)
    return out


def _norm_ts(ts: str) -> str:
    # already stored as ...Z in our evidence; keep as-is but guarantee a Z.
    if ts and not ts.endswith("Z") and "+" not in ts:
        return ts + "Z"
    return ts
