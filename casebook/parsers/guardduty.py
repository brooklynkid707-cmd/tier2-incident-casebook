"""GuardDuty-style findings parser (JSON array)."""
from __future__ import annotations

from pathlib import Path

from ._util import load_json, rel


def parse_guardduty(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    records = load_json(path)
    out = []
    for idx, r in enumerate(records):
        svc = r.get("service", {}) or {}
        action = svc.get("action", {}) or {}
        remote = (
            action.get("awsApiCallAction", {})
            .get("remoteIpDetails", {})
        )
        ev = event(
            ts=svc.get("eventFirstSeen", r.get("createdAt", "")),
            source="guardduty",
            action=r.get("type", ""),
            actor=r.get("resource", {}).get("accessKeyDetails", {}).get("userName", ""),
            src_ip=remote.get("ipAddressV4", ""),
            target=r.get("title", ""),
            outcome="finding",
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["severity"] = r.get("severity", 0)
        ev["finding_type"] = r.get("type", "")
        ev["country"] = remote.get("country", {}).get("countryName", "")
        out.append(ev)
    return out
