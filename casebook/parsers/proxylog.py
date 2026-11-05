"""Proxy / URL-click log parser (CSV).

Fields: ts, user, src_ip, url, action (allow/block), category, bytes.
Used in CASE-01 to find who clicked the AiTM phishing URL.
"""
from __future__ import annotations

from pathlib import Path

from ._util import load_csv, rel


def parse_proxylog(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    rows = load_csv(path)
    out = []
    for idx, r in enumerate(rows):
        ev = event(
            ts=r.get("ts", ""),
            source="proxy",
            action="url_click",
            actor=r.get("user", ""),
            src_ip=r.get("src_ip", ""),
            target=r.get("url", ""),
            outcome=r.get("action", ""),
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["category"] = r.get("category", "")
        ev["bytes"] = int(r.get("bytes", 0) or 0)
        out.append(ev)
    return out
