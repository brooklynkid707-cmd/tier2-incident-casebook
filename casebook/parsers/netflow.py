"""Outbound firewall / netflow parser (CSV).

Fields: ts, src_ip, dst_ip, dst_port, protocol, bytes, action.
Used in CASE-03 to find the crypto-miner pool connections.
"""
from __future__ import annotations

from pathlib import Path

from ._util import load_csv, rel


def parse_netflow(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    rows = load_csv(path)
    out = []
    for idx, r in enumerate(rows):
        ev = event(
            ts=r.get("ts", ""),
            source="netflow",
            action="flow",
            actor="",
            src_ip=r.get("src_ip", ""),
            target=f"{r.get('dst_ip', '')}:{r.get('dst_port', '')}",
            outcome=r.get("action", ""),
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["dst_ip"] = r.get("dst_ip", "")
        ev["dst_port"] = int(r.get("dst_port", 0) or 0)
        ev["bytes"] = int(r.get("bytes", 0) or 0)
        ev["protocol"] = r.get("protocol", "")
        out.append(ev)
    return out
