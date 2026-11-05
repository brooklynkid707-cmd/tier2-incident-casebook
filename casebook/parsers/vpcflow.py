"""AWS VPC flow log parser (space-separated v2 default format).

Fields: version account-id interface-id srcaddr dstaddr srcport dstport protocol
packets bytes start end action log-status.  A header line beginning ``version``
is skipped.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from ._util import load_lines, rel

_FIELDS = [
    "version", "account_id", "interface_id", "srcaddr", "dstaddr", "srcport",
    "dstport", "protocol", "packets", "bytes", "start", "end", "action", "log_status",
]


def parse_vpcflow(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    out = []
    idx = -1
    for line in load_lines(path):
        line = line.strip()
        if not line or line.startswith("version "):
            continue
        idx += 1
        parts = line.split()
        if len(parts) < len(_FIELDS):
            continue
        rec = dict(zip(_FIELDS, parts))
        ts = _epoch(rec["start"])
        ev = event(
            ts=ts,
            source="vpcflow",
            action="flow",
            actor="",
            src_ip=rec["srcaddr"],
            target=f"{rec['dstaddr']}:{rec['dstport']}",
            outcome=rec["action"].lower(),
            raw=rec,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["dst_ip"] = rec["dstaddr"]
        ev["dst_port"] = int(rec["dstport"])
        ev["bytes"] = int(rec["bytes"])
        ev["packets"] = int(rec["packets"])
        ev["protocol"] = rec["protocol"]
        out.append(ev)
    return out


def _epoch(value: str) -> str:
    try:
        dt = datetime.fromtimestamp(int(value), tz=timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return value
