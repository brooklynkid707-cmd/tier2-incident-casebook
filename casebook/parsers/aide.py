"""AIDE-style file-integrity diff parser (JSON array).

Each record: {"ts", "change", "path", "detail"} where change is
added / changed / removed.
"""
from __future__ import annotations

from pathlib import Path

from ._util import load_json, rel


def parse_aide(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    records = load_json(path)
    out = []
    for idx, r in enumerate(records):
        ev = event(
            ts=r.get("ts", ""),
            source="aide",
            action="fim_" + r.get("change", "change"),
            actor=r.get("owner", ""),
            src_ip="",
            target=r.get("path", ""),
            outcome=r.get("change", ""),
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["detail"] = r.get("detail", "")
        ev["path"] = r.get("path", "")
        out.append(ev)
    return out
