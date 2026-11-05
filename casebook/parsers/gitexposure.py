"""Synthetic git-commit exposure record parser (JSON array).

Models a secret-scanner hit: a public repo commit that exposed an access key.
"""
from __future__ import annotations

from pathlib import Path

from ._util import load_json, rel


def parse_git_exposure(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    records = load_json(path)
    out = []
    for idx, r in enumerate(records):
        ev = event(
            ts=r.get("committed_at", ""),
            source="gitexposure",
            action="secret_exposed",
            actor=r.get("author", ""),
            src_ip="",
            target=r.get("repo", ""),
            outcome="exposed",
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["secret_type"] = r.get("secret_type", "")
        ev["exposed_value"] = r.get("exposed_value", "")
        ev["file_path"] = r.get("file_path", "")
        ev["visibility"] = r.get("visibility", "")
        out.append(ev)
    return out
