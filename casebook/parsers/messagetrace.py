"""M365 message-trace CSV parser (sender, recipient, subject, status)."""
from __future__ import annotations

from pathlib import Path

from ._util import load_csv, rel


def parse_message_trace(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    rows = load_csv(path)
    out = []
    for idx, r in enumerate(rows):
        ev = event(
            ts=r.get("Received", ""),
            source="messagetrace",
            action="message",
            actor=r.get("SenderAddress", ""),
            src_ip=r.get("FromIP", ""),
            target=r.get("RecipientAddress", ""),
            outcome=r.get("Status", ""),
            raw=r,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["subject"] = r.get("Subject", "")
        out.append(ev)
    return out
