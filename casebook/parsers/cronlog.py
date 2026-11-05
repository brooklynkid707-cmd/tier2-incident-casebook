"""cron log parser (/var/log/cron style syslog lines).

Recognises CMD execution lines and crontab edits (REPLACE/RELOAD).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ._util import load_lines, rel

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
_SYSLOG = re.compile(r"^(\w{3})\s+(\d+)\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(\S+?)(?:\[\d+\])?:\s+(.*)$")
_CMD = re.compile(r"\((\S+)\)\s+CMD\s+\((.*)\)")
_EDIT = re.compile(r"\((\S+)\)\s+(REPLACE|RELOAD|LIST|DELETE)\s+\((.*)\)")


def parse_cronlog(path: Path, case_root: Path | None = None, year: int = 2026) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    out = []
    idx = -1
    for line in load_lines(path):
        if not line.strip():
            continue
        idx += 1
        m = _SYSLOG.match(line)
        if not m:
            continue
        mon, day, hh, mm, ss, host, proc, msg = m.groups()
        ts = datetime(year, _MONTHS.get(mon, 1), int(day), int(hh), int(mm), int(ss),
                      tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        cmd = _CMD.search(msg)
        edit = _EDIT.search(msg)
        if cmd:
            ev = event(ts=ts, source="cron", action="cron_exec",
                       actor=cmd.group(1), src_ip="", target=host, outcome="success",
                       raw=line, ref={"file": rel(path, case_root), "index": idx})
            ev["command"] = cmd.group(2)
        elif edit:
            ev = event(ts=ts, source="cron", action="crontab_" + edit.group(2).lower(),
                       actor=edit.group(1), src_ip="", target=host, outcome="success",
                       raw=line, ref={"file": rel(path, case_root), "index": idx})
            ev["command"] = edit.group(3)
        else:
            ev = event(ts=ts, source="cron", action="log",
                       actor="", src_ip="", target=host, outcome="",
                       raw=line, ref={"file": rel(path, case_root), "index": idx})
            ev["command"] = msg
        out.append(ev)
    return out
