"""nginx/apache combined-format access log parser.

    <ip> - <user> [<day>/<mon>/<year>:<HH>:<MM>:<SS> +0000] "METHOD path HTTP/x" status bytes "ref" "ua"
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

_LINE = re.compile(
    r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) (?P<proto>[^"]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

_TS = re.compile(r"(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})")


def parse_weblog(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    out = []
    idx = -1
    for line in load_lines(path):
        if not line.strip():
            continue
        idx += 1
        m = _LINE.match(line)
        if not m:
            continue
        status = int(m.group("status"))
        ev = event(
            ts=_norm_ts(m.group("ts")),
            source="weblog",
            action=m.group("method"),
            actor=m.group("user") if m.group("user") != "-" else "",
            src_ip=m.group("ip"),
            target=m.group("path"),
            outcome=str(status),
            raw=line,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["status"] = status
        ev["bytes"] = 0 if m.group("bytes") == "-" else int(m.group("bytes"))
        ev["user_agent"] = m.group("ua") or ""
        ev["referrer"] = m.group("ref") or ""
        ev["method"] = m.group("method")
        out.append(ev)
    return out


def _norm_ts(ts: str) -> str:
    m = _TS.search(ts)
    if not m:
        return ts
    day, mon, year, hh, mm, ss = m.groups()
    dt = datetime(int(year), _MONTHS[mon], int(day), int(hh), int(mm), int(ss),
                  tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")
