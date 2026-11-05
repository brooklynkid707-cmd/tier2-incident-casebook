"""/var/log/auth.log parser (sshd + sudo lines).

Syslog lines carry no year, so the parser takes a ``year`` (default from evidence
is 2026). Recognises:
  - "Accepted publickey/password for <user> from <ip> port .."
  - "Failed password for [invalid user] <user> from <ip> port .."
  - "Connection closed by authenticating user <user> <ip>"
  - sudo "   <user> : ... COMMAND=<cmd>"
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

_SYSLOG = re.compile(r"^(\w{3})\s+(\d+)\s+(\d{2}):(\d{2}):(\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)$")
_ACCEPTED = re.compile(r"Accepted (\w+) for (\S+) from (\S+) port")
_FAILED = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")
_SUDO = re.compile(r"^\s*(\S+)\s*:.*COMMAND=(.*)$")
_SUDO_USER = re.compile(r"USER=(\S+)")


def parse_authlog(path: Path, case_root: Path | None = None, year: int = 2026) -> list[dict]:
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
        mon, day, hh, mm, ss, host, proc, pid, msg = m.groups()
        ts = datetime(year, _MONTHS.get(mon, 1), int(day), int(hh), int(mm), int(ss),
                      tzinfo=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        ev = None
        acc = _ACCEPTED.search(msg)
        fail = _FAILED.search(msg)
        if acc:
            ev = event(ts=ts, source="authlog", action="ssh_login",
                       actor=acc.group(2), src_ip=acc.group(3), target=host,
                       outcome="success", raw=line,
                       ref={"file": rel(path, case_root), "index": idx})
            ev["method"] = acc.group(1)
        elif fail:
            ev = event(ts=ts, source="authlog", action="ssh_login",
                       actor=fail.group(1), src_ip=fail.group(2), target=host,
                       outcome="failure", raw=line,
                       ref={"file": rel(path, case_root), "index": idx})
        elif proc == "sudo" and "COMMAND=" in msg:
            sm = _SUDO.match(msg)
            runas = _SUDO_USER.search(msg)
            ev = event(ts=ts, source="authlog", action="sudo",
                       actor=sm.group(1) if sm else "", src_ip="", target=host,
                       outcome="success", raw=line,
                       ref={"file": rel(path, case_root), "index": idx})
            ev["command"] = sm.group(2).strip() if sm else ""
            ev["runas"] = runas.group(1) if runas else "root"
        elif "Connection closed by authenticating user" in msg:
            parts = msg.split()
            # ... user <name> <ip> port <n>
            user = parts[-4] if len(parts) >= 4 else ""
            ip = parts[-3] if len(parts) >= 3 else ""
            ev = event(ts=ts, source="authlog", action="ssh_login",
                       actor=user, src_ip=ip, target=host, outcome="failure",
                       raw=line, ref={"file": rel(path, case_root), "index": idx})
        else:
            ev = event(ts=ts, source="authlog", action="log",
                       actor="", src_ip="", target=host, outcome="",
                       raw=line, ref={"file": rel(path, case_root), "index": idx})
        ev["process"] = proc
        ev["message"] = msg
        ev["log_host"] = host
        out.append(ev)
    return out
