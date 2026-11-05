"""auditd log parser (EXECVE / SYSCALL lines).

Lines look like:
  type=SYSCALL msg=audit(1731060000.123:842): ... uid=33 auid=... comm="id" exe="/usr/bin/id" ...
  type=EXECVE msg=audit(1731060000.123:842): argc=1 a0="id"
We join EXECVE argument lists into a single command string, keyed by the audit
event id, and emit one normalised event per EXECVE (the thing an analyst reads as
"a command ran").
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from pathlib import Path

from ._util import load_lines, rel

_TYPE = re.compile(r"type=(\w+)")
_AUDITID = re.compile(r"audit\((\d+)\.\d+:(\d+)\)")
_KV = re.compile(r'(\w+)=("[^"]*"|\S+)')
_ARG = re.compile(r'a(\d+)="([^"]*)"')
_UID_NAMES = {"0": "root", "33": "www-data", "1000": "deploy"}


def parse_auditd(path: Path, case_root: Path | None = None) -> list[dict]:
    from . import event

    case_root = case_root or Path(path).parent
    lines = load_lines(path)

    # First pass: collect SYSCALL context per audit id.
    syscall_ctx: dict[str, dict] = {}
    for line in lines:
        if "type=SYSCALL" not in line:
            continue
        aid = _AUDITID.search(line)
        if not aid:
            continue
        kv = {k: v.strip('"') for k, v in _KV.findall(line)}
        syscall_ctx[aid.group(2)] = kv

    out = []
    idx = -1
    for line in lines:
        if "type=EXECVE" not in line:
            continue
        idx += 1
        aid = _AUDITID.search(line)
        if not aid:
            continue
        epoch, eid = aid.groups()
        args = sorted(_ARG.findall(line), key=lambda t: int(t[0]))
        cmd = " ".join(a[1] for a in args)
        ctx = syscall_ctx.get(eid, {})
        uid = ctx.get("uid", "")
        auid = ctx.get("auid", "")
        actor = _UID_NAMES.get(uid, uid)
        ts = datetime.fromtimestamp(float(epoch), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")
        ev = event(
            ts=ts,
            source="auditd",
            action="execve",
            actor=actor,
            src_ip="",
            target=ctx.get("exe", ""),
            outcome=("success" if ctx.get("success", "yes") == "yes" else "failure"),
            raw=line,
            ref={"file": rel(path, case_root), "index": idx},
        )
        ev["command"] = cmd
        ev["uid"] = uid
        ev["auid"] = auid
        ev["auid_name"] = _UID_NAMES.get(auid, auid)
        ev["exe"] = ctx.get("exe", "")
        ev["cwd"] = ctx.get("cwd", "")
        ev["audit_id"] = eid
        out.append(ev)
    return out
