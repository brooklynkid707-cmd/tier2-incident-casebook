#!/usr/bin/env python3
"""Regenerate the committed per-case report.md and findings.json.

This is the "examples" build: it writes the demo outputs that a reader sees on
GitHub without running anything.  A test (tests/test_report.py) asserts the
committed report.md matches what this produces.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from casebook.cases import investigate  # noqa: E402
from casebook.cli import _public_findings  # noqa: E402
from casebook.common import all_case_ids, case_dir  # noqa: E402
from casebook.report import build_report  # noqa: E402


def main() -> int:
    for cid in all_case_ids():
        d = case_dir(cid)
        report = build_report(cid)
        (d / "report.md").write_text(report, encoding="utf-8")
        findings = _public_findings(investigate(cid))
        (d / "findings.json").write_text(
            json.dumps(findings, indent=2, default=str) + "\n", encoding="utf-8")
        print(f"{cid}: wrote report.md ({report.count(chr(10))} lines) + findings.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
