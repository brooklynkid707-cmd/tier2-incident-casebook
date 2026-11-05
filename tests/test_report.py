"""Report generation: required sections, defanged IOCs, committed copy matches."""
from __future__ import annotations

import re

from casebook import report
from casebook.common import is_defanged
from casebook.common import case_dir


def test_report_has_required_sections(case_id):
    md = report.build_report(case_id)
    missing = report.check_required_sections(md)
    assert not missing, f"{case_id} missing sections: {missing}"


def test_report_executive_summary_length(case_id):
    md = report.build_report(case_id)
    # pull the exec-summary paragraph
    m = re.search(r"## 1\. Executive summary\n\n(.+?)\n\n", md, re.DOTALL)
    assert m
    text = m.group(1)
    sentences = [s for s in re.split(r"(?<=[.!?])\s+", text.strip()) if s]
    assert 5 <= len(sentences) <= 12, f"{case_id} exec summary has {len(sentences)} sentences"


def test_report_ioc_table_defanged(case_id):
    md = report.build_report(case_id)
    # the IOC section lists indicators; none should be a live dotted IP/url
    sec = md.split("## 5. Indicators of compromise")[1].split("## 6.")[0]
    for line in sec.splitlines():
        if line.startswith("| ") and "Indicator" not in line and "---" not in line:
            cells = [c.strip() for c in line.strip("|").split("|")]
            indicator = cells[1]
            if indicator:
                assert is_defanged(indicator), f"live indicator in report: {indicator}"


def test_report_mentions_attack_techniques(case_id):
    md = report.build_report(case_id)
    assert re.search(r"T\d{4}", md), "no ATT&CK technique id in report"


def test_committed_report_matches(case_id):
    md = report.build_report(case_id)
    committed = (case_dir(case_id) / "report.md").read_text(encoding="utf-8")
    assert md == committed, f"{case_id} report.md is stale - re-run make reports"


def test_report_notes_ticket_correction(case_id):
    md = report.build_report(case_id)
    assert "Correction to the escalation ticket" in md


def test_case02_exec_summary_mentions_exfil(case_roots):
    md = report.build_report("CASE-02")
    assert "exfiltrat" in md.lower()
    assert "141,534,154" in md  # exact byte count, with thousands separators
