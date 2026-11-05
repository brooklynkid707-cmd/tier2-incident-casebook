"""Tests for casebook.common helpers."""
from __future__ import annotations

from casebook import common


def test_parse_ts_z_suffix():
    dt = common.parse_ts("2026-10-19T09:48:33Z")
    assert dt.tzinfo is not None
    assert common.fmt_ts(dt) == "2026-10-19T09:48:33Z"


def test_parse_ts_naive_assumed_utc():
    dt = common.parse_ts("2026-10-19 09:48:33")
    assert common.fmt_ts(dt) == "2026-10-19T09:48:33Z"


def test_parse_ts_fractional():
    dt = common.parse_ts("2026-10-19T09:48:33.250Z")
    assert common.fmt_ts(dt) == "2026-10-19T09:48:33Z"


def test_defang_url():
    assert common.defang("https://evil.example/x") == "hxxps://evil[.]example/x"


def test_defang_email():
    assert common.defang("a@b.example") == "a[at]b[.]example"


def test_is_defanged_true():
    assert common.is_defanged("hxxps://evil[.]example/x")
    assert common.is_defanged("203[.]0[.]113[.]66")


def test_is_defanged_false_live_url():
    assert not common.is_defanged("https://evil.example")


def test_is_defanged_false_bare_ip():
    assert not common.is_defanged("203.0.113.66")


def test_classify_ip_documentation():
    assert common.classify_ip("203.0.113.66") == "documentation"


def test_classify_ip_private():
    assert common.classify_ip("10.0.10.5") == "private"


def test_classify_ip_loopback():
    assert common.classify_ip("127.0.0.1") == "loopback"


def test_ip_in_ranges():
    assert common.ip_in_ranges("198.51.100.5", ["198.51.100.0/28"])
    assert not common.ip_in_ranges("203.0.113.66", ["198.51.100.0/28"])


def test_md_table_escapes_pipe():
    out = common.md_table(["a"], [["x|y"]])
    assert r"x\|y" in out


def test_case_dir_unknown():
    import pytest
    with pytest.raises(ValueError):
        common.case_dir("CASE-99")


def test_all_case_ids():
    assert common.all_case_ids() == ["CASE-01", "CASE-02", "CASE-03"]
