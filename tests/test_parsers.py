"""Tests for the source parsers: shape + key field extraction."""
from __future__ import annotations

from casebook import parsers as P

REQUIRED_KEYS = {"ts", "source", "actor", "src_ip", "action", "target", "outcome", "raw", "_ref"}


def _check_shape(events):
    assert events, "parser returned no events"
    for ev in events:
        assert REQUIRED_KEYS.issubset(ev), f"missing keys in {ev}"
        assert "file" in ev["_ref"] and "index" in ev["_ref"]


def test_entra_parser(case_roots):
    root = case_roots["CASE-01"]
    ev = P.parse_entra_signins(root / "evidence/entra_signin.json", root)
    _check_shape(ev)
    # the attacker replay carries a session id + notApplied CA status
    atk = [e for e in ev if e["src_ip"] == "203.0.113.66"]
    assert atk and atk[0]["ca_status"] == "notApplied"
    assert atk[0]["session_id"] == "s-mri-7788"


def test_ual_parser(case_roots):
    root = case_roots["CASE-01"]
    ev = P.parse_ual(root / "evidence/ual.json", root)
    _check_shape(ev)
    ops = {e["action"] for e in ev}
    assert {"New-InboxRule", "MailItemsAccessed", "Send"}.issubset(ops)


def test_message_trace_parser(case_roots):
    root = case_roots["CASE-01"]
    ev = P.parse_message_trace(root / "evidence/message_trace.csv", root)
    _check_shape(ev)
    assert any(e["target"] == "ap@globex-vendor.example" for e in ev)


def test_proxy_parser(case_roots):
    root = case_roots["CASE-01"]
    ev = P.parse_proxylog(root / "evidence/proxy_clicks.csv", root)
    _check_shape(ev)
    assert any(e["actor"] == "mrivera" for e in ev)


def test_cloudtrail_parser(case_roots):
    root = case_roots["CASE-02"]
    ev = P.parse_cloudtrail(root / "evidence/cloudtrail.json", root)
    _check_shape(ev)
    getobj = [e for e in ev if e["action"] == "GetObject" and e["outcome"] == "success"]
    assert getobj
    assert getobj[0]["additional_data"].get("bytesTransferredOut", 0) > 0


def test_cloudtrail_error_outcome(case_roots):
    root = case_roots["CASE-02"]
    ev = P.parse_cloudtrail(root / "evidence/cloudtrail.json", root)
    denied = [e for e in ev if e["action"] == "DeleteTrail"]
    assert denied and denied[0]["outcome"] == "failure"


def test_vpcflow_parser(case_roots):
    root = case_roots["CASE-02"]
    ev = P.parse_vpcflow(root / "evidence/vpc_flow.log", root)
    _check_shape(ev)
    assert all(isinstance(e["bytes"], int) for e in ev)
    assert any(e["dst_port"] == 3333 for e in ev)


def test_guardduty_parser(case_roots):
    root = case_roots["CASE-02"]
    ev = P.parse_guardduty(root / "evidence/guardduty.json", root)
    _check_shape(ev)
    assert any("Crypto" in e["finding_type"] for e in ev)


def test_gitexposure_parser(case_roots):
    root = case_roots["CASE-02"]
    ev = P.parse_git_exposure(root / "evidence/git_exposure.json", root)
    _check_shape(ev)
    assert "EXAMPLE" in ev[0]["exposed_value"]


def test_weblog_parser(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_weblog(root / "evidence/access.log", root)
    _check_shape(ev)
    assert any(e["status"] == 404 for e in ev)
    assert any(e["method"] == "POST" for e in ev)


def test_weblog_timestamp_normalised(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_weblog(root / "evidence/access.log", root)
    assert ev[0]["ts"].endswith("Z") and ev[0]["ts"].startswith("2026-")


def test_authlog_parser(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_authlog(root / "evidence/auth.log", root)
    _check_shape(ev)
    sudo = [e for e in ev if e["action"] == "sudo"]
    assert sudo and sudo[0]["actor"] == "www-data"


def test_authlog_failed_logins(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_authlog(root / "evidence/auth.log", root)
    failed = [e for e in ev if e["action"] == "ssh_login" and e["outcome"] == "failure"]
    assert failed


def test_auditd_parser(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_auditd(root / "evidence/auditd.log", root)
    _check_shape(ev)
    # www-data recon commands present, with EXECVE command reconstructed
    cmds = {e["command"] for e in ev if e["actor"] == "www-data"}
    assert "id" in cmds and "cat /etc/passwd" in cmds


def test_auditd_auid_tracks_origin(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_auditd(root / "evidence/auditd.log", root)
    # the root commands run via privesc keep auid=33 (origin www-data)
    root_via_www = [e for e in ev if e["uid"] == "0" and e["auid"] == "33"]
    assert root_via_www


def test_cronlog_parser(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_cronlog(root / "evidence/cron.log", root)
    _check_shape(ev)
    assert any("/tmp/.sysupd/" in e.get("command", "") for e in ev)


def test_netflow_parser(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_netflow(root / "evidence/netflow.csv", root)
    _check_shape(ev)
    assert any(e["dst_port"] == 3333 for e in ev)


def test_aide_parser(case_roots):
    root = case_roots["CASE-03"]
    ev = P.parse_aide(root / "evidence/aide_diff.json", root)
    _check_shape(ev)
    added = [e for e in ev if e["action"] == "fim_added"]
    assert any("/uploads/" in e["target"] for e in added)
