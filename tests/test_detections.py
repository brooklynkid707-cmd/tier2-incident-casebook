"""New detection rules must fire on the incident evidence and stay quiet on benign.

Sigma rules are evaluated with the minimal casebook.sigma engine. The text-only
rules (KQL, Athena SQL, EventBridge, auditd) are checked to parse / contain the
right fields.
"""
from __future__ import annotations

import json

import yaml

from casebook import parsers as P
from casebook import sigma


# ------------------------- CASE-02 Sigma over CloudTrail ------------------- #
def test_c02_sigma_fires_on_attacker_not_benign(case_roots):
    root = case_roots["CASE-02"]
    events = P.parse_cloudtrail(root / "evidence/cloudtrail.json", root)
    rule = sigma.load_rule(root / "detections/new_ip_useragent_key_use.sigma.yml")
    fired = [e for e in events if sigma.event_matches(rule, e)]
    assert fired, "rule did not fire on the incident"
    # every fire is from the attacker IP
    assert all(e["src_ip"] == "203.0.113.200" for e in fired)
    # benign developer/CI events do not fire
    benign = [e for e in events if e["src_ip"] in ("198.51.100.10", "198.51.100.20")]
    assert benign
    assert not any(sigma.event_matches(rule, e) for e in benign)


# ------------------------- CASE-03 Sigma: cmd param ------------------------ #
def test_c03_sigma_cmd_param_fires_not_scanner(case_roots):
    root = case_roots["CASE-03"]
    events = P.parse_weblog(root / "evidence/access.log", root)
    rule = sigma.load_rule(root / "detections/webshell_cmd_param.sigma.yml")
    fired = [e for e in events if sigma.event_matches(rule, e)]
    assert fired
    assert all(e["src_ip"] == "203.0.113.113" for e in fired)
    scanner = [e for e in events if e["src_ip"] == "198.51.100.44"]
    assert scanner
    assert not any(sigma.event_matches(rule, e) for e in scanner)


# ------------------------- CASE-03 Sigma: www-data sudo -------------------- #
def test_c03_sigma_www_data_sudo_fires_not_root_maint(case_roots):
    root = case_roots["CASE-03"]
    events = P.parse_auditd(root / "evidence/auditd.log", root)
    rule = sigma.load_rule(root / "detections/www_data_sudo.sigma.yml")
    fired = [e for e in events if sigma.event_matches(rule, e)]
    assert fired
    assert all(e["actor"] == "www-data" for e in fired)
    root_maint = [e for e in events if e["auid_name"] == "root"]
    assert not any(sigma.event_matches(rule, e) for e in root_maint)


# ------------------------- CASE-03 Sigma: web shell upload ----------------- #
def test_c03_sigma_upload_fires_not_pkg_update(case_roots):
    root = case_roots["CASE-03"]
    events = P.parse_aide(root / "evidence/aide_diff.json", root)
    rule = sigma.load_rule(root / "detections/webshell_upload.sigma.yml")
    fired = [e for e in events if sigma.event_matches(rule, e)]
    assert len(fired) == 1
    assert fired[0]["target"].endswith("inv_8842.php")
    # the benign openssl upgrade must not fire
    assert not any("openssl" in e["target"] and sigma.event_matches(rule, e) for e in events)


# ------------------------- sigma engine unit tests ------------------------- #
def test_sigma_contains_modifier():
    rule = {"detection": {"sel": {"x|contains": "ab"}, "condition": "sel"}}
    assert sigma.event_matches(rule, {"x": "xabz"})
    assert not sigma.event_matches(rule, {"x": "xyz"})


def test_sigma_and_not_condition():
    rule = {"detection": {"a": {"x": "1"}, "b": {"y": "2"}, "condition": "a and not b"}}
    assert sigma.event_matches(rule, {"x": "1", "y": "9"})
    assert not sigma.event_matches(rule, {"x": "1", "y": "2"})


def test_sigma_startswith():
    rule = {"detection": {"sel": {"ip|startswith": "203.0.113."}, "condition": "sel"}}
    assert sigma.event_matches(rule, {"ip": "203.0.113.200"})
    assert not sigma.event_matches(rule, {"ip": "198.51.100.10"})


# ------------------------- text rules parse / fields ----------------------- #
def test_c01_kql_rules_mention_key_fields(case_roots):
    root = case_roots["CASE-01"]
    rss = (root / "detections/inbox_rule_rss_hide.kql").read_text()
    assert "RSS Feeds" in rss and "New-InboxRule" in rss
    replay = (root / "detections/session_replay_new_asn.kql").read_text()
    assert "SessionId" in replay and "notApplied" in replay


def test_c02_athena_sql_parses_chain(case_roots):
    root = case_roots["CASE-02"]
    sql = (root / "detections/iam_persistence_chain.athena.sql").read_text()
    for kw in ("CreateUser", "CreateAccessKey", "AttachUserPolicy", "AdministratorAccess"):
        assert kw in sql


def test_c02_eventbridge_pattern_valid_json(case_roots):
    root = case_roots["CASE-02"]
    doc = json.loads((root / "detections/cloudtrail_tamper.eventbridge.json").read_text())
    names = doc["EventPattern"]["detail"]["eventName"]
    assert "StopLogging" in names and "DeleteTrail" in names


def test_c03_auditd_rules_present(case_roots):
    root = case_roots["CASE-03"]
    rules = (root / "detections/www_data_sudo.auditd.rules").read_text()
    assert "uid=33" in rules and "/usr/bin/sudo" in rules


def test_all_sigma_rules_valid_yaml(case_roots):
    for cid, root in case_roots.items():
        for p in (root / "detections").glob("*.sigma.yml"):
            rule = yaml.safe_load(p.read_text())
            assert "detection" in rule and "title" in rule
