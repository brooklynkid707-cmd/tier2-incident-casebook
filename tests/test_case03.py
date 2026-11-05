"""CASE-03 analytics: each scoping answer vs ground truth + failed-lateral proof."""
from __future__ import annotations

from casebook.analytics import case03
from casebook.cases import load_ground_truth


def _investigate(case_roots):
    return case03.investigate(case_roots["CASE-03"])


def test_initial_access_request(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["initial_access_request"]["answer"] == gt["initial_access_request"]


def test_web_shell_path(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["web_shell_path"]["answer"] == gt["web_shell_path"]


def test_web_shell_url(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["web_shell_url"]["answer"] == gt["web_shell_url"]


def test_attacker_ips(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["attacker_ips"]["answer"] == gt["attacker_ips"]


def test_scanner_ip_not_flagged(case_roots):
    """The vuln scanner (all 404s) must not be an attacker IP."""
    f = _investigate(case_roots)
    assert "198.51.100.44" not in f["attacker_ips"]["answer"]


def test_commands_run_in_order(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["commands_run"]["answer"] == gt["commands_run"]


def test_privesc(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["privesc"]["answer"] == gt["privesc"]


def test_persistence_artifacts(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["persistence_artifacts"]["answer"] == gt["persistence_artifacts"]


def test_c2_pool(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["c2_pool"]["answer"] == gt["c2_pool"]


def test_lateral_movement_target(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["lateral_movement_target"]["answer"] == gt["lateral_movement_target"]


def test_lateral_movement_failed(case_roots):
    """The pivot to app02 must be classified as FAILED, proven from app02's log."""
    f = _investigate(case_roots)
    assert f["lateral_movement_succeeded"]["answer"] is False


def test_log_tampering(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-03")
    assert f["log_tampering"]["answer"] == gt["log_tampering"]


def test_ongoing_true(case_roots):
    f = _investigate(case_roots)
    assert f["ongoing"]["answer"] is True


def test_benign_root_maintenance_not_privesc(case_roots):
    """Real admin apt/logrotate as root (auid=0) must not be the privesc finding."""
    f = _investigate(case_roots)
    assert "www-data" in f["privesc"]["answer"]
    assert "apt" not in f["privesc"]["answer"]
