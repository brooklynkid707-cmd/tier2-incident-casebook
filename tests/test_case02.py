"""CASE-02 analytics: each scoping answer vs ground truth + benign exclusions."""
from __future__ import annotations

from casebook.analytics import case02
from casebook.cases import load_ground_truth


def _investigate(case_roots):
    return case02.investigate(case_roots["CASE-02"])


def test_leaked_key_contains_example(case_roots):
    f = _investigate(case_roots)
    assert "EXAMPLE" in f["leaked_key"]["answer"]


def test_first_malicious_call(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["first_malicious_call"]["answer"] == gt["first_malicious_call"]


def test_attacker_ips(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["attacker_ips"]["answer"] == gt["attacker_ips"]


def test_developer_office_ip_not_flagged(case_roots):
    f = _investigate(case_roots)
    assert "198.51.100.10" not in f["attacker_ips"]["answer"]


def test_ci_role_not_flagged(case_roots):
    f = _investigate(case_roots)
    assert "198.51.100.20" not in f["attacker_ips"]["answer"]


def test_attacker_user_agents(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["attacker_user_agents"]["answer"] == gt["attacker_user_agents"]


def test_exfil_objects_exact(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["exfil_objects"]["answer"] == gt["exfil_objects"]


def test_exfil_bytes_exact(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["exfil_bytes"]["answer"] == gt["exfil_bytes"]


def test_denied_getobject_not_counted(case_roots):
    """The AccessDenied GetObject on hr-private must not count as exfil."""
    f = _investigate(case_roots)
    assert not any("hr-private" in o for o in f["exfil_objects"]["answer"])


def test_persistence_artifacts(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["persistence_artifacts"]["answer"] == gt["persistence_artifacts"]


def test_instances_to_terminate(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["instances_to_terminate"]["answer"] == gt["instances_to_terminate"]


def test_cost_estimate(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["estimated_cost_usd"]["answer"] == gt["estimated_cost_usd"]


def test_cost_is_positive(case_roots):
    f = _investigate(case_roots)
    assert f["estimated_cost_usd"]["answer"] > 0


def test_mining_pool_ip(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["mining_pool_ip"]["answer"] == gt["mining_pool_ip"]


def test_anti_forensics(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-02")
    assert f["anti_forensics"]["answer"] == gt["anti_forensics"]


def test_deletetrail_recorded_as_failure(case_roots):
    f = _investigate(case_roots)
    assert "DeleteTrail:failure" in f["anti_forensics"]["answer"]


def test_ongoing_true(case_roots):
    f = _investigate(case_roots)
    assert f["ongoing"]["answer"] is True
