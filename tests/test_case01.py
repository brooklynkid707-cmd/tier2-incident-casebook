"""CASE-01 analytics: each scoping answer vs ground truth + benign exclusions."""
from __future__ import annotations

from casebook.analytics import case01
from casebook.cases import load_ground_truth


def _investigate(case_roots):
    return case01.investigate(case_roots["CASE-01"])


def test_attacker_ips(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-01")
    assert sorted(f["attacker_ips"]["answer"]) == gt["attacker_ips"]


def test_compromised_users_exact(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-01")
    assert f["compromised_users"]["answer"] == gt["compromised_users"]


def test_clickers_not_compromised_excluded(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-01")
    assert f["clicked_not_compromised"]["answer"] == gt["clicked_not_compromised"]
    # and none of them are in the compromised set
    comp = set(f["compromised_users"]["answer"])
    assert not (set(gt["clicked_not_compromised"]) & comp)


def test_travel_signin_not_flagged(case_roots):
    """The legit Germany travel sign-in must not be an attacker IP."""
    f = _investigate(case_roots)
    assert "192.0.2.40" not in f["attacker_ips"]["answer"]


def test_agomez_never_clicked_not_in_any_set(case_roots):
    f = _investigate(case_roots)
    all_users = set(f["compromised_users"]["answer"]) | set(f["clicked_not_compromised"]["answer"])
    assert "agomez@northwind.example" not in all_users


def test_malicious_inbox_rules(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-01")
    assert f["malicious_inbox_rules"]["answer"] == gt["malicious_inbox_rules"]


def test_legit_newsletter_rule_not_flagged(case_roots):
    f = _investigate(case_roots)
    # jlee's legitimate Newsletters rule (from corp IP) must not appear
    assert not any("Newsletters" in r for r in f["malicious_inbox_rules"]["answer"])


def test_mailboxes_accessed(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-01")
    assert f["mailboxes_accessed_by_attacker"]["answer"] == gt["mailboxes_accessed_by_attacker"]


def test_fraudulent_emails(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-01")
    assert f["fraudulent_emails_sent"]["answer"] == gt["fraudulent_emails_sent"]


def test_legit_send_not_flagged(case_roots):
    f = _investigate(case_roots)
    # the benign "Re: Q3 close checklist" send from corp IP is not fraudulent
    assert not any("checklist" in s for s in f["fraudulent_emails_sent"]["answer"])


def test_oauth_consent(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-01")
    assert f["illicit_oauth_consents"]["answer"] == gt["illicit_oauth_consents"]


def test_phishing_host_derived(case_roots):
    f = _investigate(case_roots)
    gt = load_ground_truth("CASE-01")
    assert f["phishing_host"]["answer"] == gt["phishing_host"]


def test_ongoing_true(case_roots):
    f = _investigate(case_roots)
    assert f["ongoing"]["answer"] is True


def test_every_finding_has_evidence_refs(case_roots):
    f = _investigate(case_roots)
    for qid, finding in f.items():
        if qid.startswith("_"):
            continue
        if finding["answer"]:  # non-empty answers must cite evidence
            assert finding["evidence"], f"{qid} has no evidence refs"
