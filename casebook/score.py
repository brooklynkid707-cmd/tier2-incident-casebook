"""Score findings against ground_truth.json: precision / recall per question.

This is the only module that reads ``ground_truth.json``.  It is used by tests and
by ``python -m casebook score``.  Analytics never import it.
"""
from __future__ import annotations

from .cases import investigate, load_ground_truth


def _as_set(value):
    if isinstance(value, list):
        return set(value)
    return {value}


def score_question(answer, truth) -> dict:
    """Return precision/recall/tp/fp/fn for one question.

    Lists are compared as sets; scalars/bools as exact equality.
    """
    if isinstance(truth, bool) or isinstance(answer, bool):
        match = answer == truth
        return {"precision": 1.0 if match else 0.0,
                "recall": 1.0 if match else 0.0,
                "tp": int(match), "fp": int(not match), "fn": int(not match),
                "answer": answer, "truth": truth, "exact": match}
    if not isinstance(truth, list) and not isinstance(answer, list):
        match = answer == truth
        return {"precision": 1.0 if match else 0.0,
                "recall": 1.0 if match else 0.0,
                "tp": int(match), "fp": int(not match), "fn": int(not match),
                "answer": answer, "truth": truth, "exact": match}
    a = _as_set(answer)
    t = _as_set(truth)
    tp = len(a & t)
    fp = len(a - t)
    fn = len(t - a)
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    return {"precision": precision, "recall": recall, "tp": tp, "fp": fp,
            "fn": fn, "answer": sorted(a), "truth": sorted(t),
            "exact": a == t}


def score_case(case_id: str, findings=None) -> dict:
    """Score a case. Returns per-question scores + an overall summary."""
    findings = findings if findings is not None else investigate(case_id)
    truth = load_ground_truth(case_id)
    per_q = {}
    tot_tp = tot_fp = tot_fn = 0
    for q, exp in truth.items():
        if q in ("case_id", "title"):
            continue
        if q not in findings:
            per_q[q] = {"precision": 0.0, "recall": 0.0, "tp": 0, "fp": 0,
                        "fn": 1, "answer": None, "truth": exp, "exact": False}
            tot_fn += 1
            continue
        s = score_question(findings[q]["answer"], exp)
        per_q[q] = s
        tot_tp += s["tp"]
        tot_fp += s["fp"]
        tot_fn += s["fn"]
    precision = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) else 1.0
    recall = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return {
        "case_id": case_id,
        "questions": per_q,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "exact_all": all(s["exact"] for s in per_q.values()),
    }
