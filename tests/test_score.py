"""Score every case against ground truth: must be 100% precision and recall."""
from __future__ import annotations

from casebook import score


def test_case_scores_perfect(case_id):
    s = score.score_case(case_id)
    assert s["precision"] == 1.0, f"{case_id} precision {s['precision']}"
    assert s["recall"] == 1.0, f"{case_id} recall {s['recall']}"
    assert s["exact_all"] is True


def test_every_question_exact(case_id):
    s = score.score_case(case_id)
    for q, v in s["questions"].items():
        assert v["exact"], f"{case_id}:{q} not exact: {v['answer']} vs {v['truth']}"


def test_score_question_list_precision_recall():
    s = score.score_question(["a", "b", "x"], ["a", "b", "c"])
    assert s["tp"] == 2 and s["fp"] == 1 and s["fn"] == 1
    assert abs(s["precision"] - 2 / 3) < 1e-9
    assert abs(s["recall"] - 2 / 3) < 1e-9


def test_score_question_bool():
    assert score.score_question(True, True)["exact"]
    assert not score.score_question(True, False)["exact"]


def test_score_question_scalar():
    assert score.score_question(42, 42)["exact"]
    assert not score.score_question(41, 42)["exact"]
