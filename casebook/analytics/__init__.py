"""Per-case analytics: pure functions that answer the scoping questions.

Each module exposes ``investigate(case_root) -> dict`` returning a mapping of
question id -> finding.  A finding is:

    {
        "question": "<id>",
        "answer": <value>,          # list / scalar / bool - the computed answer
        "evidence": [ {"file": ..., "index": ...}, ... ],   # traceable refs
        "note": "<optional one-line explanation>",
    }

Analytics NEVER read ``ground_truth.json`` - every answer is computed from the
raw evidence so the scorer can compare the two independently.
"""
from __future__ import annotations


def finding(question, answer, evidence=None, note=""):
    return {
        "question": question,
        "answer": answer,
        "evidence": evidence or [],
        "note": note,
    }


def ref(ev):
    """Extract the evidence reference from a normalised event."""
    return ev.get("_ref", {})
