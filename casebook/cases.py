"""Case registry: maps a case id to its analytics module, evidence and metadata."""
from __future__ import annotations

import json
from pathlib import Path

import yaml

from .common import case_dir


def load_questions(case_id: str) -> dict:
    with open(case_dir(case_id) / "questions.yaml", "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def load_ground_truth(case_id: str) -> dict:
    """Load the planted truth. Used ONLY by the scorer / tests, never by analytics."""
    with open(case_dir(case_id) / "ground_truth.json", "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_narrative(case_id: str) -> dict:
    path = case_dir(case_id) / "narrative.yaml"
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def get_analytics(case_id: str):
    """Return the analytics module for a case id."""
    key = case_id.strip().upper()
    if key == "CASE-01":
        from .analytics import case01
        return case01
    if key == "CASE-02":
        from .analytics import case02
        return case02
    if key == "CASE-03":
        from .analytics import case03
        return case03
    raise ValueError(f"unknown case id {case_id!r}")


def investigate(case_id: str) -> dict:
    """Run the case analytics and return the findings dict (pure, evidence-only)."""
    return get_analytics(case_id).investigate(case_dir(case_id))
