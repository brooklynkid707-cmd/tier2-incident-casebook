"""Shared fixtures: repo paths on sys.path."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

CASE_ROOTS = {
    "CASE-01": ROOT / "cases" / "CASE-01-m365-bec-aitm",
    "CASE-02": ROOT / "cases" / "CASE-02-aws-leaked-key",
    "CASE-03": ROOT / "cases" / "CASE-03-linux-webshell",
}


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def case_roots() -> dict:
    return CASE_ROOTS


@pytest.fixture(params=["CASE-01", "CASE-02", "CASE-03"])
def case_id(request) -> str:
    return request.param
