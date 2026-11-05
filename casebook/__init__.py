"""casebook - three end-to-end Tier 2 SOC investigations, reproducible from evidence.

Every conclusion in every generated report is computed from the synthetic evidence
by the functions in :mod:`casebook.analytics`; nothing is read from the planted
``ground_truth.json`` (that file is used only by the test-suite scorer).
"""
from __future__ import annotations

__version__ = "1.0.0"

__all__ = ["__version__"]
