"""A deliberately small Sigma evaluator.

It supports just enough of the Sigma spec to prove that a detection rule would
fire on the planted incident evidence and stay quiet on the benign look-alikes:

* ``detection`` with named selection blocks and a ``condition`` of the form
  ``a and b``, ``a or b``, ``a and not b`` (single level, left-to-right).
* field matching with the modifiers ``contains``, ``startswith``, ``endswith``,
  ``re`` (regex) and ``gte``/``lte`` (numeric); a bare field is exact match.
* a list of values for a field means OR; a mapping with several fields means AND.

This is NOT a full Sigma backend - it exists so the tests can evaluate the new
rules against the case evidence without any third-party dependency.
"""
from __future__ import annotations

import re

import yaml


def load_rule(path) -> dict:
    with open(path, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _match_value(field: str, expected, event: dict) -> bool:
    name, _, mod = field.partition("|")
    actual = event.get(name)
    if actual is None:
        return False
    values = expected if isinstance(expected, list) else [expected]
    for v in values:
        if _match_one(mod, actual, v):
            return True
    return False


def _match_one(mod: str, actual, expected) -> bool:
    if mod in ("", "all"):
        if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
            return actual == expected
        return str(actual) == str(expected)
    a = str(actual)
    if mod == "contains":
        return str(expected) in a
    if mod == "startswith":
        return a.startswith(str(expected))
    if mod == "endswith":
        return a.endswith(str(expected))
    if mod == "re":
        return re.search(str(expected), a) is not None
    if mod == "gte":
        try:
            return float(actual) >= float(expected)
        except (TypeError, ValueError):
            return False
    if mod == "lte":
        try:
            return float(actual) <= float(expected)
        except (TypeError, ValueError):
            return False
    return str(actual) == str(expected)


def _selection_matches(selection, event: dict) -> bool:
    # a selection is a mapping of field -> value(s); all fields must match (AND)
    if isinstance(selection, list):
        # list of mappings: OR across them
        return any(_selection_matches(s, event) for s in selection)
    for field, expected in selection.items():
        if not _match_value(field, expected, event):
            return False
    return True


def event_matches(rule: dict, event: dict) -> bool:
    detection = rule.get("detection", {})
    condition = detection.get("condition", "")
    blocks = {k: v for k, v in detection.items() if k != "condition"}
    results = {name: _selection_matches(sel, event) for name, sel in blocks.items()}
    return _eval_condition(condition, results)


def _eval_condition(condition: str, results: dict) -> bool:
    tokens = condition.replace("(", " ( ").replace(")", " ) ").split()
    if not tokens:
        # default: all selections AND-ed
        return all(results.values()) if results else False
    # shunting-yard-ish left-to-right with and/or/not, no parens nesting beyond flat
    def resolve(name):
        if name == "them":
            return all(results.values())
        if name.endswith("*"):
            prefix = name[:-1]
            vals = [v for k, v in results.items() if k.startswith(prefix)]
            return any(vals)
        return results.get(name, False)

    # strip parens (flat only)
    tokens = [t for t in tokens if t not in ("(", ")")]
    val = None
    op = None
    negate = False
    for tok in tokens:
        low = tok.lower()
        if low == "and":
            op = "and"
        elif low == "or":
            op = "or"
        elif low == "not":
            negate = True
        else:
            cur = resolve(tok)
            if negate:
                cur = not cur
                negate = False
            if val is None:
                val = cur
            elif op == "and":
                val = val and cur
            elif op == "or":
                val = val or cur
    return bool(val)


def count_matches(rule: dict, events) -> int:
    return sum(1 for e in events if event_matches(rule, e))
