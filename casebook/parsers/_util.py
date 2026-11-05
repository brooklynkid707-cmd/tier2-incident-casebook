"""Loader helpers shared by the source parsers."""
from __future__ import annotations

import csv
import json
from pathlib import Path


def load_json(path: Path):
    """Load a JSON document (array or object)."""
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_jsonl(path: Path) -> list:
    """Load newline-delimited JSON (one object per line, blanks skipped)."""
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def load_csv(path: Path) -> list[dict]:
    """Load a CSV with a header row into a list of dicts."""
    with open(path, "r", encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def load_lines(path: Path) -> list[str]:
    """Load raw text lines, keeping original order, stripping the newline."""
    with open(path, "r", encoding="utf-8") as fh:
        return [ln.rstrip("\n") for ln in fh]


def rel(path: Path, case_root: Path) -> str:
    """Return ``path`` relative to the case directory, for evidence references."""
    try:
        return str(Path(path).resolve().relative_to(Path(case_root).resolve()))
    except ValueError:
        return str(path)
