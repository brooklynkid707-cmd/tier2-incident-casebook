"""The generator must reproduce the committed evidence byte-for-byte."""
from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _load_generator():
    spec = importlib.util.spec_from_file_location(
        "gen_evidence", ROOT / "scripts" / "generate_evidence.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_generator_reproduces_committed_evidence(tmp_path, monkeypatch):
    gen = _load_generator()
    # snapshot committed hashes
    committed = {}
    for p in sorted((ROOT / "cases").rglob("*")):
        if p.is_file() and ("evidence" in p.parts or p.name == "ground_truth.json"):
            committed[p.relative_to(ROOT)] = _sha(p)

    # redirect generator output into tmp_path by patching its case dirs
    import types
    tmp_cases = tmp_path / "cases"
    mapping = {
        gen.C01: tmp_cases / "CASE-01-m365-bec-aitm",
        gen.C02: tmp_cases / "CASE-02-aws-leaked-key",
        gen.C03: tmp_cases / "CASE-03-linux-webshell",
    }
    monkeypatch.setattr(gen, "C01", mapping[gen.C01])
    monkeypatch.setattr(gen, "C02", mapping[gen.C02])
    monkeypatch.setattr(gen, "C03", mapping[gen.C03])
    gen.main()

    # compare
    regenerated = {}
    for p in sorted(tmp_cases.rglob("*")):
        if p.is_file():
            regenerated[p.relative_to(tmp_path)] = _sha(p)

    assert regenerated, "generator wrote nothing"
    for rel, digest in regenerated.items():
        assert rel in committed, f"{rel} not committed"
        assert committed[rel] == digest, f"{rel} differs from committed evidence"


def test_committed_files_all_regenerated(tmp_path, monkeypatch):
    """Every committed evidence/ground_truth file is produced by the generator."""
    gen = _load_generator()
    tmp_cases = tmp_path / "cases"
    monkeypatch.setattr(gen, "C01", tmp_cases / "CASE-01-m365-bec-aitm")
    monkeypatch.setattr(gen, "C02", tmp_cases / "CASE-02-aws-leaked-key")
    monkeypatch.setattr(gen, "C03", tmp_cases / "CASE-03-linux-webshell")
    gen.main()
    produced = {p.relative_to(tmp_path) for p in tmp_cases.rglob("*") if p.is_file()}
    for p in (ROOT / "cases").rglob("*"):
        if p.is_file() and ("evidence" in p.parts or p.name == "ground_truth.json"):
            assert p.relative_to(ROOT) in produced, f"{p} is not regenerated"
