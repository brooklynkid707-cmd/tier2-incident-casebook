"""End-to-end CLI tests via main(argv)."""
from __future__ import annotations

import json

import pytest

from casebook import cli


def test_cli_list(capsys):
    rc = cli.main(["list"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "CASE-01" in out and "CASE-02" in out and "CASE-03" in out


def test_cli_investigate_text(capsys, case_id):
    rc = cli.main(["investigate", case_id])
    assert rc == 0
    out = capsys.readouterr().out
    assert "evidence refs" in out


def test_cli_investigate_json(capsys, case_id):
    rc = cli.main(["investigate", case_id, "--json"])
    assert rc == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert "attacker_ips" in data
    assert "_meta" not in data  # private block stripped


def test_cli_score_exit_zero(capsys, case_id):
    rc = cli.main(["score", case_id])
    assert rc == 0
    out = capsys.readouterr().out
    assert "precision=100%" in out


def test_cli_all(capsys):
    rc = cli.main(["all"])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.count("PASS") == 3


def test_cli_report_stdout(capsys, case_id):
    rc = cli.main(["report", case_id])
    assert rc == 0
    out = capsys.readouterr().out
    assert "# Incident report" in out


def test_cli_report_to_file(tmp_path, case_id):
    out = tmp_path / "r.md"
    rc = cli.main(["report", case_id, "--out", str(out)])
    assert rc == 0
    assert out.exists() and "Executive summary" in out.read_text()


def test_cli_unknown_case():
    # unknown case is a handled ValueError -> exit code 2, not a raise
    assert cli.main(["investigate", "CASE-99"]) == 2


def test_cli_requires_subcommand():
    with pytest.raises(SystemExit):
        cli.main([])
