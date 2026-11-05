"""Command-line entry point: ``python -m casebook <subcommand>``."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .cases import investigate, load_questions
from .common import CASE_TITLES, all_case_ids
from .report import build_report
from .score import score_case


def _public_findings(findings: dict) -> dict:
    """Strip the private ``_meta`` block for JSON output."""
    return {k: v for k, v in findings.items() if not k.startswith("_")}


def cmd_list(args) -> int:
    print("Casebook - three Tier 2 SOC investigations (Northwind Logistics, synthetic)\n")
    for cid in all_case_ids():
        q = load_questions(cid)
        n = len(q.get("questions", []))
        print(f"  {cid}  {CASE_TITLES[cid]}")
        print(f"         {n} scoping questions")
    return 0


def cmd_investigate(args) -> int:
    findings = investigate(args.case_id)
    public = _public_findings(findings)
    if args.json:
        print(json.dumps(public, indent=2, default=str))
        return 0
    cid = args.case_id.upper()
    print(f"{cid}: {CASE_TITLES[cid]}\n")
    for qid, f in public.items():
        ans = f["answer"]
        if isinstance(ans, list):
            ans = "(none)" if not ans else ("\n" + "\n".join(f"      - {a}" for a in ans))
        print(f"  [{qid}] {ans}")
        if f.get("note"):
            print(f"      note: {f['note']}")
        print(f"      evidence refs: {len(f['evidence'])}")
    return 0


def cmd_report(args) -> int:
    md = build_report(args.case_id)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
        print(f"Report written: {out} ({md.count(chr(10))} lines)")
    else:
        sys.stdout.write(md)
    return 0


def cmd_score(args) -> int:
    s = score_case(args.case_id)
    cid = s["case_id"].upper()
    print(f"{cid}: precision={s['precision']:.0%} recall={s['recall']:.0%} "
          f"f1={s['f1']:.0%} exact_all={s['exact_all']}\n")
    rows = []
    for q, v in s["questions"].items():
        rows.append((q, v["precision"], v["recall"], "yes" if v["exact"] else "NO"))
    width = max(len(r[0]) for r in rows)
    print(f"  {'question'.ljust(width)}  prec  recall  exact")
    for q, p, r, e in rows:
        print(f"  {q.ljust(width)}  {p:4.0%}  {r:5.0%}  {e}")
    return 0 if s["exact_all"] else 1


def cmd_all(args) -> int:
    rc = 0
    for cid in all_case_ids():
        s = score_case(cid)
        status = "PASS" if s["exact_all"] else "FAIL"
        print(f"{cid}  precision={s['precision']:.0%}  recall={s['recall']:.0%}  {status}")
        if not s["exact_all"]:
            rc = 1
    return rc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="casebook",
        description="Three end-to-end Tier 2 SOC investigations, reproducible from evidence.",
    )
    p.add_argument("--version", action="version", version=f"casebook {__version__}")
    sub = p.add_subparsers(dest="command", metavar="<command>")
    sub.required = True

    s = sub.add_parser("list", help="list the available cases")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("investigate", help="run a case's analytics and print findings")
    s.add_argument("case_id", help="e.g. CASE-01")
    s.add_argument("--json", action="store_true", help="emit findings as JSON")
    s.set_defaults(func=cmd_investigate)

    s = sub.add_parser("report", help="render the Markdown incident report")
    s.add_argument("case_id")
    s.add_argument("--out", help="write to this path instead of stdout")
    s.set_defaults(func=cmd_report)

    s = sub.add_parser("score", help="score findings vs ground_truth.json (tests use this)")
    s.add_argument("case_id")
    s.set_defaults(func=cmd_score)

    s = sub.add_parser("all", help="score every case")
    s.set_defaults(func=cmd_all)

    return p


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
