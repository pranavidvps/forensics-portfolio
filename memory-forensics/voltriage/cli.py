"""python -m voltriage {triage,run,analyze,verify} ..."""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

from . import report, rules, runner


def _analyze(case: Path) -> int:
    problems = runner.verify(case) if (case / "manifest.json").exists() else []
    if problems:
        print("[!] evidence verification failed, refusing to analyse:", file=sys.stderr)
        for p in problems:
            print(f"    {p}", file=sys.stderr)
        return 3
    a = rules.analyze(case)
    fj, md = report.write(case, a)
    c = Counter(f.severity for f in a.findings)
    print(f"[*] {len(a.findings)} findings: {c.get('high', 0)} high, {c.get('medium', 0)} medium, "
          f"{c.get('low', 0)} low, {c.get('info', 0)} info")
    for f in a.findings:
        if f.severity in ("high", "medium"):
            print(f"    [{f.severity.upper():6s}] {f.rule:10s} {f.title}")
    if a.missing:
        print(f"[!] no usable output from: {', '.join(a.missing)}")
    print(f"[*] report: {md}\n[*] json:   {fj}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="voltriage", description="Volatility 3 memory triage")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def run_args(s):
        s.add_argument("image", type=Path, help="memory image (.raw, .mem, .vmem, ...)")
        s.add_argument("-o", "--out", type=Path, required=True, help="new case directory")
        s.add_argument("--vol", default="vol", help="Volatility 3 executable or path to vol.py")
        s.add_argument("--case-id")
        s.add_argument("--examiner")
        s.add_argument("--timeout", type=int, default=3600, help="seconds per plugin")
        s.add_argument("--no-post-hash", action="store_true", help="skip re-hashing the image afterwards")
        s.add_argument("--vol-arg", action="append", default=[],
                       help="extra argument passed to vol before the plugin (repeatable), "
                            "e.g. --vol-arg=--offline --vol-arg=-s --vol-arg=./symbols")

    s = sub.add_parser("triage", help="run the plugins, then analyse (run + analyze)")
    run_args(s)
    s = sub.add_parser("run", help="run the plugins and preserve raw output only")
    run_args(s)
    s = sub.add_parser("analyze", help="apply rules to a case directory and write the report")
    s.add_argument("case", type=Path)
    s = sub.add_parser("verify", help="check preserved files against the manifest hashes")
    s.add_argument("case", type=Path)

    a = ap.parse_args(argv)
    try:
        if a.cmd in ("triage", "run"):
            m = runner.run(a.image, a.out, vol=a.vol, case_id=a.case_id, examiner=a.examiner,
                           extra_args=a.vol_arg, timeout=a.timeout, hash_after=not a.no_post_hash)
            failed = [p["key"] for p in m.plugins if not p["parsed_ok"] or p["error"]]
            if failed:
                print(f"[!] plugins without usable output: {', '.join(failed)} "
                      f"(see {a.out}/raw/*.stderr.txt)")
            if a.cmd == "triage":
                return _analyze(a.out)
            return 0
        if a.cmd == "analyze":
            return _analyze(a.case)
        if a.cmd == "verify":
            problems = runner.verify(a.case)
            if problems:
                for p in problems:
                    print(f"FAIL {p}")
                return 1
            print("OK: all preserved files match the manifest")
            return 0
    except runner.RunError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0
