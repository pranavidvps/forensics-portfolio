"""Write analysis/findings.json and analysis/report.md for a case directory."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from . import __version__
from .rules import SEVERITY_ORDER, Analysis, parent_of
from .runner import sha256_file, utcnow

ICON = {"high": "HIGH", "medium": "MED", "low": "LOW", "info": "info"}


def _md_escape(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def process_tree(a: Analysis, flagged: dict[int, str]) -> list[str]:
    live = [p for p in a.processes if "pslist" in p.sources]
    children: dict[int | None, list] = {}
    for p in live:
        par = parent_of(p, a.by_pid)
        children.setdefault(par.pid if par and "pslist" in par.sources else None, []).append(p)
    lines = []

    def walk(pid, depth):
        for p in sorted(children.get(pid, []), key=lambda x: (x.create or "", x.pid)):
            mark = f"   <-- {flagged[p.pid]}" if p.pid in flagged else ""
            ended = f" (exited {p.exit})" if p.exit else ""
            lines.append(f"{'  ' * depth}{p.name} [{p.pid}]{ended}{mark}")
            if depth < 30:
                walk(p.pid, depth + 1)

    walk(None, 0)
    return lines


def write(case: Path, a: Analysis) -> tuple[Path, Path]:
    case = Path(case)
    out = case / "analysis"
    out.mkdir(exist_ok=True)
    manifest = json.loads((case / "manifest.json").read_text()) if (case / "manifest.json").exists() else {}

    fj = out / "findings.json"
    fj.write_text(json.dumps({
        "generated_utc": utcnow(),
        "voltriage_version": __version__,
        "case_id": manifest.get("case_id"),
        "image_sha256": (manifest.get("image_hashes_before") or {}).get("sha256"),
        "raw_sha256": {r["key"]: r["stdout_sha256"] for r in manifest.get("plugins", [])},
        "missing_plugin_output": a.missing,
        "counts": dict(Counter(f.severity for f in a.findings)),
        "findings": [f.as_dict() for f in a.findings],
    }, indent=2, default=str) + "\n")

    worst: dict[int, str] = {}
    for f in a.findings:
        if f.pid is not None and f.severity != "info":
            if f.pid not in worst or SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[worst[f.pid].split()[0].lower()]:
                worst[f.pid] = f"{f.severity.upper()} {f.rule}"

    L = [f"# Memory triage report: {manifest.get('case_id', case.name)}", ""]
    if manifest:
        hb = manifest.get("image_hashes_before") or {}
        L += [
            "## Evidence",
            "",
            "| | |",
            "|---|---|",
            f"| image | `{_md_escape(manifest.get('image_path'))}` ({manifest.get('image_size', 0):,} bytes) |",
            f"| MD5 | `{hb.get('md5')}` |",
            f"| SHA-1 | `{hb.get('sha1')}` |",
            f"| SHA-256 | `{hb.get('sha256')}` |",
            f"| unchanged after run | {manifest.get('image_unchanged')} |",
            f"| examiner / host | {_md_escape(manifest.get('examiner'))} / {_md_escape(manifest.get('host'))} |",
            f"| tool | voltriage {manifest.get('tool_version')}, {manifest.get('volatility')} |",
            f"| run (UTC) | {manifest.get('started_utc')} to {manifest.get('finished_utc')} |",
            "",
            "| plugin | status | rows | seconds | raw output SHA-256 |",
            "|---|---|---|---|---|",
        ]
        for r in manifest.get("plugins", []):
            status = "ok" if r["parsed_ok"] and not r["error"] else f"FAILED: {_md_escape(r['error'])}"
            L.append(f"| `{r['plugin']}` | {status} | {r['rows'] if r['rows'] is not None else '-'} "
                     f"| {r['seconds']} | `{r['stdout_sha256'][:16]}...` |")
        L.append("")
    if a.missing:
        L += [f"**Missing or unreadable plugin output: {', '.join(a.missing)}.** Rules that depend on "
              "it did not run; absence of findings there means nothing.", ""]

    c = Counter(f.severity for f in a.findings)
    L += ["## Summary", "",
          f"{c.get('high', 0)} high, {c.get('medium', 0)} medium, {c.get('low', 0)} low, "
          f"{c.get('info', 0)} info.", ""]
    poi = a.pids_of_interest()
    if poi:
        L += ["Processes flagged by two or more rule families (start here):", ""]
        for pid, rules in poi:
            p = a.by_pid.get(pid)
            L.append(f"* **{p.name if p else '?'} [{pid}]**: {', '.join(sorted(rules))}")
        L.append("")

    L += ["## Findings", "", "| sev | rule | PID | process | finding | source |", "|---|---|---|---|---|---|"]
    for f in a.findings:
        L.append(f"| {ICON[f.severity]} | {f.rule} | {f.pid if f.pid is not None else ''} | "
                 f"{_md_escape(f.process or '')} | {_md_escape(f.title)}. {_md_escape(f.detail)} | "
                 f"raw/{f.source}.json |")
    if not a.findings:
        L.append("| | | | | no findings | |")
    L.append("")

    tree = process_tree(a, worst)
    if tree:
        L += ["## Process tree (pslist)", "", "```", *tree, "```", ""]

    L += [
        "## Limitations",
        "",
        "* These are triage leads, not conclusions. Each needs manual confirmation "
        "(e.g. dump the region with `windows.malware.malfind --dump`, check the binary hash, "
        "review handles and DLLs).",
        "* Parent rules follow a stock Windows 7-11 layout; EDR/AV products and some "
        "software legitimately break them.",
        "* malfind flags any executable private memory; JIT compilers (.NET, browsers, Java) "
        "produce benign hits.",
        "* netscan reports sockets still in memory, including closed ones; times are UTC.",
        "",
        f"_Generated {utcnow()} by voltriage {__version__}. Raw evidence: `raw/`; "
        "verify with `python -m voltriage verify <case>`._",
    ]
    md = out / "report.md"
    md.write_text("\n".join(L) + "\n")
    (out / "analysis.sha256").write_text(
        f"{sha256_file(fj)}  findings.json\n{sha256_file(md)}  report.md\n")
    return fj, md
