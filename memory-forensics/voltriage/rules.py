"""Triage rules over preserved Volatility 3 JSON output.

Rule families
-------------
parent      known Windows processes with the wrong parent (SANS "Hunt Evil")
instances   singleton system processes running more than once
masquerade  names one or two edits away from a system process (scvhost.exe)
path        system binaries running from outside System32 (needs cmdline)
lineage     shells / script hosts spawned by Office, PDF readers or browsers
cmdline     encoded PowerShell, download cradles, LOLBin proxy execution
hidden      in psscan but not pslist, with no exit time (unlinked / DKOM)
injection   malfind hits: executable private memory, worse with an MZ header
network     connections to global (non-private) addresses

Every finding carries the evidence row it came from, so a reviewer can trace
it back to raw/<plugin>.json.
"""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------


def flatten(nodes):
    for node in nodes or []:
        children = node.get("__children", [])
        yield {k: v for k, v in node.items() if k != "__children"}
        yield from flatten(children)


def load_plugin(case: Path, key: str) -> list[dict] | None:
    p = Path(case) / "raw" / f"{key}.json"
    if not p.exists():
        return None
    try:
        data = json.loads(p.read_bytes() or b"null")
    except json.JSONDecodeError:
        return None
    return list(flatten(data)) if isinstance(data, list) else None


@dataclass
class Proc:
    pid: int
    ppid: int
    name: str
    create: str | None
    exit: str | None
    offset: int | None
    sources: set = field(default_factory=set)

    @property
    def lname(self) -> str:
        return (self.name or "").lower()

    @property
    def running(self) -> bool:
        return self.exit is None


def _offset(row):
    for k, v in row.items():
        if k.startswith("Offset"):
            return v
    return None


def build_processes(pslist, psscan) -> tuple[dict[int, Proc], list[Proc]]:
    """Merge pslist and psscan by (PID, CreateTime); pslist wins on conflicts."""
    procs: dict[tuple, Proc] = {}
    for source, rows in (("pslist", pslist or []), ("psscan", psscan or [])):
        for r in rows:
            key = (r.get("PID"), r.get("CreateTime"))
            if key not in procs:
                procs[key] = Proc(r.get("PID"), r.get("PPID"), r.get("ImageFileName") or "",
                                  r.get("CreateTime"), r.get("ExitTime"), _offset(r))
            procs[key].sources.add(source)
    # Index by PID, preferring the live (pslist) entry when PIDs repeat.
    by_pid: dict[int, Proc] = {}
    for p in sorted(procs.values(), key=lambda p: ("pslist" not in p.sources, p.exit is not None)):
        by_pid.setdefault(p.pid, p)
    return by_pid, list(procs.values())


# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------


@dataclass
class Finding:
    rule: str
    severity: str
    pid: int | None
    process: str | None
    title: str
    detail: str
    evidence: dict
    source: str  # which raw/<plugin>.json the evidence row came from

    def as_dict(self):
        return asdict(self)


ORPHAN = "<no running parent>"

# child -> set of acceptable parent names; ORPHAN means "parent has exited",
# which is normal for processes started by a short-lived smss/userinit.
EXPECTED_PARENTS: dict[str, set[str]] = {
    "smss.exe": {"system"},
    "csrss.exe": {ORPHAN, "smss.exe"},
    "wininit.exe": {ORPHAN, "smss.exe"},
    "winlogon.exe": {ORPHAN, "smss.exe"},
    "services.exe": {"wininit.exe"},
    "lsass.exe": {"wininit.exe"},
    "lsm.exe": {"wininit.exe"},
    "lsaiso.exe": {"wininit.exe"},
    "svchost.exe": {"services.exe"},
    "spoolsv.exe": {"services.exe"},
    "searchindexer.": {"services.exe"},  # ImageFileName is truncated to 14 chars + NUL
    "taskhost.exe": {"services.exe"},
    "taskhostw.exe": {"svchost.exe"},
    "runtimebroker.": {"svchost.exe"},
    "userinit.exe": {"winlogon.exe"},
    "explorer.exe": {ORPHAN, "userinit.exe"},
}
SINGLETONS = {"wininit.exe", "services.exe", "lsass.exe", "lsm.exe", "lsaiso.exe"}
SYSTEM_NAMES = sorted({"svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "smss.exe",
                       "wininit.exe", "winlogon.exe", "explorer.exe", "spoolsv.exe", "lsm.exe",
                       "taskhost.exe", "conhost.exe", "dllhost.exe", "rundll32.exe", "userinit.exe"})
# Legitimate names that happen to be close to a system name.
NOT_MASQUERADE = {"iexplore.exe", "explorer.exe", "dllhost.exe", "conhost.exe", "lsm.exe",
                  "lsass.exe", "csrss.exe", "smss.exe"}
SYSTEM32_BINARIES = {"svchost.exe", "lsass.exe", "services.exe", "csrss.exe", "smss.exe",
                     "wininit.exe", "winlogon.exe", "spoolsv.exe", "lsm.exe", "taskhost.exe",
                     "conhost.exe", "dllhost.exe", "userinit.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
          "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe"}
RISKY_PARENTS = {"winword.exe": "Word", "excel.exe": "Excel", "powerpnt.exe": "PowerPoint",
                 "outlook.exe": "Outlook", "acrord32.exe": "Acrobat Reader",
                 "acrobat.exe": "Acrobat", "iexplore.exe": "Internet Explorer",
                 "chrome.exe": "Chrome", "firefox.exe": "Firefox", "msedge.exe": "Edge",
                 "w3wp.exe": "IIS worker", "sqlservr.exe": "SQL Server"}
CMDLINE_PATTERNS = [
    (r"-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", "high", "encoded PowerShell command"),
    (r"(iex|invoke-expression)\b", "medium", "PowerShell Invoke-Expression"),
    (r"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient", "high", "download cradle"),
    (r"frombase64string", "medium", "base64 decoding in command line"),
    (r"-w(indowstyle)?\s+hidden", "medium", "hidden window"),
    (r"-nop\b|-noprofile", "low", "PowerShell -NoProfile"),
    (r"certutil(\.exe)?\s+.*-urlcache", "high", "certutil download"),
    (r"bitsadmin(\.exe)?\s+.*/transfer", "high", "bitsadmin download"),
    (r"regsvr32(\.exe)?\s+.*/i:https?://", "high", "regsvr32 remote scriptlet (Squiblydoo)"),
    (r"mshta(\.exe)?\s+.*(https?://|javascript:|vbscript:)", "high", "mshta remote/inline script"),
    (r"rundll32(\.exe)?\s+.*javascript:", "high", "rundll32 javascript"),
    (r"\\(appdata|temp|users\\public|programdata)\\[^\\]+\.(exe|dll|scr)", "low",
     "binary running from a user-writable folder"),
]
NO_NETWORK_EXPECTED = {"notepad.exe", "calc.exe", "mspaint.exe", "rundll32.exe", "regsvr32.exe",
                       "cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe",
                       "lsass.exe", "winlogon.exe", "csrss.exe", "smss.exe", "wininit.exe"}
# Processes where executable private memory is often legitimate (JIT compilers).
JIT_NOISY = {"chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe", "java.exe", "javaw.exe",
             "msmpeng.exe", "powershell.exe", "devenv.exe", "node.exe", "teams.exe",
             "searchindexer.", "slack.exe", "code.exe", "acrord32.exe"}
ACTIVE_STATES = {"ESTABLISHED", "SYN_SENT", "SYN_RCVD", "CLOSE_WAIT", "FIN_WAIT1", "FIN_WAIT2",
                 "LAST_ACK", "CLOSING"}


def _key(name: str) -> str:
    """Match ImageFileName, which Windows truncates to 14 characters."""
    n = (name or "").lower()
    for full in EXPECTED_PARENTS:
        if n == full or (len(n) >= 14 and full.startswith(n[:14])):
            return full
    return n


def damerau(a: str, b: str) -> int:
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def parent_of(p: Proc, by_pid: dict[int, Proc]) -> Proc | None:
    """The real parent, or None if it has exited (and the PID was not reused earlier)."""
    par = by_pid.get(p.ppid)
    if par is None or par.pid == p.pid:
        return None
    # PID reuse: a "parent" created after the child cannot be its parent.
    if par.create and p.create and par.create > p.create:
        return None
    return par


def _cmdline_index(cmdline) -> dict[int, str]:
    out = {}
    for r in cmdline or []:
        args = r.get("Args")
        if isinstance(args, str) and args and "Required memory at" not in args:
            out[r.get("PID")] = args
    return out


def _proc_ev(p: Proc) -> dict:
    return {"PID": p.pid, "PPID": p.ppid, "ImageFileName": p.name, "CreateTime": p.create,
            "ExitTime": p.exit, "Offset": p.offset, "seen_in": sorted(p.sources)}


def rule_parents(by_pid, procs):
    out = []
    for p in procs:
        if not p.running or "pslist" not in p.sources:
            continue
        k = _key(p.name)
        if k not in EXPECTED_PARENTS:
            continue
        par = parent_of(p, by_pid)
        par_name = _key(par.name) if par else ORPHAN
        if par_name in EXPECTED_PARENTS[k]:
            continue
        expected = " or ".join(sorted(x if x != ORPHAN else "an exited parent" for x in EXPECTED_PARENTS[k]))
        sev = "high" if k in {"lsass.exe", "services.exe", "svchost.exe", "smss.exe",
                              "wininit.exe", "csrss.exe"} else "medium"
        out.append(Finding(
            "parent", sev, p.pid, p.name,
            f"{p.name} has unexpected parent {par.name if par else 'none'} (PPID {p.ppid})",
            f"Expected parent: {expected}.",
            {"process": _proc_ev(p), "parent": _proc_ev(par) if par else None}, "pslist"))
    return out


def rule_instances(by_pid, procs):
    out = []
    running = [p for p in procs if p.running and "pslist" in p.sources]
    for name in sorted(SINGLETONS):
        inst = [p for p in running if p.lname == name]
        if len(inst) > 1:
            out.append(Finding(
                "instances", "high", None, name,
                f"{len(inst)} running instances of {name}",
                "Only one instance is expected on a normal system.",
                {"instances": [_proc_ev(p) for p in inst]}, "pslist"))
    smss = [p for p in running if p.lname == "smss.exe"]
    if len(smss) > 1:
        out.append(Finding("instances", "medium", None, "smss.exe",
                           f"{len(smss)} running smss.exe",
                           "Session smss.exe copies normally exit after starting their session.",
                           {"instances": [_proc_ev(p) for p in smss]}, "pslist"))
    return out


def rule_masquerade(by_pid, procs):
    out = []
    seen = set()
    for p in procs:
        n = p.lname
        if not n or n in seen or _key(n) in EXPECTED_PARENTS or n in SYSTEM_NAMES \
                or n in NOT_MASQUERADE:
            continue
        for sysname in SYSTEM_NAMES:
            d = damerau(n, sysname)
            if 0 < d <= (1 if len(sysname) <= 8 else 2):
                seen.add(n)
                out.append(Finding(
                    "masquerade", "high", p.pid, p.name,
                    f"{p.name} looks like {sysname}",
                    f"Name is {d} edit(s) from a Windows system process name.",
                    {"process": _proc_ev(p)}, "pslist" if "pslist" in p.sources else "psscan"))
                break
    return out


def _norm_path(args: str) -> str:
    a = args.strip().strip('"').lower().replace("/", "\\")
    a = re.sub(r"^%systemroot%|^\\systemroot|^\\\?\?\\c:\\windows|^c:\\windows", r"<win>", a)
    return a


def rule_paths(by_pid, procs, cmd):
    out = []
    for p in procs:
        if p.lname not in SYSTEM32_BINARIES or p.pid not in cmd:
            continue
        args = cmd[p.pid]
        path = _norm_path(args)
        exe = path.split(".exe")[0] + ".exe" if ".exe" in path else path
        if "\\" not in exe:
            continue  # bare name, e.g. "csrss.exe" without a path: cannot judge
        if exe.startswith("<win>\\system32\\") or exe.startswith("<win>\\syswow64\\"):
            continue
        out.append(Finding(
            "path", "high", p.pid, p.name,
            f"{p.name} runs from an unexpected path",
            f"Expected under C:\\Windows\\System32. Command line: {args}",
            {"process": _proc_ev(p), "cmdline": args}, "cmdline"))
    return out


def rule_lineage(by_pid, procs):
    out = []
    for p in procs:
        if p.lname not in SHELLS:
            continue
        par = parent_of(p, by_pid)
        if par and par.lname in RISKY_PARENTS:
            out.append(Finding(
                "lineage", "high", p.pid, p.name,
                f"{p.name} spawned by {par.name}",
                f"{RISKY_PARENTS[par.lname]} launching a shell or script host is a common "
                "initial-access pattern (macro, exploit).",
                {"process": _proc_ev(p), "parent": _proc_ev(par)}, "pslist"))
    return out


def rule_cmdline(by_pid, procs, cmd):
    out = []
    names = {p.pid: p.name for p in procs}
    for pid, args in sorted(cmd.items()):
        hits = [(sev, label) for pat, sev, label in CMDLINE_PATTERNS if re.search(pat, args, re.I)]
        if not hits:
            continue
        sev = min((s for s, _ in hits), key=SEVERITY_ORDER.get)
        out.append(Finding(
            "cmdline", sev, pid, names.get(pid),
            f"suspicious command line: {', '.join(lbl for _, lbl in hits)}",
            args, {"PID": pid, "Args": args}, "cmdline"))
    return out


def rule_hidden(by_pid, procs):
    out = []
    listed = {(p.pid, p.create) for p in procs if "pslist" in p.sources}
    for p in procs:
        if p.sources == {"psscan"} and (p.pid, p.create) not in listed:
            if p.running:
                out.append(Finding(
                    "hidden", "high", p.pid, p.name,
                    f"{p.name} found by psscan but not in the active process list",
                    "No exit time: possibly unlinked from the process list (DKOM). "
                    "Can also be a stale structure; check threads/handles and malfind.",
                    {"process": _proc_ev(p)}, "psscan"))
            else:
                out.append(Finding(
                    "hidden", "info", p.pid, p.name,
                    f"terminated process {p.name} recovered by psscan",
                    f"Exited {p.exit}. Normal, but shows what ran earlier.",
                    {"process": _proc_ev(p)}, "psscan"))
    return out


def rule_injection(malfind):
    out = []
    for r in malfind or []:
        name = (r.get("Process") or "").lower()
        hexdump = (r.get("Hexdump") or "").replace(" ", "").lower()
        notes = r.get("Notes") or ""
        mz = hexdump.startswith("4d5a") or "MZ" in notes
        sev = "high" if mz else "medium"
        why = "starts with an MZ (PE) header: likely an injected/reflectively loaded DLL" if mz \
            else "executable private memory that is not backed by a file"
        if not mz and name in JIT_NOISY:
            sev, why = "low", why + "; this process often has JIT-compiled code, so it may be benign"
        prot = r.get("Protection")
        out.append(Finding(
            "injection", sev, r.get("PID"), r.get("Process"),
            f"injected code candidate in {r.get('Process')} at {r.get('Start VPN'):#x}"
            if isinstance(r.get("Start VPN"), int) else f"injected code candidate in {r.get('Process')}",
            f"{prot}, {why}.",
            {k: r.get(k) for k in ("PID", "Process", "Start VPN", "End VPN", "Tag", "Protection",
                                   "PrivateMemory", "Notes")} | {"hexdump_head": hexdump[:64]},
            "malfind"))
    return out


def _is_external(addr) -> bool:
    if not isinstance(addr, str) or addr in ("*", "", "0.0.0.0", "::"):
        return False
    try:
        ip = ipaddress.ip_address(addr.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global


def rule_network(netscan):
    out = []
    for r in netscan or []:
        if not _is_external(r.get("ForeignAddr")):
            continue
        owner = (r.get("Owner") or "").lower()
        state = r.get("State") or ""
        active = state in ACTIVE_STATES or (r.get("Proto", "").upper().startswith("UDP"))
        sev = "medium" if active else "info"
        why = ""
        if owner in NO_NETWORK_EXPECTED:
            sev, why = "high", f" {r.get('Owner')} does not normally talk to the internet."
        out.append(Finding(
            "network", sev, r.get("PID"), r.get("Owner"),
            f"{r.get('Owner')} -> {r.get('ForeignAddr')}:{r.get('ForeignPort')} ({state or r.get('Proto')})",
            f"Connection to a global address.{why}",
            {k: r.get(k) for k in ("Proto", "LocalAddr", "LocalPort", "ForeignAddr", "ForeignPort",
                                   "State", "PID", "Owner", "Created")},
            "netscan"))
    return out


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------


@dataclass
class Analysis:
    findings: list[Finding]
    processes: list[Proc]
    by_pid: dict[int, Proc]
    missing: list[str]
    cmdlines: dict[int, str]
    connections: list[dict]

    def pids_of_interest(self):
        """PIDs flagged (medium or worse) by two or more rule families, most severe first."""
        rules: dict[int, set] = {}
        worst: dict[int, int] = {}
        for f in self.findings:
            if f.pid is None or f.severity in ("info", "low"):
                continue
            rules.setdefault(f.pid, set()).add(f.rule)
            worst[f.pid] = min(worst.get(f.pid, 9), SEVERITY_ORDER[f.severity])
        multi = [(pid, r) for pid, r in rules.items() if len(r) >= 2]
        return sorted(multi, key=lambda x: (worst[x[0]], -len(x[1]), x[0]))


def analyze(case: Path) -> Analysis:
    case = Path(case)
    data = {k: load_plugin(case, k) for k in ("pslist", "psscan", "cmdline", "netscan", "malfind")}
    missing = [k for k, v in data.items() if v is None]
    by_pid, procs = build_processes(data["pslist"], data["psscan"])
    cmd = _cmdline_index(data["cmdline"])
    findings = []
    findings += rule_parents(by_pid, procs)
    findings += rule_instances(by_pid, procs)
    findings += rule_masquerade(by_pid, procs)
    findings += rule_paths(by_pid, procs, cmd)
    findings += rule_lineage(by_pid, procs)
    findings += rule_cmdline(by_pid, procs, cmd)
    findings += rule_hidden(by_pid, procs)
    findings += rule_injection(data["malfind"])
    findings += rule_network(data["netscan"])
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule, f.pid or 0))
    return Analysis(findings, procs, by_pid, missing, cmd, data["netscan"] or [])
