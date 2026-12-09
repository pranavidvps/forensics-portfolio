"""Collect evidence: run Volatility 3 plugins and preserve their raw output.

Every run produces a case directory::

    CASE/
      manifest.json         who/what/when, image hashes before+after, one record per plugin
      manifest.json.sha256  hash of the manifest itself
      raw/<plugin>.json     exact stdout of `vol -r json ... <plugin>` (read-only)
      raw/<plugin>.stderr.txt

Nothing in raw/ is ever rewritten: analysis reads it and writes to analysis/.
`voltriage verify CASE` re-hashes raw/ against the manifest.
"""

from __future__ import annotations

import datetime as dt
import getpass
import hashlib
import json
import platform
import shutil
import socket
import stat
import subprocess
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from . import __version__

# The five plugins. Each entry lists candidate names, newest first, because
# Volatility 3 renamed some plugins (2.2x moved malfind under windows.malware).
PLUGINS: dict[str, list[str]] = {
    "pslist": ["windows.pslist.PsList"],
    "psscan": ["windows.psscan.PsScan"],
    "cmdline": ["windows.cmdline.CmdLine"],
    "netscan": ["windows.netscan.NetScan"],
    "malfind": ["windows.malware.malfind.Malfind", "windows.malfind.Malfind"],
}


class RunError(Exception):
    pass


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def hash_file(path: Path, chunk: int = 4 * 1024 * 1024) -> dict[str, str]:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(chunk):
            md5.update(block)
            sha1.update(block)
            sha256.update(block)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def sha256_file(path: Path) -> str:
    return hash_file(path)["sha256"]


@dataclass
class PluginRecord:
    key: str
    plugin: str
    command: list[str]
    started_utc: str
    finished_utc: str
    seconds: float
    exit_code: int | None
    stdout_file: str
    stdout_sha256: str
    stderr_file: str
    stderr_sha256: str
    parsed_ok: bool
    rows: int | None
    error: str | None = None


@dataclass
class Manifest:
    tool: str
    tool_version: str
    case_id: str
    examiner: str
    host: str
    python: str
    volatility: str
    image_path: str
    image_size: int
    image_hashes_before: dict
    image_hashes_after: dict | None
    image_unchanged: bool | None
    started_utc: str
    finished_utc: str = ""
    plugins: list = field(default_factory=list)


def _vol_cmd(vol: str) -> list[str]:
    """`vol` may be an executable or a path to a .py script (e.g. a checkout's vol.py)."""
    if vol.endswith(".py"):
        return [sys.executable, vol]
    found = shutil.which(vol)
    if not found:
        raise RunError(f"Volatility executable {vol!r} not found on PATH (pip install volatility3)")
    return [found]


def volatility_info(vol: str) -> tuple[str, str]:
    """Return (version line, help text) from `vol -h`."""
    p = subprocess.run(_vol_cmd(vol) + ["-h"], capture_output=True, text=True, timeout=300)
    text = p.stdout + p.stderr
    version = next((ln.strip() for ln in text.splitlines() if "Volatility 3" in ln), "unknown")
    return version, text


def resolve_plugins(help_text: str) -> dict[str, str]:
    resolved = {}
    for key, candidates in PLUGINS.items():
        for name in candidates:
            if name in help_text:
                resolved[key] = name
                break
        else:
            resolved[key] = candidates[-1]  # let Volatility report the error
    return resolved


def count_rows(nodes) -> int:
    n = 0
    for node in nodes:
        n += 1 + count_rows(node.get("__children", []))
    return n


def _make_read_only(path: Path) -> None:
    path.chmod(stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)


def run(
    image: Path,
    out: Path,
    vol: str = "vol",
    case_id: str | None = None,
    examiner: str | None = None,
    extra_args: list[str] | None = None,
    timeout: int = 3600,
    hash_after: bool = True,
    log=print,
) -> Manifest:
    image = Path(image).resolve()
    out = Path(out).resolve()
    if not image.is_file():
        raise RunError(f"memory image not found: {image}")
    if out.exists() and any(out.iterdir()):
        raise RunError(f"{out} already exists and is not empty; refusing to overwrite evidence")
    raw = out / "raw"
    raw.mkdir(parents=True, exist_ok=True)

    version, help_text = volatility_info(vol)
    resolved = resolve_plugins(help_text)

    log(f"[*] hashing image {image.name} ({image.stat().st_size:,} bytes)")
    before = hash_file(image)
    log(f"    sha256 {before['sha256']}")

    m = Manifest(
        tool="voltriage",
        tool_version=__version__,
        case_id=case_id or image.stem,
        examiner=examiner or getpass.getuser(),
        host=socket.gethostname(),
        python=platform.python_version(),
        volatility=version,
        image_path=str(image),
        image_size=image.stat().st_size,
        image_hashes_before=before,
        image_hashes_after=None,
        image_unchanged=None,
        started_utc=utcnow(),
    )

    base = _vol_cmd(vol)
    for key, plugin in resolved.items():
        cmd = base + ["-q", "-r", "json", "-f", str(image)] + list(extra_args or []) + [plugin]
        stdout_p, stderr_p = raw / f"{key}.json", raw / f"{key}.stderr.txt"
        log(f"[*] {plugin}")
        started, t0 = utcnow(), time.monotonic()
        error = None
        try:
            with open(stdout_p, "wb") as so, open(stderr_p, "wb") as se:
                proc = subprocess.run(cmd, stdout=so, stderr=se, timeout=timeout)
            code = proc.returncode
        except subprocess.TimeoutExpired:
            code, error = None, f"timed out after {timeout}s"
        secs = round(time.monotonic() - t0, 2)

        parsed_ok, rows = False, None
        if code not in (0, None) and not error:
            # Surface Volatility's own reason (last line of stderr)
            reason = [ln for ln in stderr_p.read_text(errors="replace").splitlines() if ln.strip()]
            error = f"exit code {code}" + (f": {reason[-1].strip()[:200]}" if reason else "")
        try:
            data = json.loads(stdout_p.read_bytes() or b"null")
            if isinstance(data, list):
                parsed_ok, rows = True, count_rows(data)
        except json.JSONDecodeError as e:
            error = error or f"stdout is not JSON ({e.msg})"
        if not parsed_ok and not error:
            error = "no JSON list in output"

        rec = PluginRecord(
            key=key, plugin=plugin, command=cmd, started_utc=started, finished_utc=utcnow(),
            seconds=secs, exit_code=code,
            stdout_file=str(stdout_p.relative_to(out)), stdout_sha256=sha256_file(stdout_p),
            stderr_file=str(stderr_p.relative_to(out)), stderr_sha256=sha256_file(stderr_p),
            parsed_ok=parsed_ok, rows=rows, error=error,
        )
        for p in (stdout_p, stderr_p):
            _make_read_only(p)
        m.plugins.append(asdict(rec))
        log(f"    {'ok' if parsed_ok and not error else 'FAILED: ' + str(error)}"
            f" ({rows if rows is not None else '-'} rows, {secs}s)")

    if hash_after:
        log("[*] re-hashing image")
        after = hash_file(image)
        m.image_hashes_after = after
        m.image_unchanged = after == before
        if not m.image_unchanged:
            log("[!] IMAGE HASH CHANGED DURING ACQUISITION RUN")
    m.finished_utc = utcnow()
    write_manifest(out, m)
    return m


def write_manifest(out: Path, m: Manifest) -> None:
    mp = out / "manifest.json"
    mp.write_text(json.dumps(asdict(m), indent=2) + "\n")
    digest = sha256_file(mp)
    (out / "manifest.json.sha256").write_text(f"{digest}  manifest.json\n")
    _make_read_only(mp)
    _make_read_only(out / "manifest.json.sha256")


def verify(case: Path) -> list[str]:
    """Return a list of problems; empty means every preserved file matches."""
    case = Path(case)
    problems = []
    mp = case / "manifest.json"
    if not mp.exists():
        return ["manifest.json missing"]
    side = case / "manifest.json.sha256"
    if side.exists():
        expected = side.read_text().split()[0]
        if sha256_file(mp) != expected:
            problems.append("manifest.json does not match manifest.json.sha256")
    else:
        problems.append("manifest.json.sha256 missing")
    m = json.loads(mp.read_text())
    for rec in m["plugins"]:
        for f, h in ((rec["stdout_file"], rec["stdout_sha256"]), (rec["stderr_file"], rec["stderr_sha256"])):
            p = case / f
            if not p.exists():
                problems.append(f"{f} missing")
            elif sha256_file(p) != h:
                problems.append(f"{f} hash mismatch")
    return problems

