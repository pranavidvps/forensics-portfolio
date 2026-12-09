# voltriage: Volatility 3 memory triage

Runs five Volatility 3 plugins against a Windows memory image, preserves their
raw output as hashed, read-only evidence, and flags injected code, abnormal
parent processes, hidden processes, suspicious command lines and external
connections.

```
python -m voltriage triage memdump.raw -o cases/lab1 --case-id MemLabs-Lab1 --examiner "your name"
```

## Status: read this first

| what | state |
|---|---|
| evidence collection (`run`) | tested end to end against real Volatility 3 2.28.2 (failure path) and a stub `vol` (success path) |
| rules and report (`analyze`) | tested on **synthetic** Volatility-format fixtures: a clean Windows 7 layout and a planted-compromise layout (48 tests) |
| MemLabs images | **not yet run.** They are multi-GB downloads that were not reachable from the build environment. See [Running on MemLabs](#running-on-memlabs) |

Until the MemLabs table below is filled with real output, no claim about
MemLabs results is backed by this repo.

## What it does

### 1. Collect and preserve (`run`)

| plugin | why |
|---|---|
| `windows.pslist` | active process list (walks the EPROCESS linked list) |
| `windows.psscan` | pool-scans for process structures: finds exited and unlinked processes |
| `windows.cmdline` | command line and on-disk path of each process |
| `windows.netscan` | TCP/UDP endpoints and their owning process |
| `windows.malware.malfind` | executable private memory regions (injected code); falls back to `windows.malfind` on older Volatility |

For each plugin the exact `vol -r json` stdout goes to `raw/<plugin>.json` and
stderr to `raw/<plugin>.stderr.txt`. Both files are hashed and made read-only.
`manifest.json` records:

* the image's MD5/SHA-1/SHA-256, taken **before and after** the run, and whether they match
* the examiner, host, Python and Volatility versions, and UTC timestamps
* for each plugin: the exact command, exit code, duration, row count, output hashes and Volatility's own error message if it failed

The manifest is itself hashed (`manifest.json.sha256`). A failed plugin is
recorded and the run continues. A case directory is never overwritten.

### 2. Verify (`verify`)

Re-hashes every preserved file against the manifest. `analyze` runs this first
and **refuses to analyse tampered evidence** (exit code 3).

### 3. Analyse (`analyze`)

| rule | flags | source |
|---|---|---|
| parent | known Windows processes with the wrong parent, e.g. `lsass.exe` not under `wininit.exe`, `svchost.exe` not under `services.exe` (SANS *Hunt Evil*). Handles parents that have exited and PID reuse (a "parent" created after its child is ignored) | pslist |
| instances | more than one `lsass` / `services` / `wininit` / `lsm` | pslist |
| masquerade | names 1-2 edits from a system process (`scvhost.exe`, `lsasss.exe`) | pslist/psscan |
| path | system binaries outside `System32`/`SysWOW64` | cmdline |
| lineage | `cmd`/`powershell`/`mshta`/`rundll32`... spawned by Office, a PDF reader or a browser | pslist |
| cmdline | encoded PowerShell, download cradles, certutil/bitsadmin/regsvr32/mshta abuse | cmdline |
| hidden | in psscan but not pslist **and** no exit time (possible DKOM unlinking); exited ones are info only | pslist + psscan |
| injection | malfind hits; **high** if the region starts with an `MZ` header, **low** if a JIT-heavy process (browser, .NET, Java) with no MZ | malfind |
| network | connections to globally routable addresses (excludes RFC 1918, loopback, link-local, CGNAT, IPv4-mapped private); **high** if the owner should not talk to the internet (notepad, lsass, rundll32...) | netscan |

Output: `analysis/report.md` (evidence table, plugin status, findings with the
raw file each came from, a process tree with flags, and limitations) and
`analysis/findings.json`. Processes flagged by two or more rule families are
listed first as "start here".

Example: [docs/sample_report_synthetic.md](docs/sample_report_synthetic.md)
(**synthetic fixtures, not a real image**).

## Install and test

```bash
pip install -r requirements.txt
python -m pytest -q
```

On the first real run, Volatility downloads Windows symbol files (PDBs) from
Microsoft's symbol server, so it needs internet access. For offline work,
pre-download them and pass `--vol-arg=--offline --vol-arg=-s --vol-arg=/path/to/symbols`.

## Running on MemLabs

MemLabs (https://github.com/stuxnet999/MemLabs) provides Windows memory-dump
CTF labs. Most are Windows 7 SP1 x64, which Volatility 3 supports.

1. Download a lab (e.g. Lab 1), extract it, and record the archive's hash.
2. Run `python -m voltriage triage MemoryDump_Lab1.raw -o cases/lab1 --case-id MemLabs-Lab1`.
3. Commit the whole `cases/lab1/` directory (manifest, `raw/` JSON, `analysis/`), so anyone
   can re-run `verify` and `analyze`. Don't commit the image itself (it's in `.gitignore`).
4. Fill in this table **from the report**, and note what you confirmed by hand
   versus what the tool only suggested:

| lab | image SHA-256 | plugins ok | high | medium | confirmed by manual review | false positives found |
|---|---|---|---|---|---|---|
| Lab 1 | | | | | | |
| Lab 2 | | | | | | |
| Lab 3 | | | | | | |

The false-positive column matters. These rules were tuned against synthetic
data, so real images will show where they are too noisy.

## Limitations

* Triage, not attribution: every finding is a lead to confirm (dump the region,
  hash the binary, check DLLs and handles).
* Windows only; parent rules assume a stock Windows 7-11 layout. EDR/AV and some
  software break them legitimately.
* `ImageFileName` is truncated to 14 characters by Windows; rules account for it.
* netscan shows sockets still in memory, including closed ones.

## Layout

```
voltriage/runner.py   run plugins, hash, manifest, verify
voltriage/rules.py    rule families
voltriage/report.py   report.md / findings.json
voltriage/cli.py      triage | run | analyze | verify
tests/                pytest suite, stub vol, synthetic fixtures + generator
```
