"""Stand-in for the `vol` executable in tests.

`-h` prints a version line and plugin names, like Volatility 3. Otherwise it
prints the fixture JSON for the requested plugin from $FAKE_VOL_DIR.
$FAKE_VOL_FAIL names a plugin key that should fail the way vol does on a bad
image (message on stdout, exit code 1).
"""

import os
import sys
from pathlib import Path

NAMES = {
    "windows.pslist.PsList": "pslist",
    "windows.psscan.PsScan": "psscan",
    "windows.cmdline.CmdLine": "cmdline",
    "windows.netscan.NetScan": "netscan",
    "windows.malware.malfind.Malfind": "malfind",
    "windows.malfind.Malfind": "malfind",
}

args = sys.argv[1:]
if "-h" in args:
    print("Volatility 3 Framework 2.28.2 (fake)")
    print("\n".join(f"    {n}" for n in NAMES))
    sys.exit(0)
key = NAMES.get(args[-1])
if key is None:
    print(f"unknown plugin {args[-1]}")
    sys.exit(2)
if key == os.environ.get("FAKE_VOL_FAIL"):
    print("Unsatisfied requirement plugins.NetScan.kernel.layer_name:")
    print("Unable to validate the plugin requirements", file=sys.stderr)
    sys.exit(1)
sys.stdout.write((Path(os.environ["FAKE_VOL_DIR"]) / f"{key}.json").read_text())
