"""Command-line interface: python -m stego {embed,extract,detect,capacity} ..."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import chisquare, lsb


def _cmd_capacity(a) -> int:
    c = lsb.load_carrier(a.image)
    print(f"{a.image}: {c.capacity_bytes} bytes ({c.capacity_bits} colour samples)")
    return 0


def _cmd_embed(a) -> int:
    c = lsb.load_carrier(a.cover)
    payload = Path(a.payload).read_bytes()
    out = lsb.embed(c, payload, order=a.order, method=a.method, password=a.password)
    lsb.save_carrier(out, a.output)
    used = (len(payload) + lsb.HEADER_LEN) * 8 / c.capacity_bits
    print(f"embedded {len(payload)} bytes into {a.output} ({used:.1%} of capacity, {a.order}/{a.method})")
    return 0


def _cmd_extract(a) -> int:
    c = lsb.load_carrier(a.image)
    data = lsb.extract(c, order=a.order, password=a.password)
    Path(a.output).write_bytes(data)
    print(f"extracted {len(data)} bytes to {a.output}")
    return 0


def _cmd_detect(a) -> int:
    rows = []
    for img in a.images:
        try:
            c = lsb.load_carrier(img)
        except lsb.StegoError as e:
            print(f"{img}: skipped ({e})", file=sys.stderr)
            continue
        r = chisquare.detect(c.samples, window=a.window, q_threshold=a.threshold)
        row = {"image": str(img), **r.as_dict()}
        rows.append(row)
        if a.plot:
            _plot(r, img, Path(a.plot) / (Path(img).stem + "_chisq.png"))
        if not a.json:
            q = row["estimated_payload_share"]
            qs = "n/a" if q is None else f"{q:.2f}"
            seq = " (sequential)" if row["likely_sequential"] else ""
            print(
                f"{img}: {r.verdict}{seq}  est_payload={qs}  "
                f"[classic: {r.classic.verdict}, p_full={r.classic.p_full:.3f}]"
            )
    if a.json:
        print(json.dumps(rows, indent=2))
    return 0


def _plot(r, title, out: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    out.parent.mkdir(parents=True, exist_ok=True)
    fig, ax = plt.subplots(figsize=(7, 3.2))
    ax.plot(r.fractions * 100, r.p_curve, lw=1.6)
    ax.axhline(0.95, ls="--", lw=1, color="grey")
    ax.set_xlabel("share of image scanned from the start (%)")
    ax.set_ylabel("classic chi-square p")
    ax.set_ylim(-0.02, 1.02)
    ax.set_title(f"{Path(str(title)).name}: {r.verdict}")
    fig.tight_layout()
    fig.savefig(out, dpi=130)
    plt.close(fig)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="stego", description="LSB steganography and chi-square detection")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("capacity", help="show how many payload bytes an image can hold")
    s.add_argument("image")
    s.set_defaults(func=_cmd_capacity)

    def order_args(sp):
        sp.add_argument("--order", choices=lsb.ORDERS, default="sequential")
        sp.add_argument("--password", help="seeds the random order")

    s = sub.add_parser("embed", help="hide a file in an image")
    s.add_argument("cover")
    s.add_argument("payload")
    s.add_argument("-o", "--output", required=True)
    s.add_argument("--method", choices=lsb.METHODS, default="replace")
    order_args(s)
    s.set_defaults(func=_cmd_embed)

    s = sub.add_parser("extract", help="recover a hidden file")
    s.add_argument("image")
    s.add_argument("-o", "--output", required=True)
    order_args(s)
    s.set_defaults(func=_cmd_extract)

    s = sub.add_parser("detect", help="chi-square tests for LSB replacement")
    s.add_argument("images", nargs="+")
    s.add_argument("--window", type=float, default=0.05, help="leading share of samples used for the verdict")
    s.add_argument("--threshold", type=float, default=chisquare.DEFAULT_Q_THRESHOLD,
                   help="estimated payload share above which an image is flagged")
    s.add_argument("--plot", metavar="DIR", help="write p-curve plots to DIR")
    s.add_argument("--json", action="store_true")
    s.set_defaults(func=_cmd_detect)
    return p


def main(argv=None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.func(a)
    except lsb.StegoError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
