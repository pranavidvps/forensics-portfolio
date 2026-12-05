"""Measure the classic and pair-calibrated chi-square detectors.

Corpus: natural photographs bundled with scikit-image, each also cut into
quadrants. The 15 base photos are split at random (fixed seed) into a
calibration half and a held-out test half; crops always stay with their
parent photo so nothing leaks between the halves.

* Calibration half: picks the whole-image payload threshold for the
  pair-calibrated detector as the smallest value with zero false positives.
* Test half: every number in results/summary.md comes from here.

Payloads are random bytes (a stand-in for encrypted data) at several shares
of capacity, under four schemes: {sequential, random} x {replace, match}.

Outputs (in ../results): detections.csv, summary.md, detection_rate.png,
example_curves.png.

Run:  python experiments/evaluate.py
"""

from __future__ import annotations

import csv
import math
import sys
from pathlib import Path

import numpy as np
from skimage import data

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from stego import chisquare, lsb  # noqa: E402

OUT = ROOT / "results"
NATURAL = [
    "astronaut", "camera", "coffee", "chelsea", "rocket", "immunohistochemistry",
    "hubble_deep_field", "retina", "moon", "coins", "grass", "gravel", "brick",
    "cell", "clock",
]
PAYLOADS = [0.01, 0.05, 0.10, 0.25, 0.50, 0.75, 1.00]
SCHEMES = [("sequential", "replace"), ("random", "replace"),
           ("sequential", "match"), ("random", "match")]
THRESHOLD_GRID = np.round(np.arange(0.05, 0.96, 0.05), 2)


def split():
    order = np.random.default_rng(7).permutation(len(NATURAL))
    calib = {NATURAL[i] for i in order[: len(NATURAL) // 2]}
    return calib, set(NATURAL) - calib


def corpus():
    for name in NATURAL:
        img = getattr(data, name)()
        if img.ndim == 3 and img.shape[2] == 4:
            img = img[..., :3]
        yield name, name, img
        h, w = img.shape[:2]
        if min(h, w) >= 400:
            quads = [(slice(0, h // 2), slice(0, w // 2)), (slice(0, h // 2), slice(w // 2, w)),
                     (slice(h // 2, h), slice(0, w // 2)), (slice(h // 2, h), slice(w // 2, w))]
            for i, (ys, xs) in enumerate(quads):
                yield name, f"{name}_q{i}", np.ascontiguousarray(img[ys, xs])


def nan_to_none(x):
    return None if x is None or (isinstance(x, float) and math.isnan(x)) else x


def row_for(base, name, split_name, order, method, payload, r):
    return dict(
        base=base, image=name, split=split_name, order=order, method=method, payload=payload,
        classic_verdict=r.classic.verdict, classic_p_first=r.classic.p_first_window,
        classic_p_full=r.classic.p_full, classic_est=r.classic.estimated_fraction,
        pair_informative=r.pair.informative, q_hat=nan_to_none(r.pair.q_hat),
        first_informative=r.pair_first_window.informative,
        q_first=nan_to_none(r.pair_first_window.q_hat),
    )


def calibrated_verdict(row, q_thr):
    seq_hit = row["first_informative"] and row["q_first"] is not None \
        and row["q_first"] >= chisquare.SEQ_WINDOW_THRESHOLD
    if (row["pair_informative"] and row["q_hat"] >= q_thr) or seq_hit:
        return "stego"
    return "clean" if row["pair_informative"] else "inconclusive"


def main() -> None:
    OUT.mkdir(exist_ok=True)
    calib, test = split()
    rng = np.random.default_rng(2026)
    rows, example = [], {}
    for base, name, arr in corpus():
        sp = "calibration" if base in calib else "test"
        cover = lsb.carrier_from_array(arr)
        r = chisquare.detect(cover.samples)
        rows.append(row_for(base, name, sp, "none", "none", 0.0, r))
        if name == "coffee":
            example["clean"] = r
        for order, method in SCHEMES:
            for frac in PAYLOADS:
                n_bytes = max(1, int(cover.capacity_bits * frac / 8) - lsb.HEADER_LEN)
                s = lsb.embed(cover, rng.bytes(n_bytes), order=order, method=method,
                              password="eval", rng_seed=int(rng.integers(1 << 31)))
                r = chisquare.detect(s.samples)
                rows.append(row_for(base, name, sp, order, method, frac, r))
                if name == "coffee" and method == "replace" and frac in (0.25, 0.5):
                    example[f"{order} {int(frac * 100)}%"] = r
        print(f"done {name} ({sp})", file=sys.stderr)

    # ---- calibrate the whole-image threshold on the calibration half -------
    cal_clean = [r for r in rows if r["split"] == "calibration" and r["order"] == "none"]
    q_thr = next(t for t in THRESHOLD_GRID
                 if all(calibrated_verdict(r, t) != "stego" for r in cal_clean))
    q_thr = float(q_thr)

    for r in rows:
        r["calibrated_verdict"] = calibrated_verdict(r, q_thr)
    with open(OUT / "detections.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

    # ---- report on the held-out half only ------------------------------------
    T = [r for r in rows if r["split"] == "test"]
    clean = [r for r in T if r["order"] == "none"]
    n_clean = len(clean)
    fp_classic = sum(r["classic_verdict"] != "no-detection" for r in clean)
    fp_cal = sum(r["calibrated_verdict"] == "stego" for r in clean)
    inc_clean = sum(r["calibrated_verdict"] == "inconclusive" for r in clean)

    def rate(sel, key, val):
        return sum((r[key] != "no-detection") if val is None else (r[key] == val) for r in sel) / len(sel)

    tbl = {}
    for order, method in SCHEMES:
        for p in PAYLOADS:
            sel = [r for r in T if r["order"] == order and r["method"] == method and r["payload"] == p]
            tbl[(order, method, p)] = (rate(sel, "classic_verdict", None),
                                       rate(sel, "calibrated_verdict", "stego"),
                                       rate(sel, "calibrated_verdict", "inconclusive"))

    rnd = [r for r in T if r["order"] == "random" and r["method"] == "replace" and r["q_hat"] is not None]
    rnd_err = np.array([abs(r["q_hat"] - r["payload"]) for r in rnd])
    seq = [r for r in T if r["order"] == "sequential" and r["method"] == "replace" and r["payload"] >= 0.05]
    seq_err = np.array([abs(r["classic_est"] - r["payload"]) for r in seq])

    pct = lambda x: f"{x:.0%}"  # noqa: E731
    head = "| scheme | " + " | ".join(f"{int(p * 100)}%" for p in PAYLOADS) + " |"
    sep = "|---|" + "---|" * len(PAYLOADS)
    L = [
        "# Chi-square LSB detectors: measured results",
        "",
        f"Corpus: {len(set(r['image'] for r in rows))} images from {len(NATURAL)} scikit-image photos "
        "(full frame + 4 quadrant crops when large enough). Payloads are random bytes.",
        f"Split by base photo (seed 7): calibration = {', '.join(sorted(calib))}; "
        f"**held-out test = {', '.join(sorted(test))}**.",
        f"Calibrated whole-image threshold (smallest with 0 false positives on calibration): "
        f"q_hat >= {q_thr:.2f}. Sequential-window threshold fixed in advance at "
        f"{chisquare.SEQ_WINDOW_THRESHOLD}.",
        "",
        "All numbers below are from the **held-out test images** "
        f"({n_clean} clean images, {n_clean} per scheme/payload cell).",
        "",
        "## Clean images",
        "",
        "| detector | false positives | inconclusive |",
        "|---|---|---|",
        f"| classic Westfeld (p >= 0.95) | {fp_classic}/{n_clean} ({fp_classic / n_clean:.0%}) | n/a |",
        f"| pair-calibrated | {fp_cal}/{n_clean} ({fp_cal / n_clean:.0%}) | "
        f"{inc_clean}/{n_clean} ({inc_clean / n_clean:.0%}) |",
        "",
        "## Detection rate by payload (share of LSB capacity)",
        "",
        "Classic Westfeld (note its false-positive rate above: this is the floor, not zero):",
        "", head, sep,
    ]
    for o, m in SCHEMES:
        L.append(f"| {o} / {m} | " + " | ".join(pct(tbl[(o, m, p)][0]) for p in PAYLOADS) + " |")
    L += ["", "Pair-calibrated:", "", head, sep]
    for o, m in SCHEMES:
        L.append(f"| {o} / {m} | " + " | ".join(pct(tbl[(o, m, p)][1]) for p in PAYLOADS) + " |")
    L += ["", "Pair-calibrated, share returned as inconclusive (noise-like histogram):", "", head, sep]
    for o, m in SCHEMES:
        L.append(f"| {o} / {m} | " + " | ".join(pct(tbl[(o, m, p)][2]) for p in PAYLOADS) + " |")
    L += [
        "",
        "## Payload-size estimates",
        "",
        f"* Random-order replacement, pair-calibrated q_hat (informative images): "
        f"median abs. error {np.median(rnd_err):.3f}, 90th pct {np.percentile(rnd_err, 90):.3f} "
        "(share of capacity).",
        f"* Sequential replacement >= 5%, classic prefix scan: median abs. error "
        f"{np.median(seq_err):.3f}, 90th pct {np.percentile(seq_err, 90):.3f}.",
        "",
        "## Reading this honestly",
        "",
        "* The corpus is small (15 base photos). Treat rates as indicative; validate on a "
        "large set such as BOSSbase before quoting them as general.",
        "* LSB matching (+/-1) is not detected by either test, by design: it does not "
        "create the pairs-of-values artefact. Rates for it are the false-positive floor.",
        "* The classic test's high detection numbers at low payload are partly its "
        "false-positive rate showing through.",
        "",
    ]
    text = "\n".join(L)
    (OUT / "summary.md").write_text(text)
    print(text)

    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    fig, axes = plt.subplots(1, 2, figsize=(11, 4), sharey=True)
    for ax, idx, title, fp in ((axes[0], 0, "classic Westfeld", fp_classic),
                               (axes[1], 1, f"pair-calibrated (q_hat >= {q_thr:.2f})", fp_cal)):
        for o, m in SCHEMES:
            ax.plot([p * 100 for p in PAYLOADS], [tbl[(o, m, p)][idx] * 100 for p in PAYLOADS],
                    marker="o", label=f"{o} / {m}")
        ax.axhline(fp / n_clean * 100, ls="--", color="grey", lw=1, label="false positives (clean)")
        ax.set_xscale("log")
        ax.set_xticks([p * 100 for p in PAYLOADS])
        ax.set_xticklabels([f"{int(p * 100)}" for p in PAYLOADS])
        ax.set_xlabel("payload (% of LSB capacity, log scale)")
        ax.set_title(title)
        ax.set_ylim(-3, 103)
    axes[0].set_ylabel("detected (%)")
    axes[1].legend(fontsize=8, loc="lower right")
    fig.suptitle(f"Held-out test images (n={n_clean} per point)")
    fig.tight_layout()
    fig.savefig(OUT / "detection_rate.png", dpi=150)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(7, 3.5))
    for label, r in example.items():
        ax.plot(r.fractions * 100, r.p_curve, label=label)
    ax.axhline(0.95, ls="--", color="grey", lw=1)
    ax.set_xlabel("share of image scanned from the start (%)")
    ax.set_ylabel("classic chi-square p")
    ax.set_title("coffee: cumulative classic scan (LSB replacement)")
    ax.legend(fontsize=8)
    fig.tight_layout()
    fig.savefig(OUT / "example_curves.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    main()
