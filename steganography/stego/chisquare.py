"""Chi-square detection of LSB replacement.

Two detectors live here.

1. Classic Westfeld-Pfitzmann chi-square attack (1999) - the baseline
----------------------------------------------------------------------
LSB replacement only swaps a value within its "pair of values" (2k <-> 2k+1).
With random-looking message bits, the two counts of each pair drift towards
their mean. For each pair with enough samples:

    expected_k = (h[2k] + h[2k+1]) / 2
    stat      += (h[2k] - expected_k)^2 / expected_k
    p          = P(chi2_{df} >= stat),  df = pairs used - 1

p near 1 means the pairs are "too equal", which suggests embedding. Scanning
growing prefixes of the image finds sequential payloads and their length.

Measured weakness: a high p only means "no evidence the pairs differ". Images
with naturally smooth histograms (textures, sky, small crops) also score high,
which gave about 30% false positives on our corpus (see results/summary.md).

2. Pair-calibrated chi-square (this project's extension)
--------------------------------------------------------
Compare the pairs LSB replacement touches, (2k, 2k+1), with the shifted pairs
it does not touch, (2k+1, 2k+2):

    S0 = sum_k (h[2k]   - h[2k+1])^2 / (h[2k]   + h[2k+1])   # LSB pairs
    S1 = sum_k (h[2k+1] - h[2k+2])^2 / (h[2k+1] + h[2k+2])   # shifted pairs

Each term is about chi2(1) under counting noise, so its noise floor is about 1
per pair. In a clean image both sums measure the same thing (histogram
roughness), so S0 ~ S1. Embedding a share q of samples with random bits shrinks
every LSB-pair difference by (1 - q) but leaves the shifted pairs alone, so

    q_hat = 1 - sqrt( (S0 - n0) / (S1 - n1) )

estimates the embedded share, also for random-order (scattered) embedding,
which the classic test cannot see until about 75% payload.

If the shifted pairs sit near the noise floor (S1/n1 < MIN_STRUCTURE), the
histogram has no structure to measure against and the result is
"inconclusive". That is a true limit of pair-based tests, so we report it
instead of guessing.

Neither detector sees LSB *matching* (+/-1 embedding): it does not create the
pairs-of-values artefact.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
from scipy.stats import chi2

MIN_EXPECTED = 5      # chi-square rule of thumb per category (classic test)
MIN_STRUCTURE = 3.0   # S1 per pair must exceed 3x the noise floor to be informative
DEFAULT_Q_THRESHOLD = 0.4  # whole-image cut-off; experiments/evaluate.py calibrates it
SEQ_WINDOW_THRESHOLD = 0.8  # leading window almost fully embedded -> sequential payload


# --------------------------------------------------------------------------
# Classic Westfeld-Pfitzmann
# --------------------------------------------------------------------------

def chi_square_p(values: np.ndarray, min_expected: float = MIN_EXPECTED) -> float:
    """Westfeld-Pfitzmann probability of embedding for uint8 samples (NaN if too few)."""
    hist = np.bincount(np.asarray(values, dtype=np.uint8).ravel(), minlength=256).astype(float)
    even, odd = hist[0::2], hist[1::2]
    expected = (even + odd) / 2.0
    use = expected >= min_expected
    if use.sum() < 2:
        return float("nan")
    stat = float(np.sum((even[use] - expected[use]) ** 2 / expected[use]))
    return float(chi2.sf(stat, int(use.sum()) - 1))


@dataclass
class ClassicResult:
    p_full: float
    p_first_window: float
    fractions: np.ndarray = field(repr=False)
    p_curve: np.ndarray = field(repr=False)
    estimated_fraction: float
    verdict: str  # "stego-sequential" | "stego-full-image" | "no-detection"


def classic_detect(samples, steps: int = 100, window: float = 0.05, threshold: float = 0.95) -> ClassicResult:
    s = np.asarray(samples, dtype=np.uint8).ravel()
    n = s.size
    fractions = np.linspace(1.0 / steps, 1.0, steps)
    p_curve = np.array([chi_square_p(s[: max(1, int(round(f * n)))]) for f in fractions])
    p_first = chi_square_p(s[: max(1, int(round(window * n)))])
    p_full = float(p_curve[-1])
    high = np.nan_to_num(p_curve, nan=0.0) > 0.5
    est = float(fractions[(np.argmax(~high) if (~high).any() else steps) - 1]) if high[0] else 0.0
    if np.nan_to_num(p_first) >= threshold:
        verdict = "stego-sequential"
    elif np.nan_to_num(p_full) >= threshold:
        verdict = "stego-full-image"
    else:
        verdict = "no-detection"
    return ClassicResult(p_full, float(p_first), fractions, p_curve, est, verdict)


# --------------------------------------------------------------------------
# Pair-calibrated
# --------------------------------------------------------------------------

@dataclass
class PairStat:
    s0_per_pair: float   # LSB-pair roughness (noise floor ~1)
    s1_per_pair: float   # shifted-pair roughness (noise floor ~1)
    q_hat: float         # estimated share of samples carrying payload, NaN if inconclusive
    informative: bool


def pair_statistic(values: np.ndarray) -> PairStat:
    h = np.bincount(np.asarray(values, dtype=np.uint8).ravel(), minlength=256).astype(float)
    a, b = h[0::2], h[1::2]            # (0,1) (2,3) ... (254,255)
    c, d = h[1:-1:2], h[2::2]          # (1,2) (3,4) ... (253,254)
    m0, m1 = (a + b) > 0, (c + d) > 0
    n0, n1 = int(m0.sum()), int(m1.sum())
    if n0 < 2 or n1 < 2:
        return PairStat(float("nan"), float("nan"), float("nan"), False)
    s0 = float(np.sum((a[m0] - b[m0]) ** 2 / (a[m0] + b[m0])))
    s1 = float(np.sum((c[m1] - d[m1]) ** 2 / (c[m1] + d[m1])))
    informative = s1 / n1 >= MIN_STRUCTURE
    if not informative:
        return PairStat(s0 / n0, s1 / n1, float("nan"), False)
    ratio = max(s0 - n0, 0.0) / (s1 - n1)
    q = 1.0 - np.sqrt(min(1.0, ratio))
    return PairStat(s0 / n0, s1 / n1, float(q), True)


# --------------------------------------------------------------------------
# Combined report
# --------------------------------------------------------------------------

@dataclass
class DetectionResult:
    classic: ClassicResult
    pair: PairStat
    pair_first_window: PairStat
    q_threshold: float
    verdict: str  # "stego" | "clean" | "inconclusive"

    # convenience passthroughs used by the CLI/plots
    @property
    def fractions(self):
        return self.classic.fractions

    @property
    def p_curve(self):
        return self.classic.p_curve

    def as_dict(self) -> dict:
        r = lambda x: None if x is None or (isinstance(x, float) and np.isnan(x)) else round(float(x), 4)  # noqa: E731
        return {
            "verdict": self.verdict,
            "estimated_payload_share": r(self.pair.q_hat),
            "likely_sequential": bool(
                self.pair_first_window.informative
                and self.pair_first_window.q_hat >= SEQ_WINDOW_THRESHOLD
            ),
            "first_window_payload_share": r(self.pair_first_window.q_hat),
            "pair_s0_per_pair": r(self.pair.s0_per_pair),
            "pair_s1_per_pair": r(self.pair.s1_per_pair),
            "q_threshold": self.q_threshold,
            "classic_verdict": self.classic.verdict,
            "classic_p_full": r(self.classic.p_full),
            "classic_p_first_window": r(self.classic.p_first_window),
            "classic_est_sequential_fraction": r(self.classic.estimated_fraction),
        }


def detect(samples, window: float = 0.05, q_threshold: float = DEFAULT_Q_THRESHOLD,
           classic_threshold: float = 0.95) -> DetectionResult:
    s = np.asarray(samples, dtype=np.uint8).ravel()
    classic = classic_detect(s, window=window, threshold=classic_threshold)
    pair = pair_statistic(s)
    pair_first = pair_statistic(s[: max(1, int(round(window * s.size)))])
    seq_hit = pair_first.informative and pair_first.q_hat >= SEQ_WINDOW_THRESHOLD
    if (pair.informative and pair.q_hat >= q_threshold) or seq_hit:
        verdict = "stego"
    elif not pair.informative:
        verdict = "inconclusive"
    else:
        verdict = "clean"
    return DetectionResult(classic, pair, pair_first, q_threshold, verdict)
