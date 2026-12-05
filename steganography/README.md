# LSB steganography and chi-square detection

Hide and recover payloads in lossless images, then detect LSB replacement with
two chi-square tests: the classic Westfeld-Pfitzmann attack (baseline) and a
pair-calibrated variant that removes the baseline's false positives and
estimates the size of scattered (random-order) payloads.

![detection rate](results/detection_rate.png)

## Results (held-out images, see [`results/summary.md`](results/summary.md))

| | classic Westfeld | pair-calibrated |
|---|---|---|
| false positives on clean images | **28%** (9/32) | **0%** (0/32), 25% inconclusive |
| sequential LSB, 5% payload | 97% (inflated by 28% FP floor) | 62% |
| random-order LSB, 50% payload | 50% | 53% |
| random-order LSB, 100% payload | 100% | 84% |
| LSB matching (+/-1), any payload | at FP floor | 0% (not detectable by design) |
| payload-size estimate | sequential only (prefix scan) | random-order too, median error 0.06 |

What the numbers say:

* **The classic test flags about 1 in 4 clean photos.** A high p only means "no
  evidence the pairs of values differ". Textures, sky and small crops have
  naturally smooth histograms and score high without any payload.
* **The pair-calibrated test compares the pairs LSB replacement touches
  (2k, 2k+1) with the shifted pairs it does not touch (2k+1, 2k+2).** A clean
  image is about equally rough on both; embedding a share *q* shrinks only
  the first by (1-q). The ratio gives an estimate of q, also when bits are
  scattered.
* **Noise-like textures (grass, gravel, coins) are reported as inconclusive.**
  Both statistics sit at the counting-noise floor, so no pair-based test can
  decide. Saying so beats guessing.
* **Neither test sees LSB matching.** It changes values by +/-1 without
  equalising pairs. Detecting it needs other methods (e.g. SPA, RS analysis,
  or learned detectors such as SRNet).
* The corpus is small: 15 photos plus crops, split by photo into calibration
  and test. Treat rates as indicative, not general.

## Usage

```bash
pip install -r requirements.txt
python -m stego capacity cover.png
python -m stego embed cover.png secret.bin -o stego.png                    # sequential LSB replacement
python -m stego embed cover.png secret.bin -o stego.png --order random --password k
python -m stego embed cover.png secret.bin -o stego.png --method match     # +/-1 embedding
python -m stego extract stego.png -o recovered.bin [--order random --password k]
python -m stego detect *.png --plot plots/ [--json]
```

Frame format: `"LSB1" | length (4 B) | CRC32 (4 B) | payload`, so extraction
can tell a clean image from a corrupted payload. JPEG input is rejected
(lossy compression destroys spatial LSBs).

Reproduce the evaluation (about 2 minutes) and run the tests:

```bash
python experiments/evaluate.py
python -m pytest -q
```

## Testing against OpenStego

OpenStego is a Java GUI/CLI tool. Run it on your own machine, then point the
detector at its output:

```bash
openstego embed -a randomlsb -mf secret.bin -cf cover.png -sf openstego_out.png -p yourpassword
openstego extract -a randomlsb -sf openstego_out.png -xd recovered/ -p yourpassword
python -m stego detect cover.png openstego_out.png --plot plots/
```

What to expect: OpenStego's RandomLSB scatters bits pseudo-randomly, and with
a password it encrypts the payload, so treat it like the `random / replace`
row above. It is detectable only at large payloads relative to the image.
Record what you actually observe for your images in `results/openstego.md`
before you claim anything about it.

## Layout

```
stego/lsb.py         embed/extract (sequential|random order, replace|match)
stego/chisquare.py   classic Westfeld test + pair-calibrated test
stego/cli.py         command-line interface
experiments/         evaluation script (calibration/test split)
results/             summary.md, detections.csv, plots
tests/               pytest suite
```

## References

* A. Westfeld, A. Pfitzmann, "Attacks on Steganographic Systems", Information
  Hiding 1999, LNCS 1768.
* J. Fridrich, M. Goljan, R. Du, "Reliable detection of LSB steganography in
  color and grayscale images" (RS analysis), ACM MM&Sec 2001.
