# Chi-square LSB detectors: measured results

Corpus: 63 images from 15 scikit-image photos (full frame + 4 quadrant crops when large enough). Payloads are random bytes.
Split by base photo (seed 7): calibration = astronaut, camera, cell, chelsea, grass, hubble_deep_field, moon; **held-out test = brick, clock, coffee, coins, gravel, immunohistochemistry, retina, rocket**.
Calibrated whole-image threshold (smallest with 0 false positives on calibration): q_hat >= 0.40. Sequential-window threshold fixed in advance at 0.8.

All numbers below are from the **held-out test images** (32 clean images, 32 per scheme/payload cell).

## Clean images

| detector | false positives | inconclusive |
|---|---|---|
| classic Westfeld (p >= 0.95) | 9/32 (28%) | n/a |
| pair-calibrated | 0/32 (0%) | 8/32 (25%) |

## Detection rate by payload (share of LSB capacity)

Classic Westfeld (note its false-positive rate above: this is the floor, not zero):

| scheme | 1% | 5% | 10% | 25% | 50% | 75% | 100% |
|---|---|---|---|---|---|---|---|
| sequential / replace | 41% | 97% | 97% | 94% | 97% | 97% | 100% |
| random / replace | 31% | 31% | 38% | 38% | 50% | 75% | 100% |
| sequential / match | 34% | 41% | 38% | 38% | 38% | 38% | 41% |
| random / match | 28% | 31% | 38% | 38% | 41% | 44% | 38% |

Pair-calibrated:

| scheme | 1% | 5% | 10% | 25% | 50% | 75% | 100% |
|---|---|---|---|---|---|---|---|
| sequential / replace | 0% | 62% | 59% | 59% | 78% | 78% | 88% |
| random / replace | 0% | 0% | 0% | 12% | 53% | 75% | 84% |
| sequential / match | 0% | 0% | 0% | 0% | 0% | 0% | 0% |
| random / match | 0% | 0% | 0% | 0% | 0% | 0% | 0% |

Pair-calibrated, share returned as inconclusive (noise-like histogram):

| scheme | 1% | 5% | 10% | 25% | 50% | 75% | 100% |
|---|---|---|---|---|---|---|---|
| sequential / replace | 25% | 25% | 22% | 25% | 19% | 22% | 12% |
| random / replace | 25% | 25% | 25% | 25% | 25% | 25% | 16% |
| sequential / match | 25% | 25% | 25% | 25% | 25% | 31% | 28% |
| random / match | 25% | 25% | 25% | 25% | 25% | 28% | 25% |

## Payload-size estimates

* Random-order replacement, pair-calibrated q_hat (informative images): median abs. error 0.064, 90th pct 0.174 (share of capacity).
* Sequential replacement >= 5%, classic prefix scan: median abs. error 0.060, 90th pct 0.750.

## Reading this honestly

* The corpus is small (15 base photos). Treat rates as indicative; validate on a large set such as BOSSbase before quoting them as general.
* LSB matching (+/-1) is not detected by either test, by design: it does not create the pairs-of-values artefact. Rates for it are the false-positive floor.
* The classic test's high detection numbers at low payload are partly its false-positive rate showing through.
