"""LSB steganography: embed and extract payloads in lossless images.

Bit layout
----------
The carrier is the flattened sequence of colour samples (R, G, B of pixel 0,
then R, G, B of pixel 1, ...). An alpha channel, if present, is never touched.

Each payload is framed as::

    MAGIC (4 bytes) | LENGTH (4 bytes, big-endian) | CRC32 (4 bytes) | PAYLOAD

so extraction can tell "no payload" from "corrupted payload".

Ordering
--------
* ``sequential`` - bits go into samples 0, 1, 2, ... (classic naive LSB).
* ``random``     - bits go into a pseudo-random permutation of the samples,
                   seeded from SHA-256(password). This is what OpenStego's
                   RandomLSB plugin does conceptually.

Method
------
* ``replace`` - LSB replacement: sample = (sample & ~1) | bit.
                Detectable by the chi-square attack (pairs of values equalise).
* ``match``   - LSB matching (+/-1 embedding): if the LSB is wrong, add or
                subtract 1 at random. Same capacity, but it does NOT create the
                pairs-of-values artefact, so chi-square should miss it.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from PIL import Image

MAGIC = b"LSB1"
HEADER_LEN = 12  # magic + length + crc32
ORDERS = ("sequential", "random")
METHODS = ("replace", "match")


class StegoError(Exception):
    pass


@dataclass
class Carrier:
    """Colour samples of an image plus what is needed to rebuild it."""

    samples: np.ndarray  # 1-D uint8 view of the colour channels
    shape: tuple
    mode: str
    alpha: np.ndarray | None

    @property
    def capacity_bits(self) -> int:
        return self.samples.size

    @property
    def capacity_bytes(self) -> int:
        return max(0, self.capacity_bits // 8 - HEADER_LEN)


def load_carrier(path: str | Path) -> Carrier:
    img = Image.open(path)
    if img.format == "JPEG":
        raise StegoError(
            "JPEG is lossy; spatial LSB data would not survive. Use PNG or BMP."
        )
    alpha = None
    if img.mode in ("RGBA", "LA"):
        arr = np.array(img)
        alpha = arr[..., -1].copy()
        colour = arr[..., :-1]
        mode = img.mode
    elif img.mode in ("RGB", "L"):
        colour = np.array(img)
        mode = img.mode
    else:  # palette, 16-bit, etc.
        colour = np.array(img.convert("RGB"))
        mode = "RGB"
    return Carrier(colour.reshape(-1).copy(), colour.shape, mode, alpha)


def carrier_from_array(arr: np.ndarray) -> Carrier:
    if arr.dtype != np.uint8:
        raise StegoError("expected uint8 image array")
    mode = "L" if arr.ndim == 2 else "RGB"
    return Carrier(arr.reshape(-1).copy(), arr.shape, mode, None)


def carrier_to_array(c: Carrier) -> np.ndarray:
    colour = c.samples.reshape(c.shape)
    if c.alpha is not None:
        colour = np.dstack([colour if colour.ndim == 3 else colour[..., None], c.alpha])
    return colour


def save_carrier(c: Carrier, path: str | Path) -> None:
    path = Path(path)
    if path.suffix.lower() not in (".png", ".bmp", ".tif", ".tiff"):
        raise StegoError("output must be lossless: .png, .bmp or .tif")
    Image.fromarray(carrier_to_array(c), mode=c.mode).save(path)


def _positions(n_samples: int, n_bits: int, order: str, password: str | None) -> np.ndarray:
    if order == "sequential":
        return np.arange(n_bits)
    if order == "random":
        if not password:
            raise StegoError("random order needs a password (it seeds the permutation)")
        seed = int.from_bytes(hashlib.sha256(password.encode()).digest()[:8], "big")
        rng = np.random.default_rng(seed)
        return rng.permutation(n_samples)[:n_bits]
    raise StegoError(f"unknown order {order!r}; use one of {ORDERS}")


def _frame(payload: bytes) -> bytes:
    return MAGIC + struct.pack(">II", len(payload), zlib.crc32(payload)) + payload


def embed(
    carrier: Carrier,
    payload: bytes,
    order: str = "sequential",
    method: str = "replace",
    password: str | None = None,
    rng_seed: int | None = None,
) -> Carrier:
    """Return a new Carrier with ``payload`` hidden in it."""
    if method not in METHODS:
        raise StegoError(f"unknown method {method!r}; use one of {METHODS}")
    data = _frame(payload)
    bits = np.unpackbits(np.frombuffer(data, dtype=np.uint8))
    if bits.size > carrier.capacity_bits:
        raise StegoError(
            f"payload too large: {len(payload)} bytes, capacity {carrier.capacity_bytes} bytes"
        )
    pos = _positions(carrier.capacity_bits, bits.size, order, password)
    out = carrier.samples.copy()
    cur = out[pos]
    if method == "replace":
        out[pos] = (cur & 0xFE) | bits
    else:  # LSB matching
        wrong = (cur & 1) != bits
        step = np.random.default_rng(rng_seed).choice(np.array([-1, 1], dtype=np.int16), size=cur.size)
        new = cur.astype(np.int16)
        new = np.where(wrong, new + step, new)
        # at the range edges only one direction is valid
        new = np.where(new < 0, 1, new)
        new = np.where(new > 255, 254, new)
        out[pos] = new.astype(np.uint8)
    return Carrier(out, carrier.shape, carrier.mode, carrier.alpha)


def extract(carrier: Carrier, order: str = "sequential", password: str | None = None) -> bytes:
    """Recover a payload written by :func:`embed`. Raises StegoError if none."""
    n = carrier.capacity_bits
    if n < HEADER_LEN * 8:
        raise StegoError("image too small to hold a header")
    if order == "sequential":
        header_pos = np.arange(HEADER_LEN * 8)
    else:
        # the permutation is fixed by the password, so take its prefix
        header_pos = _positions(n, HEADER_LEN * 8, order, password)
    header = np.packbits(carrier.samples[header_pos] & 1).tobytes()
    if header[:4] != MAGIC:
        raise StegoError("no payload found (bad magic; wrong order/password, or a clean image)")
    length, crc = struct.unpack(">II", header[4:12])
    total_bits = (HEADER_LEN + length) * 8
    if total_bits > n:
        raise StegoError("header claims a payload larger than the image")
    pos = _positions(n, total_bits, order, password)
    data = np.packbits(carrier.samples[pos] & 1).tobytes()[HEADER_LEN:]
    if zlib.crc32(data) != crc:
        raise StegoError("payload CRC mismatch: image was modified after embedding")
    return data
