import os

import numpy as np
import pytest
from PIL import Image
from skimage import data

from stego import chisquare, lsb
from stego.cli import main


@pytest.fixture(scope="module")
def cover():
    return lsb.carrier_from_array(data.astronaut())


@pytest.mark.parametrize("order", lsb.ORDERS)
@pytest.mark.parametrize("method", lsb.METHODS)
def test_roundtrip(cover, order, method):
    payload = os.urandom(5000)
    stego = lsb.embed(cover, payload, order=order, method=method, password="pw", rng_seed=1)
    assert lsb.extract(stego, order=order, password="pw") == payload
    # every sample changes by at most 1
    diff = np.abs(stego.samples.astype(int) - cover.samples.astype(int))
    assert diff.max() <= 1


def test_wrong_password_finds_nothing(cover):
    stego = lsb.embed(cover, b"secret", order="random", password="right")
    with pytest.raises(lsb.StegoError):
        lsb.extract(stego, order="random", password="wrong")


def test_clean_image_has_no_payload(cover):
    with pytest.raises(lsb.StegoError, match="no payload"):
        lsb.extract(cover)


def test_tamper_detected_by_crc(cover):
    stego = lsb.embed(cover, os.urandom(100))
    stego.samples[lsb.HEADER_LEN * 8 + 3] ^= 1  # flip a payload bit
    with pytest.raises(lsb.StegoError, match="CRC"):
        lsb.extract(stego)


def test_capacity_enforced(cover):
    with pytest.raises(lsb.StegoError, match="too large"):
        lsb.embed(cover, b"x" * (cover.capacity_bytes + 1))


def test_match_handles_range_edges():
    arr = np.array([[0, 255] * 200], dtype=np.uint8)
    c = lsb.carrier_from_array(arr)
    s = lsb.embed(c, os.urandom(30), method="match", rng_seed=0)
    assert lsb.extract(s) is not None


def test_chi_square_clean_vs_full_embedding(cover):
    assert chisquare.chi_square_p(cover.samples) < 0.05
    full = lsb.embed(cover, os.urandom(cover.capacity_bytes))
    assert chisquare.chi_square_p(full.samples) > 0.95


def test_classic_estimates_sequential_length(cover):
    n_bytes = int(cover.capacity_bits * 0.30 / 8) - lsb.HEADER_LEN
    s = lsb.embed(cover, os.urandom(n_bytes))
    r = chisquare.classic_detect(s.samples)
    assert r.verdict == "stego-sequential"
    assert 0.2 <= r.estimated_fraction <= 0.4


@pytest.mark.parametrize("share", [0.5, 1.0])
def test_pair_statistic_estimates_random_payload(share):
    c = lsb.carrier_from_array(data.coffee())
    clean = chisquare.pair_statistic(c.samples)
    assert clean.informative and clean.q_hat < 0.2
    n_bytes = int(c.capacity_bits * share / 8) - lsb.HEADER_LEN
    s = lsb.embed(c, os.urandom(n_bytes), order="random", password="k")
    q = chisquare.pair_statistic(s.samples).q_hat
    assert abs(q - share) < 0.2


def test_noise_like_texture_is_inconclusive():
    c = lsb.carrier_from_array(data.grass())
    assert chisquare.detect(c.samples).verdict == "inconclusive"


def test_detect_flags_small_sequential_payload():
    c = lsb.carrier_from_array(data.coffee())
    s = lsb.embed(c, os.urandom(int(c.capacity_bits * 0.10 / 8)))
    r = chisquare.detect(s.samples)
    assert r.verdict == "stego" and r.as_dict()["likely_sequential"]


def test_cli_end_to_end(tmp_path):
    cover_path = tmp_path / "cover.png"
    Image.fromarray(data.coffee()).save(cover_path)
    (tmp_path / "msg.bin").write_bytes(os.urandom(20000))
    out = tmp_path / "stego.png"
    assert main(["embed", str(cover_path), str(tmp_path / "msg.bin"), "-o", str(out)]) == 0
    assert main(["extract", str(out), "-o", str(tmp_path / "rec.bin")]) == 0
    assert (tmp_path / "rec.bin").read_bytes() == (tmp_path / "msg.bin").read_bytes()
    assert main(["detect", str(cover_path), str(out), "--plot", str(tmp_path)]) == 0
    assert (tmp_path / "stego_chisq.png").exists()


def test_jpeg_rejected(tmp_path):
    p = tmp_path / "x.jpg"
    Image.fromarray(data.coffee()).save(p)
    with pytest.raises(lsb.StegoError, match="JPEG"):
        lsb.load_carrier(p)
