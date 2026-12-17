import numpy as np
import pytest

from app.models.inference import (
    chunk_text,
    cosine_similarity_vectors,
    decode_image_bytes,
    levenshtein_similarity,
    normalize_homoglyphs,
    resolve_torch_device,
)


def test_resolve_torch_device_defaults_to_cpu():
    assert resolve_torch_device("cpu") == "cpu"
    assert resolve_torch_device("") == "cpu"


def test_chunk_text_splits_long_inputs():
    text = "a" * 2500
    chunks = chunk_text(text, max_chars=1000, overlap=100)
    assert len(chunks) == 3
    assert all(len(c) <= 1000 for c in chunks)


def test_homoglyph_and_levenshtein_helpers():
    assert normalize_homoglyphs("@S4f3S1gnal") == "safesignal"
    assert levenshtein_similarity("safesignal", "safesignal") == 1.0
    assert levenshtein_similarity("safesignal", "s4fesignal") < 1.0


def test_cosine_similarity_bounds():
    v1 = np.array([1.0, 0.0, 0.0], dtype=np.float32)
    v2 = np.array([1.0, 0.0, 0.0], dtype=np.float32)
    v3 = np.array([0.0, 1.0, 0.0], dtype=np.float32)
    assert cosine_similarity_vectors(v1, v2) == pytest.approx(1.0, abs=1e-5)
    assert cosine_similarity_vectors(v1, v3) == pytest.approx(0.0, abs=1e-5)


def test_decode_image_bytes_rejects_corrupt_data():
    with pytest.raises(ValueError):
        decode_image_bytes(b"not-an-image")
