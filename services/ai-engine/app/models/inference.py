import base64
import binascii
import io
from collections.abc import Callable
from typing import TypeVar

import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError
from sklearn.metrics.pairwise import cosine_similarity

T = TypeVar("T")

_HOMOGLYPH_MAP = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "8": "b",
        "@": "a",
        "$": "s",
        "а": "a",  # Cyrillic
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
    }
)


def resolve_torch_device(configured_device: str) -> str:
    """Resolve PyTorch runtime device, defaulting strictly to CPU."""
    normalized = (configured_device or "cpu").strip().lower()
    if normalized == "cpu":
        return "cpu"

    try:
        import torch

        if normalized == "cuda":
            return "cuda" if torch.cuda.is_available() else "cpu"
        if normalized == "auto":
            return "cuda" if torch.cuda.is_available() else "cpu"
    except ImportError:
        return "cpu"

    return "cpu"


def run_in_inference_mode(fn: Callable[..., T], *args: object, **kwargs: object) -> T:
    """Execute PyTorch/Transformers call with gradient tracking disabled."""
    try:
        import torch

        with torch.inference_mode():
            return fn(*args, **kwargs)
    except ImportError:
        return fn(*args, **kwargs)


def chunk_text(text: str, max_chars: int = 1200, overlap: int = 100) -> list[str]:
    """Split long text into bounded chunks suitable for 512-token transformer models."""
    cleaned = text.strip()
    if not cleaned:
        return []
    if len(cleaned) <= max_chars:
        return [cleaned]

    chunks: list[str] = []
    step = max(1, max_chars - overlap)
    start = 0
    while start < len(cleaned):
        chunk = cleaned[start : start + max_chars].strip()
        if chunk:
            chunks.append(chunk)
        if start + max_chars >= len(cleaned):
            break
        start += step
    return chunks


def cosine_similarity_vectors(vec_a: np.ndarray, vec_b: np.ndarray) -> float:
    """Compute bounded [0.0, 1.0] cosine similarity between two embedding vectors."""
    a_2d = np.asarray(vec_a, dtype=np.float32).reshape(1, -1)
    b_2d = np.asarray(vec_b, dtype=np.float32).reshape(1, -1)
    sim = float(cosine_similarity(a_2d, b_2d)[0][0])
    return max(0.0, min(1.0, sim))


def normalize_homoglyphs(text: str) -> str:
    """Normalize common leetspeak and Cyrillic homoglyph lookalike characters."""
    return text.lower().strip().lstrip("@").translate(_HOMOGLYPH_MAP)


def levenshtein_similarity(a: str, b: str) -> float:
    """Compute normalized [0.0, 1.0] Levenshtein similarity between two strings."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0

    len_a, len_b = len(a), len(b)
    prev = list(range(len_b + 1))
    for i in range(1, len_a + 1):
        curr = [i] + [0] * len_b
        for j in range(1, len_b + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            curr[j] = min(
                prev[j] + 1,
                curr[j - 1] + 1,
                prev[j - 1] + cost,
            )
        prev = curr
    distance = prev[len_b]
    max_len = max(len_a, len_b)
    return max(0.0, min(1.0, 1.0 - (distance / max_len)))


def decode_image_bytes(
    raw_bytes: bytes,
    *,
    max_bytes: int = 15 * 1024 * 1024,
    max_pixels: int = 25_000_000,
) -> tuple[np.ndarray, int, int]:
    """Decode and validate an uploaded image buffer into an RGB NumPy array."""
    if not raw_bytes:
        raise ValueError("Image payload is empty.")
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Image payload exceeds maximum size of {max_bytes} bytes.")

    previous_max_pixels = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = max_pixels
    try:
        with Image.open(io.BytesIO(raw_bytes)) as img:
            img.verify()

        with Image.open(io.BytesIO(raw_bytes)) as img:
            transposed = ImageOps.exif_transpose(img)
            rgb_image = transposed.convert("RGB")
            width, height = rgb_image.size
            if width <= 0 or height <= 0 or (width * height) > max_pixels:
                raise ValueError("Image dimensions exceed allowed pixel limit.")
            return np.asarray(rgb_image), width, height
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError) as exc:
        raise ValueError(f"Invalid or corrupted image data: {exc}") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = previous_max_pixels


def decode_base64_image(
    image_base64: str,
    *,
    max_bytes: int = 15 * 1024 * 1024,
    max_pixels: int = 25_000_000,
) -> tuple[np.ndarray, int, int]:
    """Decode a base64 (or data URI) image payload into a validated RGB NumPy array."""
    payload = image_base64.strip()
    if "," in payload and payload.lower().startswith("data:image/"):
        payload = payload.split(",", 1)[1]

    try:
        raw_bytes = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base64-encoded image payload.") from exc

    return decode_image_bytes(
        raw_bytes,
        max_bytes=max_bytes,
        max_pixels=max_pixels,
    )
