"""Model loading registry and shared inference utilities."""

from app.models.inference import (
    chunk_text,
    cosine_similarity_vectors,
    decode_base64_image,
    decode_image_bytes,
    levenshtein_similarity,
    normalize_homoglyphs,
    resolve_torch_device,
    run_in_inference_mode,
)
from app.models.registry import ModelRegistry, get_model_registry

__all__ = [
    "ModelRegistry",
    "chunk_text",
    "cosine_similarity_vectors",
    "decode_base64_image",
    "decode_image_bytes",
    "get_model_registry",
    "levenshtein_similarity",
    "normalize_homoglyphs",
    "resolve_torch_device",
    "run_in_inference_mode",
]
