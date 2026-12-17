from functools import lru_cache
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings with CPU inference configured as the default."""

    model_config = SettingsConfigDict(
        env_prefix="AI_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    service_name: str = "safesignal-ai-engine"
    service_version: str = "0.1.0"
    environment: Literal["development", "staging", "production", "test"] = "development"
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: str = "INFO"
    internal_auth_secret: str = ""

    # CPU-first inference configuration
    device: Literal["cpu", "auto", "cuda"] = "cpu"
    torch_num_threads: int = Field(default=4, ge=1, le=64)
    enable_eager_load: bool = True
    allow_degraded_startup: bool = True
    local_files_only: bool = False
    model_cache_dir: str = "./model_cache"

    # Pretrained model identifiers (Apache-2.0 / MIT compatible open-source models)
    abuse_model_id: str = "unitary/toxic-bert"
    threat_model_id: str = "facebook/bart-large-mnli"
    embedding_model_id: str = "sentence-transformers/all-MiniLM-L6-v2"
    spacy_model_name: str = "en_core_web_sm"
    ocr_lang: str = "en"

    # Request & safety guardrails
    max_text_length: int = Field(default=20_000, ge=100, le=200_000)
    abuse_hard_max_chars: int = Field(default=100_000, ge=1_000, le=500_000)
    abuse_max_chunks: int = Field(default=16, ge=1, le=64)
    abuse_default_threshold: float = Field(default=0.5, ge=0.05, le=0.95)
    abuse_indicator_thresholds: dict[str, float] = Field(
        default_factory=lambda: {
            "toxic_language": 0.5,
            "insults": 0.5,
            "harassment": 0.6,
            "threat_related_language": 0.5,
            "identity_based_abuse": 0.5,
            "severe_toxicity": 0.45,
        }
    )
    threat_hard_max_chars: int = Field(default=100_000, ge=1_000, le=500_000)
    threat_max_chunks: int = Field(default=16, ge=1, le=64)
    threat_default_threshold: float = Field(default=0.45, ge=0.05, le=0.95)
    threat_indicator_thresholds: dict[str, float] = Field(
        default_factory=lambda: {
            "direct_threats": 0.45,
            "conditional_threats": 0.45,
            "violent_intent": 0.5,
            "repeated_threats": 0.5,
            "coercive_intimidation": 0.45,
        }
    )
    max_image_bytes: int = Field(default=15 * 1024 * 1024, ge=1024)
    max_image_pixels: int = Field(default=25_000_000, ge=100_000)
    max_document_bytes: int = Field(default=15 * 1024 * 1024, ge=1024)
    max_pdf_pages: int = Field(default=50, ge=1, le=200)
    max_extracted_text_chars: int = Field(default=200_000, ge=1_000, le=1_000_000)
    cors_allow_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
