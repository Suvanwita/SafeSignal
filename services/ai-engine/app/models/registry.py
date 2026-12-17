from __future__ import annotations

import logging
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any

from app.core.config import Settings, get_settings
from app.models.inference import resolve_torch_device
from app.schemas.common import ModelInfo, ModelStatus

logger = logging.getLogger("safesignal.ai_engine.registry")


class ModelRegistry:
    """Thread-safe singleton registry that loads all AI/ML models once at startup."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()
        self._lock = threading.Lock()
        self._loaded = False
        self.device = resolve_torch_device(self.settings.device)

        # Runtime model handles
        self.abuse_classifier: Any = None
        self.threat_classifier: Any = None
        self.embedding_model: Any = None
        self.pii_analyzer: Any = None
        self.pii_anonymizer: Any = None
        self.ocr_engine: Any = None

        self.model_statuses: dict[str, ModelInfo] = self._initial_status_map()

    def _initial_status_map(self) -> dict[str, ModelInfo]:
        return {
            "abuse_detector": ModelInfo(
                name="abuse_detector",
                task="Abuse & Toxicity Classification",
                model_id=self.settings.abuse_model_id,
                license="Apache-2.0",
                device=self.device,
                status=ModelStatus.UNLOADED,
            ),
            "threat_detector": ModelInfo(
                name="threat_detector",
                task="Zero-Shot Threat & Extortion Classification",
                model_id=self.settings.threat_model_id,
                license="MIT",
                device=self.device,
                status=ModelStatus.UNLOADED,
            ),
            "profile_similarity": ModelInfo(
                name="profile_similarity",
                task="Sentence Embeddings for Profile Similarity",
                model_id=self.settings.embedding_model_id,
                license="Apache-2.0",
                device=self.device,
                status=ModelStatus.UNLOADED,
            ),
            "pii_detector": ModelInfo(
                name="pii_detector",
                task="Presidio PII Entity Recognition & Anonymization",
                model_id=f"presidio+{self.settings.spacy_model_name}",
                license="MIT",
                device="cpu",
                status=ModelStatus.UNLOADED,
            ),
            "ocr_extractor": ModelInfo(
                name="ocr_extractor",
                task="PaddleOCR Text Extraction",
                model_id=f"paddleocr-{self.settings.ocr_lang}",
                license="Apache-2.0",
                device="cpu",
                status=ModelStatus.UNLOADED,
            ),
        }

    def load_all(self) -> None:
        """Load all configured ML models once into memory for CPU-default inference."""
        with self._lock:
            if self._loaded:
                return

            os.makedirs(self.settings.model_cache_dir, exist_ok=True)
            os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")
            os.environ.setdefault("HF_HOME", self.settings.model_cache_dir)

            self.device = resolve_torch_device(self.settings.device)
            self._configure_torch_cpu()

            if not self.settings.enable_eager_load:
                logger.info("Eager model loading disabled; models marked unloaded with fallback active.")
                for info in self.model_statuses.values():
                    info.status = ModelStatus.DEGRADED
                    info.fallback_active = True
                    info.detail = "Eager model loading disabled via configuration."
                self._loaded = True
                return

            self._load_abuse_model()
            self._load_threat_model()
            self._load_embedding_model()
            self._load_presidio_engines()
            self._load_ocr_engine()

            self._loaded = True

    def unload_all(self) -> None:
        """Release model references during graceful shutdown."""
        with self._lock:
            self.abuse_classifier = None
            self.threat_classifier = None
            self.embedding_model = None
            self.pii_analyzer = None
            self.pii_anonymizer = None
            self.ocr_engine = None
            self._loaded = False
            self.model_statuses = self._initial_status_map()

    def _configure_torch_cpu(self) -> None:
        try:
            import torch

            if self.device == "cpu":
                torch.set_num_threads(self.settings.torch_num_threads)
            logger.info("Configured PyTorch device=%s threads=%d", self.device, self.settings.torch_num_threads)
        except Exception as exc:
            logger.warning("Unable to configure PyTorch threads: %s", exc)

    def _mark_ready(self, key: str, started_at: float) -> None:
        elapsed_ms = round((time.perf_counter() - started_at) * 1000, 2)
        info = self.model_statuses[key]
        info.status = ModelStatus.READY
        info.device = self.device if key in {"abuse_detector", "threat_detector", "profile_similarity"} else "cpu"
        info.loaded_at = datetime.now(timezone.utc)
        info.load_time_ms = elapsed_ms
        info.fallback_active = False
        info.detail = "Model loaded and ready for inference."

    def _handle_load_failure(self, key: str, started_at: float, exc: Exception) -> None:
        elapsed_ms = round((time.perf_counter() - started_at) * 1000, 2)
        info = self.model_statuses[key]
        info.load_time_ms = elapsed_ms
        info.detail = str(exc)

        if self.settings.allow_degraded_startup:
            info.status = ModelStatus.DEGRADED
            info.fallback_active = True
            logger.warning("Model '%s' failed to load (%s); heuristic fallback enabled.", key, exc)
        else:
            info.status = ModelStatus.FAILED
            info.fallback_active = False
            raise RuntimeError(f"Failed to load required model '{key}': {exc}") from exc

    def _load_abuse_model(self) -> None:
        t0 = time.perf_counter()
        try:
            from transformers import pipeline

            device_arg = 0 if self.device == "cuda" else -1
            self.abuse_classifier = pipeline(
                task="text-classification",
                model=self.settings.abuse_model_id,
                tokenizer=self.settings.abuse_model_id,
                device=device_arg,
                top_k=None,
                truncation=True,
                max_length=512,
                model_kwargs={
                    "cache_dir": self.settings.model_cache_dir,
                    "local_files_only": self.settings.local_files_only,
                },
            )
            self._mark_ready("abuse_detector", t0)
        except Exception as exc:
            self._handle_load_failure("abuse_detector", t0, exc)

    def _load_threat_model(self) -> None:
        t0 = time.perf_counter()
        try:
            from transformers import pipeline

            device_arg = 0 if self.device == "cuda" else -1
            self.threat_classifier = pipeline(
                task="zero-shot-classification",
                model=self.settings.threat_model_id,
                tokenizer=self.settings.threat_model_id,
                device=device_arg,
                model_kwargs={
                    "cache_dir": self.settings.model_cache_dir,
                    "local_files_only": self.settings.local_files_only,
                },
            )
            self._mark_ready("threat_detector", t0)
        except Exception as exc:
            self._handle_load_failure("threat_detector", t0, exc)

    def _load_embedding_model(self) -> None:
        t0 = time.perf_counter()
        try:
            from sentence_transformers import SentenceTransformer

            self.embedding_model = SentenceTransformer(
                self.settings.embedding_model_id,
                device=self.device,
                cache_folder=self.settings.model_cache_dir,
                local_files_only=self.settings.local_files_only,
            )
            self._mark_ready("profile_similarity", t0)
        except Exception as exc:
            self._handle_load_failure("profile_similarity", t0, exc)

    def _load_presidio_engines(self) -> None:
        t0 = time.perf_counter()
        try:
            from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
            from presidio_analyzer.nlp_engine import NlpEngineProvider
            from presidio_anonymizer import AnonymizerEngine

            configuration = {
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": "en", "model_name": self.settings.spacy_model_name}],
            }
            provider = NlpEngineProvider(nlp_configuration=configuration)
            nlp_engine = provider.create_engine()

            analyzer = AnalyzerEngine(nlp_engine=nlp_engine, supported_languages=["en"])

            # Custom recognizers for Indian mobile numbers and PIN codes
            indian_phone = PatternRecognizer(
                supported_entity="IN_PHONE_NUMBER",
                patterns=[
                    Pattern(
                        name="indian_mobile",
                        regex=r"(?<!\d)(?:\+91[\s.-]?|91[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5}(?!\d)",
                        score=0.85,
                    )
                ],
                supported_language="en",
            )
            indian_pin = PatternRecognizer(
                supported_entity="IN_PIN_CODE",
                patterns=[
                    Pattern(
                        name="indian_pin_code",
                        regex=r"\b(?:PIN(?:\s*CODE)?\s*[:=-]?\s*)?[1-8]\d{5}\b",
                        score=0.65,
                    )
                ],
                supported_language="en",
            )
            physical_address = PatternRecognizer(
                supported_entity="PHYSICAL_ADDRESS",
                patterns=[
                    Pattern(
                        name="street_or_building_address",
                        regex=r"\b(?:\d{1,5}[A-Za-z/-]*\s+[A-Z0-9][A-Za-z0-9'.-]*(?:\s+[A-Z0-9][A-Za-z0-9'.-]*){0,3}\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Parkway|Pkwy|Marg|Nagar|Colony|Vihar|Layout|Enclave)\b|(?:Flat|Apt|Apartment|Suite|Ste|House|Plot|Block|Sector|Phase)\s*#?\s*[A-Za-z0-9-]{1,12})",
                        score=0.72,
                    ),
                    Pattern(
                        name="po_box_address",
                        regex=r"\bP\.?\s*O\.?\s*Box\s+\d{1,8}\b",
                        score=0.82,
                    ),
                ],
                supported_language="en",
            )
            indian_pan = PatternRecognizer(
                supported_entity="IN_PAN",
                patterns=[
                    Pattern(
                        name="indian_pan_identifier",
                        regex=r"\b[A-Z]{5}\d{4}[A-Z]\b",
                        score=0.8,
                    )
                ],
                supported_language="en",
            )
            analyzer.registry.add_recognizer(indian_phone)
            analyzer.registry.add_recognizer(indian_pin)
            analyzer.registry.add_recognizer(physical_address)
            analyzer.registry.add_recognizer(indian_pan)

            self.pii_analyzer = analyzer
            self.pii_anonymizer = AnonymizerEngine()
            self._mark_ready("pii_detector", t0)
        except Exception as exc:
            self._handle_load_failure("pii_detector", t0, exc)

    def _load_ocr_engine(self) -> None:
        t0 = time.perf_counter()
        try:
            from paddleocr import PaddleOCR

            self.ocr_engine = PaddleOCR(
                use_angle_cls=True,
                lang=self.settings.ocr_lang,
                use_gpu=False,
                show_log=False,
            )
            self._mark_ready("ocr_extractor", t0)
        except Exception as exc:
            self._handle_load_failure("ocr_extractor", t0, exc)


_registry_singleton: ModelRegistry | None = None


def get_model_registry() -> ModelRegistry:
    """Return process-wide ModelRegistry singleton."""
    global _registry_singleton
    if _registry_singleton is None:
        _registry_singleton = ModelRegistry()
    return _registry_singleton
