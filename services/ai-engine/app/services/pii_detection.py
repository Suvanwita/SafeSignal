from __future__ import annotations

import hashlib
import re
import time

from app.models.registry import ModelRegistry
from app.schemas.pii import (
    PiiDetectionRequest,
    PiiDetectionResponse,
    PiiEntity,
    PiiRedactRequest,
    PiiRedactResponse,
)

_FALLBACK_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    (
        "EMAIL_ADDRESS",
        re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        0.95,
    ),
    (
        "IN_PHONE_NUMBER",
        re.compile(r"(?<!\d)(?:\+91[\s.-]?|91[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5}(?!\d)"),
        0.85,
    ),
    (
        "PHONE_NUMBER",
        re.compile(r"(?<![0-9a-zA-Z])\+(?!91(?![0-9]))[1-9]\d{0,2}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:[0-9][\s.-]?){6,12}[0-9](?![0-9a-zA-Z])"),
        0.80,
    ),
    (
        "IN_PIN_CODE",
        re.compile(r"\bPIN(?:\s*CODE)?\s*[:=-]?\s*[1-8]\d{5}\b", re.IGNORECASE),
        0.70,
    ),
]


class PiiDetectionService:
    """PII detection & anonymization backed by Microsoft Presidio with regex fallback."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def detect(self, request: PiiDetectionRequest) -> PiiDetectionResponse:
        t0 = time.perf_counter()
        entities, backend = self._analyze(request)

        counts: dict[str, int] = {}
        for entity in entities:
            counts[entity.entity_type] = counts.get(entity.entity_type, 0) + 1

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return PiiDetectionResponse(
            has_pii=len(entities) > 0,
            total_entities=len(entities),
            entity_counts=counts,
            entities=entities,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def redact(self, request: PiiRedactRequest) -> PiiRedactResponse:
        t0 = time.perf_counter()
        entities, backend = self._analyze(request)

        counts: dict[str, int] = {}
        for entity in entities:
            counts[entity.entity_type] = counts.get(entity.entity_type, 0) + 1

        redacted_text = self._apply_redaction(
            request.text,
            entities,
            strategy=request.strategy,
            custom_placeholder=request.custom_placeholder,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return PiiRedactResponse(
            redacted_text=redacted_text,
            redaction_count=len(entities),
            applied_strategy=request.strategy,
            entity_counts=counts,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def _analyze(self, request: PiiDetectionRequest) -> tuple[list[PiiEntity], str]:
        if self.registry.pii_analyzer is not None:
            results = self.registry.pii_analyzer.analyze(
                text=request.text,
                language=request.language,
                entities=request.entities,
                score_threshold=request.score_threshold,
            )
            deduped = self._deduplicate_spans(
                [
                    PiiEntity(
                        entity_type=r.entity_type,
                        text=request.text[r.start : r.end],
                        start=r.start,
                        end=r.end,
                        score=round(float(r.score), 4),
                        recognizer="presidio",
                    )
                    for r in results
                ]
            )
            return deduped, f"presidio:{self.registry.settings.spacy_model_name}"

        raw_entities: list[PiiEntity] = []
        allowed = set(request.entities) if request.entities else None
        for entity_type, pattern, score in _FALLBACK_PATTERNS:
            if allowed is not None and entity_type not in allowed:
                continue
            if score < request.score_threshold:
                continue
            for match in pattern.finditer(request.text):
                raw_entities.append(
                    PiiEntity(
                        entity_type=entity_type,
                        text=match.group(0),
                        start=match.start(),
                        end=match.end(),
                        score=score,
                        recognizer="regex-fallback",
                    )
                )

        return self._deduplicate_spans(raw_entities), "regex-fallback"

    @staticmethod
    def _deduplicate_spans(entities: list[PiiEntity]) -> list[PiiEntity]:
        ordered = sorted(entities, key=lambda e: (e.start, -(e.end - e.start), -e.score))
        kept: list[PiiEntity] = []
        for item in ordered:
            if any(max(k.start, item.start) < min(k.end, item.end) for k in kept):
                continue
            kept.append(item)
        return kept

    @staticmethod
    def _apply_redaction(
        text: str,
        entities: list[PiiEntity],
        *,
        strategy: str,
        custom_placeholder: str | None,
    ) -> str:
        if not entities:
            return text

        output = text
        for entity in sorted(entities, key=lambda e: e.start, reverse=True):
            if strategy == "MASK":
                replacement = "*" * max(3, len(entity.text))
            elif strategy == "HASH":
                digest = hashlib.sha256(entity.text.encode("utf-8")).hexdigest()[:10]
                replacement = f"[HASH:{digest}]"
            elif strategy == "REPLACE":
                replacement = custom_placeholder or "[REDACTED]"
            else:
                replacement = f"[{entity.entity_type}]"

            output = output[: entity.start] + replacement + output[entity.end :]
        return output
