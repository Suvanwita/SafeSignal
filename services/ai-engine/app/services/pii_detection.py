from __future__ import annotations

import hashlib
import re
import time
from typing import Any, Optional

from app.models.registry import ModelRegistry
from app.schemas.pii import (
    CustomIdentifierPattern,
    PiiDetectionRequest,
    PiiDetectionResponse,
    PiiEntity,
    PiiRedactRequest,
    PiiRedactResponse,
    PrivacyAnalysisResponse,
    PrivacyAnalyzeRequest,
    RedactionSuggestion,
)
from app.services.ocr_service import OcrService

_CATEGORY_MAP: dict[str, str] = {
    "EMAIL_ADDRESS": "EMAIL",
    "IN_PHONE_NUMBER": "PHONE_INDIAN",
    "PHONE_NUMBER": "PHONE_INTERNATIONAL",
    "PHYSICAL_ADDRESS": "PHYSICAL_ADDRESS",
    "IN_PIN_CODE": "PHYSICAL_ADDRESS",
    "LOCATION": "LOCATION",
    "PERSON": "PERSON_NAME",
    "IN_PAN": "GOVERNMENT_ID",
    "IN_AADHAAR": "GOVERNMENT_ID",
    "CREDIT_CARD": "FINANCIAL_ID",
    "CUSTOM_IDENTIFIER": "CUSTOM_IDENTIFIER",
}

_FALLBACK_PATTERNS: list[tuple[str, re.Pattern[str], float, str]] = [
    (
        "EMAIL_ADDRESS",
        re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b"),
        0.95,
        "Matched standard email address pattern.",
    ),
    (
        "IN_PHONE_NUMBER",
        re.compile(r"(?<!\d)(?:\+91[\s.-]?|91[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5}(?!\d)"),
        0.85,
        "Matched Indian 10-digit mobile number pattern (+91/0/local).",
    ),
    (
        "PHONE_NUMBER",
        re.compile(
            r"(?<![0-9a-zA-Z])\+(?!91(?![0-9]))[1-9]\d{0,2}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:[0-9][\s.-]?){6,12}[0-9](?![0-9a-zA-Z])"
        ),
        0.80,
        "Matched international E.164 phone number pattern.",
    ),
    (
        "PHYSICAL_ADDRESS",
        re.compile(
            r"\b(?:\d{1,5}[A-Za-z/-]*\s+[A-Z0-9][A-Za-z0-9'.-]*(?:\s+[A-Z0-9][A-Za-z0-9'.-]*){0,3}\s+"
            r"(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Parkway|Pkwy|Marg|Nagar|Colony|Vihar|Layout|Enclave)\b|"
            r"(?:Flat|Apt|Apartment|Suite|Ste|House|Plot|Block|Sector|Phase)\s*#?\s*[A-Za-z0-9-]{1,12}|"
            r"P\.?\s*O\.?\s*Box\s+\d{1,8})",
            re.IGNORECASE,
        ),
        0.72,
        "Matched physical street, apartment, sector, or PO Box address indicator.",
    ),
    (
        "IN_PIN_CODE",
        re.compile(r"\b(?:PIN(?:\s*CODE)?\s*[:=-]?\s*)?[1-8]\d{5}\b", re.IGNORECASE),
        0.65,
        "Matched 6-digit Indian postal PIN code indicator.",
    ),
    (
        "IN_PAN",
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        0.78,
        "Matched Indian PAN alphanumeric identifier pattern.",
    ),
]

_HONORIFIC_PERSON_FALLBACK = re.compile(
    r"\b(?:Mr\.|Mrs\.|Ms\.|Dr\.|Prof\.)\s+[A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2}\b"
)

_UNSAFE_REGEX_PATTERN = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)[+*{]")


class PiiDetectionService:
    """Intelligent PII detection & reviewable redaction powered by Presidio, spaCy NER, custom regexes, and OCR."""

    def __init__(self, registry: ModelRegistry, ocr_service: Optional[OcrService] = None) -> None:
        self.registry = registry
        self.ocr_service = ocr_service or OcrService(registry)

    def detect(self, request: PiiDetectionRequest) -> PiiDetectionResponse:
        t0 = time.perf_counter()
        entities, backend = self._analyze_text(
            text=request.text,
            language=request.language,
            entities=request.entities,
            score_threshold=request.score_threshold,
            custom_identifiers=request.custom_identifiers,
            custom_patterns=request.custom_patterns,
            strategy="CATEGORY_LABEL",
            custom_placeholder=None,
        )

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
        entities, backend = self._analyze_text(
            text=request.text,
            language=request.language,
            entities=request.entities,
            score_threshold=request.score_threshold,
            custom_identifiers=request.custom_identifiers,
            custom_patterns=request.custom_patterns,
            strategy=request.strategy,
            custom_placeholder=request.custom_placeholder,
        )
        approved_entities = self._apply_user_review_filter(
            entities,
            approved_entity_ids=request.approved_entity_ids,
            excluded_entity_ids=request.excluded_entity_ids,
        )

        counts: dict[str, int] = {}
        for entity in approved_entities:
            counts[entity.entity_type] = counts.get(entity.entity_type, 0) + 1

        redacted_text = self._apply_redaction(
            request.text,
            approved_entities,
            strategy=request.strategy,
            custom_placeholder=request.custom_placeholder,
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return PiiRedactResponse(
            redacted_text=redacted_text,
            redaction_count=len(approved_entities),
            applied_strategy=request.strategy,
            entity_counts=counts,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def analyze_privacy(
        self,
        request: PrivacyAnalyzeRequest,
        *,
        uploaded_bytes: Optional[bytes] = None,
        uploaded_filename: Optional[str] = None,
        uploaded_content_type: Optional[str] = None,
    ) -> PrivacyAnalysisResponse:
        """Scan submitted text and/or OCR-extracted screenshot/document text locally without mutating evidence."""
        t0 = time.perf_counter()
        ocr_metadata: Optional[dict[str, Any]] = None
        ocr_text = ""

        if uploaded_bytes is not None:
            ocr_res = self.ocr_service.extract_from_bytes(
                uploaded_bytes,
                filename=uploaded_filename or request.filename,
                content_type=uploaded_content_type or request.content_type,
                preprocess_mode=request.preprocess_mode,
                min_confidence=request.min_ocr_confidence,
            )
            ocr_text = ocr_res.full_text
            ocr_metadata = {
                "detected_format": ocr_res.processing_metadata.detected_format,
                "source_kind": ocr_res.processing_metadata.source_kind,
                "sha256": ocr_res.processing_metadata.sha256,
                "original_file_modified": ocr_res.processing_metadata.original_file_modified,
                "region_count": ocr_res.region_count,
                "average_ocr_confidence": ocr_res.average_confidence,
                "extracted_char_length": len(ocr_text),
                "warnings": ocr_res.processing_metadata.warnings,
            }
        elif request.image_base64 or request.file_base64:
            encoded = request.file_base64 or request.image_base64 or ""
            ocr_res = self.ocr_service.extract_from_base64(
                encoded,
                filename=request.filename,
                content_type=request.content_type,
                preprocess_mode=request.preprocess_mode,
                min_confidence=request.min_ocr_confidence,
            )
            ocr_text = ocr_res.full_text
            ocr_metadata = {
                "detected_format": ocr_res.processing_metadata.detected_format,
                "source_kind": ocr_res.processing_metadata.source_kind,
                "sha256": ocr_res.processing_metadata.sha256,
                "original_file_modified": ocr_res.processing_metadata.original_file_modified,
                "region_count": ocr_res.region_count,
                "average_ocr_confidence": ocr_res.average_confidence,
                "extracted_char_length": len(ocr_text),
                "warnings": ocr_res.processing_metadata.warnings,
            }

        user_text = (request.text or "").strip()
        if user_text and ocr_text:
            combined_text = f"{user_text}\n\n[EXTRACTED EVIDENCE TEXT]\n{ocr_text}"
            source_kind: str = "text+ocr"
        elif ocr_text or ocr_metadata is not None:
            combined_text = ocr_text
            source_kind = (
                "document"
                if ocr_metadata and ocr_metadata.get("source_kind") == "document"
                else "ocr_image"
            )
        else:
            combined_text = user_text
            source_kind = "text"

        entities: list[PiiEntity] = []
        backend = self._backend_name()
        if combined_text:
            entities, backend = self._analyze_text(
                text=combined_text,
                language=request.language,
                entities=request.entities,
                score_threshold=request.score_threshold,
                custom_identifiers=request.custom_identifiers,
                custom_patterns=request.custom_patterns,
                strategy=request.strategy,
                custom_placeholder=request.custom_placeholder,
            )

        approved_entities = self._apply_user_review_filter(
            entities,
            approved_entity_ids=request.approved_entity_ids,
            excluded_entity_ids=request.excluded_entity_ids,
        )

        entity_counts: dict[str, int] = {}
        category_counts: dict[str, int] = {}
        for entity in entities:
            entity_counts[entity.entity_type] = entity_counts.get(entity.entity_type, 0) + 1
            category_counts[entity.category] = category_counts.get(entity.category, 0) + 1

        redacted_text = self._apply_redaction(
            combined_text,
            approved_entities,
            strategy=request.strategy,
            custom_placeholder=request.custom_placeholder,
        )

        suggestions = [
            RedactionSuggestion(
                entity_id=entity.id,
                entity_type=entity.entity_type,
                category=entity.category,
                original_preview=_safe_preview(entity.text),
                start=entity.start,
                end=entity.end,
                score=entity.score,
                suggested_replacement=entity.suggested_redaction,
                approved=entity.approved,
                reason=entity.rationale,
            )
            for entity in entities
        ]

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return PrivacyAnalysisResponse(
            has_pii=len(entities) > 0,
            total_entities=len(entities),
            entity_counts=entity_counts,
            category_counts=category_counts,
            entities=entities,
            redaction_suggestions=suggestions,
            redacted_text=redacted_text,
            redaction_count=len(approved_entities),
            applied_strategy=request.strategy,
            source_text=combined_text,
            source_kind=source_kind,  # type: ignore[arg-type]
            ocr_metadata=ocr_metadata,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def _analyze_text(
        self,
        *,
        text: str,
        language: str,
        entities: Optional[list[str]],
        score_threshold: float,
        custom_identifiers: list[str],
        custom_patterns: list[CustomIdentifierPattern],
        strategy: str,
        custom_placeholder: Optional[str],
    ) -> tuple[list[PiiEntity], str]:
        raw_entities: list[PiiEntity] = []
        allowed = {e.upper() for e in entities} if entities else None

        if self.registry.pii_analyzer is not None:
            results = self.registry.pii_analyzer.analyze(
                text=text,
                language=language,
                entities=entities,
                score_threshold=score_threshold,
            )
            backend = f"presidio:{self.registry.settings.spacy_model_name}"
            for r in results:
                raw_entities.append(
                    PiiEntity(
                        entity_type=r.entity_type,
                        category=_CATEGORY_MAP.get(r.entity_type, "OTHER"),
                        text=text[r.start : r.end],
                        start=r.start,
                        end=r.end,
                        score=round(float(r.score), 4),
                        score_supported=True,
                        confidence_level=_score_to_confidence(float(r.score)),
                        recognizer="presidio+spacy",
                        rationale=f"Detected by Microsoft Presidio ({r.entity_type}).",
                    )
                )
        else:
            backend = "regex-fallback"
            for entity_type, pattern, score, rationale in _FALLBACK_PATTERNS:
                if allowed is not None and entity_type not in allowed:
                    continue
                if score < score_threshold:
                    continue
                for match in pattern.finditer(text):
                    raw_entities.append(
                        PiiEntity(
                            entity_type=entity_type,
                            category=_CATEGORY_MAP.get(entity_type, "OTHER"),
                            text=match.group(0),
                            start=match.start(),
                            end=match.end(),
                            score=score,
                            score_supported=True,
                            confidence_level=_score_to_confidence(score),
                            recognizer="custom-regex-fallback",
                            rationale=rationale,
                        )
                    )

            if allowed is None or "PERSON" in allowed:
                for match in _HONORIFIC_PERSON_FALLBACK.finditer(text):
                    if 0.65 >= score_threshold:
                        raw_entities.append(
                            PiiEntity(
                                entity_type="PERSON",
                                category="PERSON_NAME",
                                text=match.group(0),
                                start=match.start(),
                                end=match.end(),
                                score=0.65,
                                score_supported=True,
                                confidence_level="MEDIUM",
                                recognizer="regex-honorific-person-fallback",
                                rationale="Matched honorific person-name fallback (full NER requires spaCy model).",
                            )
                        )

        # Always evaluate caller-supplied literal personal identifiers
        for literal in custom_identifiers:
            cleaned = literal.strip()
            if len(cleaned) < 2:
                continue
            if allowed is not None and "CUSTOM_IDENTIFIER" not in allowed:
                continue
            pattern = re.compile(rf"(?<!\w){re.escape(cleaned)}(?!\w)", re.IGNORECASE)
            for match in pattern.finditer(text):
                raw_entities.append(
                    PiiEntity(
                        entity_type="CUSTOM_IDENTIFIER",
                        category="CUSTOM_IDENTIFIER",
                        text=match.group(0),
                        start=match.start(),
                        end=match.end(),
                        score=0.95,
                        score_supported=True,
                        confidence_level="HIGH",
                        recognizer="custom-identifier",
                        rationale="Matched user-configured personal identifier.",
                    )
                )

        # Safely evaluate caller-supplied custom regex patterns
        for spec in custom_patterns:
            if allowed is not None and spec.label not in allowed:
                continue
            if spec.score < score_threshold:
                continue
            compiled = _compile_safe_regex(spec.pattern)
            for match in compiled.finditer(text):
                if not match.group(0):
                    continue
                raw_entities.append(
                    PiiEntity(
                        entity_type=spec.label,
                        category=_CATEGORY_MAP.get(spec.label, "CUSTOM_IDENTIFIER"),
                        text=match.group(0),
                        start=match.start(),
                        end=match.end(),
                        score=spec.score,
                        score_supported=True,
                        confidence_level=_score_to_confidence(spec.score),
                        recognizer="custom-regex",
                        rationale=f"Matched custom personal-identifier pattern '{spec.label}'.",
                    )
                )

        deduped = self._deduplicate_spans(raw_entities)
        for idx, entity in enumerate(deduped):
            entity.id = f"ent-{idx}"
            entity.suggested_redaction = _format_replacement(
                entity, strategy=strategy, custom_placeholder=custom_placeholder
            )
            entity.approved = True

        return deduped, backend

    @staticmethod
    def _apply_user_review_filter(
        entities: list[PiiEntity],
        *,
        approved_entity_ids: Optional[list[str]],
        excluded_entity_ids: list[str],
    ) -> list[PiiEntity]:
        excluded = set(excluded_entity_ids)
        approved_set = set(approved_entity_ids) if approved_entity_ids is not None else None
        selected: list[PiiEntity] = []
        for entity in entities:
            if entity.id in excluded:
                entity.approved = False
            elif approved_set is not None and entity.id not in approved_set:
                entity.approved = False
            else:
                entity.approved = True
                selected.append(entity)
        return selected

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
        if not entities or not text:
            return text

        output = text
        for entity in sorted(entities, key=lambda e: e.start, reverse=True):
            replacement = _format_replacement(
                entity, strategy=strategy, custom_placeholder=custom_placeholder
            )
            output = output[: entity.start] + replacement + output[entity.end :]
        return output

    def _backend_name(self) -> str:
        if self.registry.pii_analyzer is not None:
            return f"presidio:{self.registry.settings.spacy_model_name}"
        return "regex-fallback"


def _score_to_confidence(score: float) -> str:
    if score >= 0.85:
        return "HIGH"
    if score >= 0.6:
        return "MEDIUM"
    return "LOW"


def _safe_preview(value: str) -> str:
    if len(value) <= 4:
        return "*" * len(value)
    return f"{value[:2]}...{value[-2:]}"


def _format_replacement(
    entity: PiiEntity, *, strategy: str, custom_placeholder: str | None
) -> str:
    if strategy in {"MASK", "FULL_MASK"}:
        return "*" * max(3, len(entity.text))
    if strategy == "PARTIAL_MASK":
        if "@" in entity.text:
            local, domain = entity.text.split("@", 1)
            prefix = local[0] if local else "*"
            return f"{prefix}***@{domain}"
        if len(entity.text) > 4:
            return f"{'*' * (len(entity.text) - 4)}{entity.text[-4:]}"
        return "*" * len(entity.text)
    if strategy == "HASH":
        digest = hashlib.sha256(entity.text.encode("utf-8")).hexdigest()[:10]
        return f"[HASH:{digest}]"
    if strategy == "REPLACE":
        return custom_placeholder or "[REDACTED]"
    if strategy == "REMOVE":
        return ""
    return f"[{entity.entity_type}]"


def _compile_safe_regex(pattern: str) -> re.Pattern[str]:
    if _UNSAFE_REGEX_PATTERN.search(pattern):
        raise ValueError(
            "Unsafe custom regex pattern rejected (nested quantifiers risk backtracking DoS)."
        )
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid custom regex pattern: {exc}") from exc
