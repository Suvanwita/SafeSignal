from __future__ import annotations

import re
import time
from typing import Any, Literal

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.models.inference import chunk_text, run_in_inference_mode
from app.models.registry import ModelRegistry
from app.schemas.abuse import (
    AbuseDetectionRequest,
    AbuseDetectionResponse,
    AbuseLabelScore,
    DetectedIndicator,
    IndicatorKey,
)

PrimaryCategory = Literal[
    "TOXIC_LANGUAGE",
    "INSULTS",
    "HARASSMENT",
    "THREAT_RELATED_LANGUAGE",
    "IDENTITY_BASED_ABUSE",
    "SEVERE_TOXICITY",
    "HATE_SPEECH",
    "CYBERBULLYING",
    "INSULT",
    "OBSCENITY",
    "NONE",
]

_MODEL_LABELS: tuple[str, ...] = (
    "toxic",
    "severe_toxic",
    "obscene",
    "threat",
    "insult",
    "identity_hate",
)

_INDICATOR_META: list[dict[str, Any]] = [
    {
        "key": "toxic_language",
        "name": "Toxic language",
        "category": "TOXIC_LANGUAGE",
        "source_labels": ["toxic"],
    },
    {
        "key": "insults",
        "name": "Insults",
        "category": "INSULTS",
        "source_labels": ["insult"],
    },
    {
        "key": "harassment",
        "name": "Harassment",
        "category": "HARASSMENT",
        "source_labels": [],
    },
    {
        "key": "threat_related_language",
        "name": "Threat-related language",
        "category": "THREAT_RELATED_LANGUAGE",
        "source_labels": ["threat"],
    },
    {
        "key": "identity_based_abuse",
        "name": "Identity-based abuse",
        "category": "IDENTITY_BASED_ABUSE",
        "source_labels": ["identity_hate"],
    },
    {
        "key": "severe_toxicity",
        "name": "Severe toxicity",
        "category": "SEVERE_TOXICITY",
        "source_labels": ["severe_toxic"],
    },
]

_LEXICAL_INDICATOR_CUES: dict[str, list[str]] = {
    "toxic_language": [
        "trash",
        "garbage",
        "toxic",
        "disgusting",
        "shut up",
        "shut your mouth",
        "sickening",
    ],
    "insults": [
        "idiot",
        "moron",
        "stupid",
        "pathetic",
        "loser",
        "worthless",
        "coward",
        "scum",
        "ugly freak",
        "imbecile",
    ],
    "harassment": [
        "harass",
        "harassing",
        "stalk",
        "stalking",
        "dox",
        "doxx",
        "leave me alone",
        "following me",
        "kept messaging",
        "won't stop",
        "ruin your life",
        "nobody likes you",
        "watch your back",
        "every day",
    ],
    "threat_related_language": [
        "kill you",
        "kill yourself",
        "end yourself",
        "hurt you",
        "find you",
        "hunt you",
        "destroy you",
        "beat you",
        "make you pay",
        "shoot",
        "stab",
    ],
    "identity_based_abuse": [
        "subhuman",
        "vermin",
        "go back to your country",
        "deport",
        "hate you people",
        "inferior race",
        "your kind",
    ],
    "severe_toxicity": [
        "drop dead",
        "kill yourself",
        "end yourself",
        "piece of filth",
        "cancer on",
    ],
    "obscene": [
        "fuck",
        "fucking",
        "bitch",
        "bastard",
        "whore",
        "slut",
        "asshole",
        "shit",
    ],
}

_LABEL_TO_LEXICON_KEY: dict[str, str] = {
    "toxic": "toxic_language",
    "severe_toxic": "severe_toxicity",
    "obscene": "obscene",
    "threat": "threat_related_language",
    "insult": "insults",
    "identity_hate": "identity_based_abuse",
}

_HARASSMENT_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    (
        "repeated/unwanted contact cue",
        re.compile(
            r"\b(?:won['’]t\s+stop|stop\s+contacting|leave\s+me\s+alone|keeps?\s+(?:calling|messaging|texting|following|harassing)|every\s+(?:single\s+)?day)\b",
            re.IGNORECASE,
        ),
        0.38,
    ),
    (
        "stalking or doxxing cue",
        re.compile(
            r"\b(?:stalk(?:ing|er)?|doxx?(?:ing|ed)?|leak\s+your\s+(?:address|number|photos)|know\s+where\s+you\s+live|follow(?:ing)?\s+you)\b",
            re.IGNORECASE,
        ),
        0.48,
    ),
    (
        "targeted intimidation cue",
        re.compile(
            r"\b(?:ruin\s+your\s+life|make\s+your\s+life\s+hell|watch\s+your\s+back|nobody\s+likes\s+you|you['’]?ll\s+regret\s+this)\b",
            re.IGNORECASE,
        ),
        0.45,
    ),
]

_REPORTED_OR_AMBIGUOUS_PATTERN = re.compile(
    r'(?:"[^"]{4,}"|\'[^\']{4,}\'|\b(?:allegedly|reportedly|quoted|quoting|wrote\s+to\s+me|sent\s+me|said\s+to\s+me|for\s+example|as\s+a\s+quote|transcript)\b)',
    re.IGNORECASE,
)

_SECOND_PERSON_PATTERN = re.compile(r"\b(?:you|your|you['’]re|yourself|u)\b", re.IGNORECASE)


class AbuseDetectionService:
    """Multi-label abuse indicator classification using unitary/toxic-bert with sklearn fallback."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def detect(self, request: AbuseDetectionRequest) -> AbuseDetectionResponse:
        t0 = time.perf_counter()
        text = request.text
        original_length = len(text)

        chunk_size = 1200
        overlap = 100
        all_chunks = chunk_text(text, max_chars=chunk_size, overlap=overlap)
        max_chunks = request.max_chunks or self.registry.settings.abuse_max_chunks
        truncated = len(all_chunks) > max_chunks
        chunks = all_chunks[:max_chunks]
        chunks_evaluated = max(1, len(chunks))

        if not truncated:
            evaluated_length = original_length
        else:
            step = max(1, chunk_size - overlap)
            evaluated_length = min(original_length, (chunks_evaluated - 1) * step + len(chunks[-1]))

        evaluated_text = text if not truncated else text[:evaluated_length]
        cues_by_bucket, matched_cues = self._find_lexical_cues(evaluated_text, request.custom_keywords)

        if self.registry.abuse_classifier is not None:
            raw_scores, backend = self._predict_with_transformer(chunks)
        else:
            raw_scores, backend = self._predict_with_sklearn_fallback(
                evaluated_text, cues_by_bucket
            )

        labels = self._build_label_scores(raw_scores, request)
        indicators = self._build_indicators(
            evaluated_text=evaluated_text,
            raw_scores=raw_scores,
            cues_by_bucket=cues_by_bucket,
            request=request,
        )

        detected_indicators = [ind.name for ind in indicators if ind.detected]
        max_indicator_score = max((ind.score for ind in indicators), default=0.0)
        max_label_score = max((lbl.score for lbl in labels), default=0.0)
        overall_confidence = round(max(max_indicator_score, max_label_score), 4)

        is_abusive = bool(detected_indicators) or any(lbl.flagged for lbl in labels)
        primary_category = self._resolve_category(indicators, labels, is_abusive)
        severity = self._resolve_severity(
            indicators=indicators,
            max_score=overall_confidence,
            cue_count=len(matched_cues),
            is_abusive=is_abusive,
        )
        explanations = self._build_explanations(
            indicators=indicators,
            truncated=truncated,
            chunks_evaluated=chunks_evaluated,
            total_chunks=len(all_chunks),
        )
        context_note = self._build_context_note(
            evaluated_text=evaluated_text,
            original_length=original_length,
            evaluated_length=evaluated_length,
            truncated=truncated,
            indicators=indicators,
        )

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return AbuseDetectionResponse(
            is_abusive=is_abusive,
            primary_category=primary_category,
            severity=severity,
            confidence=overall_confidence,
            labels=labels,
            indicators=indicators,
            detected_indicators=detected_indicators,
            explanations=explanations,
            matched_cues=matched_cues,
            chunks_evaluated=chunks_evaluated,
            truncated=truncated,
            original_length=original_length,
            evaluated_length=evaluated_length,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
            context_note=context_note,
        )

    def _predict_with_transformer(self, chunks: list[str]) -> tuple[dict[str, float], str]:
        aggregated: dict[str, float] = {label: 0.0 for label in _MODEL_LABELS}

        def _infer() -> list[Any]:
            return [self.registry.abuse_classifier(chunk) for chunk in chunks]

        raw_outputs = run_in_inference_mode(_infer)
        for output in raw_outputs:
            candidates = output[0] if output and isinstance(output[0], list) else output
            for entry in candidates:
                label = str(entry["label"]).lower()
                score = max(0.0, min(1.0, float(entry["score"])))
                aggregated[label] = max(aggregated.get(label, 0.0), score)

        return aggregated, f"transformers:{self.registry.settings.abuse_model_id}"

    def _predict_with_sklearn_fallback(
        self,
        text: str,
        cues_by_bucket: dict[str, list[str]],
    ) -> tuple[dict[str, float], str]:
        corpus_docs = [
            " ".join(_LEXICAL_INDICATOR_CUES[_LABEL_TO_LEXICON_KEY[label]])
            for label in _MODEL_LABELS
        ]
        vectorizer = TfidfVectorizer(ngram_range=(1, 2), lowercase=True)
        matrix = vectorizer.fit_transform([text, *corpus_docs])
        sims = cosine_similarity(matrix[0:1], matrix[1:])[0]

        scores: dict[str, float] = {}
        for idx, label in enumerate(_MODEL_LABELS):
            bucket = _LABEL_TO_LEXICON_KEY[label]
            matched = cues_by_bucket.get(bucket, [])
            cue_boost = min(0.65, len(matched) * 0.34)
            score = min(1.0, float(sims[idx]) * 1.15 + cue_boost)
            scores[label] = round(score, 4)

        # Severe toxicity or threat cues naturally co-occur with general toxicity in fallback mode
        if scores["severe_toxic"] > scores["toxic"] or scores["threat"] >= 0.55 or scores["identity_hate"] >= 0.55:
            scores["toxic"] = round(
                max(scores["toxic"], min(0.95, max(scores["severe_toxic"], scores["threat"], scores["identity_hate"]) * 0.85)),
                4,
            )

        return scores, "sklearn-tfidf-fallback"

    def _resolve_threshold(
        self,
        key: str,
        request: AbuseDetectionRequest,
        source_labels: list[str] | None = None,
    ) -> float:
        key_lower = key.lower()
        if key_lower in request.thresholds:
            return request.thresholds[key_lower]
        for label in source_labels or []:
            if label.lower() in request.thresholds:
                return request.thresholds[label.lower()]
        if request.threshold is not None:
            return request.threshold
        defaults = self.registry.settings.abuse_indicator_thresholds
        if key_lower in defaults:
            return defaults[key_lower]
        return self.registry.settings.abuse_default_threshold

    def _build_label_scores(
        self,
        raw_scores: dict[str, float],
        request: AbuseDetectionRequest,
    ) -> list[AbuseLabelScore]:
        label_items: list[AbuseLabelScore] = []
        for label, score in sorted(raw_scores.items(), key=lambda kv: kv[1], reverse=True):
            mapped_indicator = _LABEL_TO_LEXICON_KEY.get(label, label)
            threshold = self._resolve_threshold(label, request, [mapped_indicator])
            label_items.append(
                AbuseLabelScore(
                    label=label,
                    score=round(score, 4),
                    threshold=round(threshold, 4),
                    flagged=score >= threshold,
                )
            )
        return label_items

    def _build_indicators(
        self,
        evaluated_text: str,
        raw_scores: dict[str, float],
        cues_by_bucket: dict[str, list[str]],
        request: AbuseDetectionRequest,
    ) -> list[DetectedIndicator]:
        indicators: list[DetectedIndicator] = []
        for meta in _INDICATOR_META:
            key: IndicatorKey = meta["key"]
            name: str = meta["name"]
            source_labels: list[str] = list(meta["source_labels"])
            threshold = self._resolve_threshold(key, request, source_labels)
            cues = list(cues_by_bucket.get(key, []))

            if key == "harassment":
                score, harassment_cues = self._score_harassment_indicator(
                    evaluated_text=evaluated_text,
                    raw_scores=raw_scores,
                    lexical_cues=cues,
                    custom_cues=cues_by_bucket.get("custom", []),
                )
                cues = harassment_cues
            else:
                model_score = max((raw_scores.get(lbl, 0.0) for lbl in source_labels), default=0.0)
                score = round(min(1.0, max(0.0, model_score)), 4)

            detected = score >= threshold
            explanation = self._explain_indicator(
                key=key,
                name=name,
                score=score,
                threshold=threshold,
                detected=detected,
                source_labels=source_labels,
                raw_scores=raw_scores,
                matched_cues=cues,
            )
            indicators.append(
                DetectedIndicator(
                    key=key,
                    name=name,
                    score=score,
                    threshold=round(threshold, 4),
                    detected=detected,
                    source_labels=source_labels,
                    matched_cues=cues,
                    explanation=explanation,
                )
            )
        return indicators

    @staticmethod
    def _score_harassment_indicator(
        evaluated_text: str,
        raw_scores: dict[str, float],
        lexical_cues: list[str],
        custom_cues: list[str],
    ) -> tuple[float, list[str]]:
        """Compute targeted harassment indicator independently of standalone toxicity.

        Toxicity alone does NOT imply harassment; targeted/persistent contact,
        stalking/doxxing, or directed intimidation cues are required.
        """
        pattern_score = 0.0
        matched_signals = list(lexical_cues)
        for cue_label, pattern, weight in _HARASSMENT_PATTERNS:
            if pattern.search(evaluated_text):
                pattern_score += weight
                if cue_label not in matched_signals:
                    matched_signals.append(cue_label)

        lexical_score = min(0.55, len(lexical_cues) * 0.28)
        custom_score = min(0.35, len(custom_cues) * 0.25)

        has_second_person = bool(_SECOND_PERSON_PATTERN.search(evaluated_text))
        directed_hostility = max(raw_scores.get("insult", 0.0), raw_scores.get("threat", 0.0))
        corroboration = 0.0
        if has_second_person and (matched_signals or custom_cues) and directed_hostility >= 0.4:
            corroboration = min(0.25, directed_hostility * 0.3)

        score = round(min(1.0, pattern_score + lexical_score + custom_score + corroboration), 4)
        return score, matched_signals[:10]

    @staticmethod
    def _explain_indicator(
        key: IndicatorKey,
        name: str,
        score: float,
        threshold: float,
        detected: bool,
        source_labels: list[str],
        raw_scores: dict[str, float],
        matched_cues: list[str],
    ) -> str:
        label_detail = (
            ", ".join(f"{lbl}={raw_scores.get(lbl, 0.0):.2f}" for lbl in source_labels)
            if source_labels
            else "targeted-pattern heuristics"
        )
        cue_detail = f"; matched cues: {', '.join(matched_cues[:4])}" if matched_cues else ""

        if detected:
            if key == "harassment":
                return (
                    f"{name} indicator flagged ({score:.2f} >= {threshold:.2f}) based on {label_detail}"
                    f"{cue_detail}. Indicator only: requires context and does not prove harassment or guilt."
                )
            return (
                f"{name} indicator flagged ({score:.2f} >= {threshold:.2f}) from {label_detail}"
                f"{cue_detail}. Automated language score only; not a determination of guilt."
            )

        borderline_floor = max(0.25, threshold - 0.15)
        if score >= borderline_floor:
            return (
                f"{name} is borderline/ambiguous ({score:.2f} < {threshold:.2f}) from {label_detail}"
                f"{cue_detail}; human context review recommended."
            )

        return f"{name} remained below threshold ({score:.2f} < {threshold:.2f}) from {label_detail}."

    @staticmethod
    def _find_lexical_cues(
        text: str, custom_keywords: list[str]
    ) -> tuple[dict[str, list[str]], list[str]]:
        lowered = text.lower()
        by_bucket: dict[str, list[str]] = {k: [] for k in [*_LEXICAL_INDICATOR_CUES.keys(), "custom"]}
        flat_found: list[str] = []

        for bucket, phrases in _LEXICAL_INDICATOR_CUES.items():
            for phrase in phrases:
                if re.search(rf"\b{re.escape(phrase)}\b", lowered):
                    by_bucket[bucket].append(phrase)
                    flat_found.append(f"{bucket.upper()}:{phrase}")

        for kw in custom_keywords:
            cleaned = kw.strip().lower()
            if cleaned and re.search(rf"\b{re.escape(cleaned)}\b", lowered):
                by_bucket["custom"].append(cleaned)
                flat_found.append(f"CUSTOM:{cleaned}")

        return by_bucket, list(dict.fromkeys(flat_found))[:20]

    @staticmethod
    def _resolve_category(
        indicators: list[DetectedIndicator],
        labels: list[AbuseLabelScore],
        is_abusive: bool,
    ) -> PrimaryCategory:
        if not is_abusive:
            return "NONE"

        key_to_cat: dict[str, PrimaryCategory] = {
            meta["key"]: meta["category"] for meta in _INDICATOR_META
        }
        detected = [ind for ind in indicators if ind.detected]
        if detected:
            top_ind = max(detected, key=lambda item: item.score)
            return key_to_cat.get(top_ind.key, "TOXIC_LANGUAGE")

        flagged_labels = [lbl for lbl in labels if lbl.flagged]
        if flagged_labels and flagged_labels[0].label == "obscene":
            return "OBSCENITY"
        return "TOXIC_LANGUAGE"

    @staticmethod
    def _resolve_severity(
        indicators: list[DetectedIndicator],
        max_score: float,
        cue_count: int,
        is_abusive: bool,
    ) -> Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        if not is_abusive:
            return "NONE"

        severe_or_threat = any(
            ind.detected and ind.key in {"severe_toxicity", "threat_related_language"}
            for ind in indicators
        )
        if max_score >= 0.9 or (severe_or_threat and max_score >= 0.8) or (max_score >= 0.82 and cue_count >= 3):
            return "CRITICAL"
        if max_score >= 0.72 or (severe_or_threat and max_score >= 0.65) or cue_count >= 2:
            return "HIGH"
        if max_score >= 0.5:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _build_explanations(
        indicators: list[DetectedIndicator],
        truncated: bool,
        chunks_evaluated: int,
        total_chunks: int,
    ) -> list[str]:
        explanations: list[str] = [ind.explanation for ind in indicators if ind.detected]
        if not explanations:
            borderline = [
                ind.explanation
                for ind in indicators
                if "borderline/ambiguous" in ind.explanation
            ]
            if borderline:
                explanations.extend(borderline)
            else:
                explanations.append(
                    "No abuse indicators exceeded configured thresholds across evaluated text."
                )

        if truncated:
            explanations.append(
                f"Text truncated to {chunks_evaluated} of {total_chunks} chunks to preserve CPU latency bounds."
            )
        return explanations

    @staticmethod
    def _build_context_note(
        evaluated_text: str,
        original_length: int,
        evaluated_length: int,
        truncated: bool,
        indicators: list[DetectedIndicator],
    ) -> str | None:
        notes: list[str] = []
        if truncated:
            notes.append(
                f"Evaluated first {evaluated_length} of {original_length} characters; review remaining text separately."
            )
        if _REPORTED_OR_AMBIGUOUS_PATTERN.search(evaluated_text):
            notes.append(
                "Detected quoted, reported, or potentially ambiguous phrasing; verify whether language is first-hand abuse or a witness/incident quote."
            )
        if any(ind.detected and ind.key == "toxic_language" for ind in indicators) and not any(
            ind.detected and ind.key == "harassment" for ind in indicators
        ):
            notes.append(
                "Toxicity indicator is present without targeted harassment indicators; toxic language alone does not establish harassment."
            )
        return " ".join(notes) if notes else None
