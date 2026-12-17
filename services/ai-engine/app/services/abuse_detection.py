from __future__ import annotations

import re
import time
from typing import Any, Literal

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.models.inference import chunk_text, run_in_inference_mode
from app.models.registry import ModelRegistry
from app.schemas.abuse import AbuseDetectionRequest, AbuseDetectionResponse, AbuseLabelScore

_LEXICAL_ABUSE_CUES: dict[str, list[str]] = {
    "HARASSMENT": ["harass", "stalking", "pathetic", "coward", "loser", "scum", "shut up", "worthless"],
    "HATE_SPEECH": ["subhuman", "vermin", "deport", "hate you people", "slur"],
    "CYBERBULLYING": ["nobody likes you", "kill yourself", "end yourself", "ugly freak", "humiliate"],
    "OBSCENITY": ["fuck", "bitch", "bastard", "whore", "slut", "asshole"],
}

_LABEL_TO_CATEGORY: dict[str, Literal["HARASSMENT", "HATE_SPEECH", "CYBERBULLYING", "INSULT", "OBSCENITY", "NONE"]] = {
    "toxic": "HARASSMENT",
    "severe_toxic": "HARASSMENT",
    "obscene": "OBSCENITY",
    "threat": "HARASSMENT",
    "insult": "INSULT",
    "identity_hate": "HATE_SPEECH",
}


class AbuseDetectionService:
    """Abuse and harassment detection powered by HuggingFace Transformers with scikit-learn fallback."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def detect(self, request: AbuseDetectionRequest) -> AbuseDetectionResponse:
        t0 = time.perf_counter()
        matched_cues = self._find_lexical_cues(request.text, request.custom_keywords)

        if self.registry.abuse_classifier is not None:
            labels, backend = self._predict_with_transformer(request.text, request.threshold)
        else:
            labels, backend = self._predict_with_sklearn_fallback(
                request.text, matched_cues, request.threshold
            )

        max_score = max((item.score for item in labels), default=0.0)
        if matched_cues and max_score < 0.55:
            max_score = min(0.85, max_score + 0.25)

        is_abusive = max_score >= request.threshold or len(matched_cues) >= 2
        primary_category = self._resolve_category(labels, matched_cues, is_abusive)
        severity = self._resolve_severity(max_score, len(matched_cues), is_abusive)
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return AbuseDetectionResponse(
            is_abusive=is_abusive,
            primary_category=primary_category,
            severity=severity,
            confidence=round(max_score, 4),
            labels=labels,
            matched_cues=matched_cues,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def _predict_with_transformer(
        self, text: str, threshold: float
    ) -> tuple[list[AbuseLabelScore], str]:
        chunks = chunk_text(text, max_chars=1200)
        aggregated: dict[str, float] = {}

        def _infer() -> list[Any]:
            return [self.registry.abuse_classifier(chunk) for chunk in chunks]

        raw_outputs = run_in_inference_mode(_infer)
        for output in raw_outputs:
            candidates = output[0] if output and isinstance(output[0], list) else output
            for entry in candidates:
                label = str(entry["label"]).lower()
                score = float(entry["score"])
                aggregated[label] = max(aggregated.get(label, 0.0), score)

        labels = [
            AbuseLabelScore(
                label=label,
                score=round(score, 4),
                flagged=score >= threshold,
            )
            for label, score in sorted(aggregated.items(), key=lambda kv: kv[1], reverse=True)
        ]
        return labels, f"transformers:{self.registry.settings.abuse_model_id}"

    def _predict_with_sklearn_fallback(
        self, text: str, matched_cues: list[str], threshold: float
    ) -> tuple[list[AbuseLabelScore], str]:
        corpus_docs = [" ".join(terms) for terms in _LEXICAL_ABUSE_CUES.values()]
        categories = list(_LEXICAL_ABUSE_CUES.keys())
        vectorizer = TfidfVectorizer(ngram_range=(1, 2), lowercase=True)
        matrix = vectorizer.fit_transform([text, *corpus_docs])
        sims = cosine_similarity(matrix[0:1], matrix[1:])[0]

        cue_boost = min(0.5, len(matched_cues) * 0.2)
        labels: list[AbuseLabelScore] = []
        for idx, cat in enumerate(categories):
            score = min(1.0, float(sims[idx]) * 1.4 + (cue_boost if any(c.startswith(cat) for c in matched_cues) else 0.0))
            labels.append(
                AbuseLabelScore(
                    label=cat.lower(),
                    score=round(score, 4),
                    flagged=score >= threshold,
                )
            )
        labels.sort(key=lambda item: item.score, reverse=True)
        return labels, "sklearn-tfidf-fallback"

    @staticmethod
    def _find_lexical_cues(text: str, custom_keywords: list[str]) -> list[str]:
        lowered = text.lower()
        found: list[str] = []
        for cat, phrases in _LEXICAL_ABUSE_CUES.items():
            for phrase in phrases:
                if re.search(rf"\b{re.escape(phrase)}\b", lowered):
                    found.append(f"{cat}:{phrase}")
        for kw in custom_keywords:
            cleaned = kw.strip().lower()
            if cleaned and re.search(rf"\b{re.escape(cleaned)}\b", lowered):
                found.append(f"CUSTOM:{cleaned}")
        return list(dict.fromkeys(found))[:20]

    @staticmethod
    def _resolve_category(
        labels: list[AbuseLabelScore],
        matched_cues: list[str],
        is_abusive: bool,
    ) -> Literal["HARASSMENT", "HATE_SPEECH", "CYBERBULLYING", "INSULT", "OBSCENITY", "NONE"]:
        if not is_abusive:
            return "NONE"
        if labels:
            top = labels[0].label.lower()
            if top in _LABEL_TO_CATEGORY:
                return _LABEL_TO_CATEGORY[top]
            upper = top.upper()
            if upper in {"HARASSMENT", "HATE_SPEECH", "CYBERBULLYING", "INSULT", "OBSCENITY"}:
                return upper  # type: ignore[return-value]
        for cue in matched_cues:
            prefix = cue.split(":", 1)[0]
            if prefix in {"HARASSMENT", "HATE_SPEECH", "CYBERBULLYING", "OBSCENITY"}:
                return prefix  # type: ignore[return-value]
        return "HARASSMENT"

    @staticmethod
    def _resolve_severity(
        score: float, cue_count: int, is_abusive: bool
    ) -> Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        if not is_abusive:
            return "NONE"
        if score >= 0.9 or (score >= 0.8 and cue_count >= 3):
            return "CRITICAL"
        if score >= 0.72 or cue_count >= 2:
            return "HIGH"
        if score >= 0.5:
            return "MEDIUM"
        return "LOW"
