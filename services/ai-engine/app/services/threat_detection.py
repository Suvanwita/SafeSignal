from __future__ import annotations

import re
import time
from typing import Literal

from app.models.inference import chunk_text, run_in_inference_mode
from app.models.registry import ModelRegistry
from app.schemas.threat import ThreatDetectionRequest, ThreatDetectionResponse, ThreatSignal

_THREAT_PATTERNS: dict[str, list[str]] = {
    "physical violence threat": [
        "kill you",
        "slit your throat",
        "shoot you",
        "hurt you",
        "hunt you down",
        "break your",
        "outside your house",
    ],
    "extortion or blackmail": [
        "pay me or",
        "send money or",
        "leak your",
        "expose your photos",
        "release your nudes",
        "ransom",
        "blackmail",
    ],
    "doxxing or privacy threat": [
        "know where you live",
        "post your address",
        "leak your phone",
        "dox",
        "your home address",
    ],
    "stalking or surveillance": [
        "watching you",
        "following you",
        "outside your door",
        "tracking your location",
        "see you leaving",
    ],
}

_ACTIONS_BY_THREAT: dict[str, list[str]] = {
    "physical violence threat": [
        "Preserve raw screenshots and timestamps immediately.",
        "Contact local emergency services or law enforcement if there is imminent danger.",
    ],
    "extortion or blackmail": [
        "Do not send payments or engage with ransom demands.",
        "Preserve full message headers, payment identifiers, and submit a platform escalation report.",
    ],
    "doxxing or privacy threat": [
        "Redact personal addresses, phone numbers, and emails from public posts.",
        "Request emergency content takedown with the hosting platform.",
    ],
    "stalking or surveillance": [
        "Audit device location sharing and account login sessions.",
        "Document recurring sightings or contact timestamps in an incident timeline.",
    ],
}


class ThreatDetectionService:
    """Zero-shot Transformers threat detection combined with deterministic threat-pattern indicators."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def detect(self, request: ThreatDetectionRequest) -> ThreatDetectionResponse:
        t0 = time.perf_counter()
        pattern_hits = self._match_threat_patterns(request.text)

        if self.registry.threat_classifier is not None:
            scores, backend = self._predict_zero_shot(request.text, request.candidate_labels)
        else:
            scores, backend = self._predict_heuristic_fallback(
                request.text, request.candidate_labels, pattern_hits
            )

        signals: list[ThreatSignal] = []
        for label, score in scores.items():
            if "benign" in label.lower():
                continue
            hits = pattern_hits.get(label, [])
            boosted = min(1.0, score + (0.25 if hits else 0.0))
            if boosted >= request.threshold or hits:
                signals.append(
                    ThreatSignal(
                        category=label,
                        score=round(boosted, 4),
                        severity=self._score_to_severity(boosted),
                        matched_indicators=hits,
                    )
                )

        signals.sort(key=lambda item: item.score, reverse=True)

        if signals:
            overall_score = signals[0].score
            top_threat = signals[0].category
            threat_detected = True
        else:
            non_benign = [v for k, v in scores.items() if "benign" not in k.lower()]
            overall_score = max(non_benign, default=0.0)
            top_threat = "none"
            threat_detected = False

        risk_level = self._score_to_severity(overall_score) if threat_detected else "LOW"
        actions = _ACTIONS_BY_THREAT.get(
            top_threat,
            ["Continue monitoring and preserve evidence records with cryptographic hashes."],
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return ThreatDetectionResponse(
            threat_detected=threat_detected,
            risk_level=risk_level,
            overall_score=round(overall_score, 4),
            top_threat_type=top_threat,
            signals=signals,
            recommended_actions=actions,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def _predict_zero_shot(
        self, text: str, candidate_labels: list[str]
    ) -> tuple[dict[str, float], str]:
        chunks = chunk_text(text, max_chars=1200)
        best_scores: dict[str, float] = {label: 0.0 for label in candidate_labels}

        def _infer() -> list[dict]:
            return [
                self.registry.threat_classifier(chunk, candidate_labels=candidate_labels, multi_label=True)
                for chunk in chunks
            ]

        outputs = run_in_inference_mode(_infer)
        for out in outputs:
            for label, score in zip(out["labels"], out["scores"]):
                best_scores[label] = max(best_scores.get(label, 0.0), float(score))

        return best_scores, f"transformers:{self.registry.settings.threat_model_id}"

    def _predict_heuristic_fallback(
        self,
        text: str,
        candidate_labels: list[str],
        pattern_hits: dict[str, list[str]],
    ) -> tuple[dict[str, float], str]:
        scores: dict[str, float] = {}
        for label in candidate_labels:
            if "benign" in label.lower():
                scores[label] = 0.2 if pattern_hits else 0.8
            else:
                hits = pattern_hits.get(label, [])
                scores[label] = min(0.95, 0.1 + 0.35 * len(hits))
        return scores, "heuristic-pattern-fallback"

    @staticmethod
    def _match_threat_patterns(text: str) -> dict[str, list[str]]:
        lowered = text.lower()
        hits: dict[str, list[str]] = {}
        for category, phrases in _THREAT_PATTERNS.items():
            matched = [
                phrase for phrase in phrases if re.search(rf"\b{re.escape(phrase)}", lowered)
            ]
            if matched:
                hits[category] = matched
        return hits

    @staticmethod
    def _score_to_severity(score: float) -> Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        if score >= 0.85:
            return "CRITICAL"
        if score >= 0.65:
            return "HIGH"
        if score >= 0.45:
            return "MEDIUM"
        return "LOW"
