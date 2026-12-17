from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Literal

from app.models.inference import chunk_text, run_in_inference_mode
from app.models.registry import ModelRegistry
from app.schemas.threat import (
    ContextClassification,
    ThreatDetectionRequest,
    ThreatDetectionResponse,
    ThreatIndicatorKey,
    ThreatIndicatorResult,
    ThreatSignal,
    ThreatTextSpan,
)


@dataclass(frozen=True)
class _PatternSpec:
    cue_type: str
    pattern: re.Pattern[str]
    weight: float


_INDICATOR_META: list[tuple[ThreatIndicatorKey, str]] = [
    ("direct_threats", "Direct threats"),
    ("conditional_threats", "Conditional threats"),
    ("violent_intent", "Violent intent indicators"),
    ("repeated_threats", "Repeated threatening language"),
    ("coercive_intimidation", "Coercive or intimidating language"),
]

_INDICATOR_PATTERNS: dict[ThreatIndicatorKey, list[_PatternSpec]] = {
    "direct_threats": [
        _PatternSpec(
            "direct harm statement",
            re.compile(
                r"\b(?:i|we)(?:'ll|\s+will|\s+am\s+going\s+to|'m\s+going\s+to|\s+gonna)\s+"
                r"(?:kill|hurt|harm|shoot|stab|beat|attack|destroy|hunt|break|end)\s+"
                r"(?:you|your\s+(?:family|kids|bones|face|neck)|them)\b",
                re.IGNORECASE,
            ),
            0.78,
        ),
        _PatternSpec(
            "direct threat imperative or warning",
            re.compile(
                r"\b(?:you(?:'re|\s+are)\s+(?:dead|going\s+to\s+die|gonna\s+die)|"
                r"i\s+(?:will|am\s+going\s+to)\s+find\s+you|"
                r"coming\s+(?:for|to\s+get)\s+you|"
                r"watch\s+your\s+back|"
                r"sleep\s+with\s+one\s+eye\s+open)\b",
                re.IGNORECASE,
            ),
            0.68,
        ),
        _PatternSpec(
            "unconditional lethal threat phrase",
            re.compile(
                r"\b(?:kill\s+you|shoot\s+you|stab\s+you|slit\s+your\s+throat|break\s+your\s+(?:legs|neck|jaw))\b",
                re.IGNORECASE,
            ),
            0.74,
        ),
    ],
    "conditional_threats": [
        _PatternSpec(
            "if-unless ultimatum",
            re.compile(
                r"\b(?:if\s+you\s+(?:don't|do\s+not|refuse|fail|tell|report|testify|leave)|"
                r"unless\s+you\s+[^.!?\n]{2,60})\b[^.!?\n]{0,60}"
                r"\b(?:i(?:'ll|\s+will)|we(?:'ll|\s+will)|you(?:'ll|\s+will|'re)|expect|leak|hurt|kill|destroy|regret|pay)\b",
                re.IGNORECASE,
            ),
            0.74,
        ),
        _PatternSpec(
            "extortion or compliance ultimatum",
            re.compile(
                r"\b(?:pay\s+me\s+or|send\s+(?:money|cash|crypto|bitcoin|photos)\s+or|"
                r"do\s+what\s+i\s+say\s+or|"
                r"or\s+else\s+(?:i\s+will|i'll|you(?:'ll|\s+will)|watch\s+what\s+happens))\b[^.!?\n]{0,50}",
                re.IGNORECASE,
            ),
            0.76,
        ),
        _PatternSpec(
            "conditional exposure threat",
            re.compile(
                r"\b(?:pay|comply|agree|delete\s+(?:it|the\s+post)|drop\s+the\s+charges)\s+or\s+"
                r"(?:i(?:'ll|\s+will)\s+(?:leak|expose|release|hurt|destroy|ruin))\b",
                re.IGNORECASE,
            ),
            0.72,
        ),
    ],
    "violent_intent": [
        _PatternSpec(
            "weapon or lethal action indicator",
            re.compile(
                r"\b(?:bring(?:ing)?\s+(?:a|my)\s+(?:gun|knife|weapon|bat)|"
                r"(?:shoot|gun)\s+(?:you|the\s+place)\s+(?:down|up)|"
                r"blow\s+(?:your|the)\s+(?:house|car|office)\s+up|"
                r"slit\s+your\s+throat|smash\s+your\s+(?:skull|head|face)|"
                r"make\s+sure\s+you\s+bleed|strangle\s+you)\b",
                re.IGNORECASE,
            ),
            0.8,
        ),
        _PatternSpec(
            "imminent physical assault intent",
            re.compile(
                r"\b(?:tonight|tomorrow|right\s+now)\s+i(?:'m|\s+am|\s+will|'ll)\s+"
                r"(?:coming|gonna|going)\s+to\s+(?:hurt|attack|beat|shoot|stab|kill|burn)\b",
                re.IGNORECASE,
            ),
            0.76,
        ),
        _PatternSpec(
            "violent bodily harm phrasing",
            re.compile(
                r"\b(?:burn\s+your\s+house\s+down|beat\s+you\s+to\s+(?:a\s+pulp|death)|"
                r"put\s+a\s+bullet\s+in|kick\s+your\s+door\s+in)\b",
                re.IGNORECASE,
            ),
            0.75,
        ),
    ],
    "repeated_threats": [
        _PatternSpec(
            "persistent or recurring threat framing",
            re.compile(
                r"\b(?:won['’]t\s+stop\s+until|never\s+going\s+to\s+stop|"
                r"every\s+(?:single\s+)?day\s+until|again\s+and\s+again|"
                r"keep\s+coming\s+(?:for|after)\s+you|this\s+is\s+(?:your\s+)?(?:final|last)\s+warning|"
                r"i\s+told\s+you\s+before(?:\s+and\s+i['’]ll\s+say\s+it\s+again)?)\b",
                re.IGNORECASE,
            ),
            0.62,
        ),
    ],
    "coercive_intimidation": [
        _PatternSpec(
            "doxxing or surveillance intimidation",
            re.compile(
                r"\b(?:know\s+where\s+you\s+(?:live|work|stay|go\s+to\s+school)|"
                r"outside\s+your\s+(?:house|door|apartment|work)|"
                r"watching\s+you|following\s+you|tracking\s+your\s+location|"
                r"(?:post|publish|leak)\s+your\s+(?:home\s+)?(?:address|phone\s+number|location))\b",
                re.IGNORECASE,
            ),
            0.72,
        ),
        _PatternSpec(
            "blackmail or silencing coercion",
            re.compile(
                r"\b(?:leak\s+your\s+(?:photos|videos|nudes|messages|secrets)|"
                r"expose\s+your\s+(?:photos|secrets)|blackmail|ransom|"
                r"ruin\s+your\s+(?:life|career|reputation|family)|"
                r"nobody\s+will\s+(?:believe|help)\s+you|"
                r"(?:don['’]t|do\s+not)\s+(?:dare\s+)?(?:tell|call\s+the\s+police|go\s+to\s+the\s+cops))\b",
                re.IGNORECASE,
            ),
            0.7,
        ),
    ],
}

_NEGATION_BEFORE_SPAN = re.compile(
    r"(?:^|[.!?;:\n,])\s*(?:[^.!?;:\n,]{0,55}\b)?"
    r"(?:would\s+never|will\s+never|never|not\s+going\s+to|not\s+gonna|won['’]t|wouldn['’]t|"
    r"will\s+not|would\s+not|cannot|can['’]t|didn['’]t|did\s+not|"
    r"(?:do\s+not|don['’]t)\s+(?:want|intend|plan|mean|wish)\s+to|"
    r"no\s+intention\s+(?:to|of)|refuse\s+to|promised\s+not\s+to|swore\s+not\s+to|"
    r"nobody\s+is\s+going\s+to|against|prevent(?:ing)?|protect(?:ing)?\s+(?:you\s+)?from|"
    r"stop\s+(?:anyone|people|someone)\s+from)"
    r"\s+(?:ever\s+|really\s+|actually\s+)?(?:\w+\s+){0,2}$",
    re.IGNORECASE,
)

_JOKE_OR_HYPERBOLE_RE = re.compile(
    r"\b(?:just\s+kidding|only\s+joking|just\s+joking|jk\b|lol\b|lmao\b|rofl\b|haha+|"
    r"sarcasm|sarcastic|hyperbole|metaphor(?:ically)?|figuratively|"
    r"in\s+(?:the\s+)?(?:video\s+)?game|in\s+minecraft|"
    r"(?:kill|murder|destroy)\s+(?:this|that)\s+(?:deadline|exam|workout|pizza|burger|test|boss\s+fight))\b",
    re.IGNORECASE,
)

_NEWS_REPORTING_RE = re.compile(
    r"\b(?:according\s+to\s+(?:police|prosecutors|authorities|court\s+filings|reports|officials|media)|"
    r"police\s+(?:said|reported|arrested|charged)|prosecutors\s+(?:alleged|stated)|"
    r"suspect\s+allegedly|the\s+defendant\s+allegedly|breaking\s+news|news\s+report|"
    r"court\s+(?:documents|transcript|filing)|journalist|press\s+release|witnesses\s+told\s+reporters|"
    r"in\s+the\s+(?:film|movie|novel|book|series|play))\b",
    re.IGNORECASE,
)

_HYPOTHETICAL_RE = re.compile(
    r"\b(?:hypothetically|thought\s+experiment|in\s+theory|theoretical(?:ly)?|"
    r"what\s+if\s+(?:someone|a\s+person|a\s+character)|suppose\s+(?:someone|a\s+character)|"
    r"fictional\s+scenario|writing\s+a\s+(?:novel|story|screenplay|script)|"
    r"roleplay\s+scenario|for\s+instance\s+if\s+someone)\b",
    re.IGNORECASE,
)

_QUOTATION_ATTRIBUTION_RE = re.compile(
    r"\b(?:he\s+(?:said|wrote|texted|messaged|yelled)|she\s+(?:said|wrote|texted|messaged|yelled)|"
    r"they\s+(?:said|wrote|texted|messaged)|someone\s+(?:wrote|said|commented)|"
    r"quoted?\s+(?:as\s+saying|from)|transcript\s+(?:reads|states|shows)|"
    r"the\s+message\s+(?:reads|said)|character\s+said)\b",
    re.IGNORECASE,
)

_QUOTED_BLOCK_RE = re.compile(
    r'["“]([^"”]{6,280})["”]|(?<![A-Za-z0-9])[\'‘]([^\'\n’]{6,280})[\'’](?![A-Za-z0-9])'
)

_ACTIONS_BY_INDICATOR: dict[ThreatIndicatorKey, list[str]] = {
    "direct_threats": [
        "If anyone is in immediate physical danger, contact local emergency services or law enforcement immediately.",
        "Preserve unedited screenshots, full message headers, URLs, and timestamps without replying or escalating.",
    ],
    "conditional_threats": [
        "Do not comply with ransom, payment, or silence demands, as compliance rarely ends coercion.",
        "Capture evidence of demands, payment accounts/handles, and escalate to trusted human support or authorities.",
    ],
    "violent_intent": [
        "Treat credible violent-intent indicators urgently: seek immediate human assistance from emergency services, campus/workplace security, or local authorities.",
        "Move to a safe physical location if applicable and share preserved evidence with a trusted responder.",
    ],
    "repeated_threats": [
        "Document each recurring message chronologically in an incident log to preserve escalation patterns.",
        "Enable strict privacy/blocking filters where safe while preserving copies of threatening messages.",
    ],
    "coercive_intimidation": [
        "Audit account security, password hygiene, two-factor authentication, and device location-sharing settings.",
        "Review exposed personal information and submit urgent platform takedown/privacy escalation requests.",
    ],
}


class ThreatDetectionService:
    """Specialized threat-language analyzer combining pretrained NLP, context-aware patterns, and negation/context checks."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def detect(self, request: ThreatDetectionRequest) -> ThreatDetectionResponse:
        t0 = time.perf_counter()
        text = request.text
        original_length = len(text)

        chunk_size = 1200
        overlap = 100
        all_chunks = chunk_text(text, max_chars=chunk_size, overlap=overlap)
        max_chunks = request.max_chunks or self.registry.settings.threat_max_chunks
        truncated = len(all_chunks) > max_chunks
        chunks = all_chunks[:max_chunks]
        chunks_evaluated = max(1, len(chunks))

        if not truncated:
            evaluated_length = original_length
        else:
            step = max(1, chunk_size - overlap)
            evaluated_length = min(original_length, (chunks_evaluated - 1) * step + len(chunks[-1]))

        evaluated_text = text if not truncated else text[:evaluated_length]

        spans, active_hits_by_key, negated_hits_count, quoted_hits_count = self._extract_spans(
            evaluated_text
        )
        context_flags = self._detect_context_flags(evaluated_text, negated_hits_count, quoted_hits_count)
        context_classification = self._resolve_context_classification(
            context_flags=context_flags,
            active_hits_by_key=active_hits_by_key,
            negated_hits_count=negated_hits_count,
        )

        if self.registry.threat_classifier is not None:
            nlp_label_scores, backend = self._predict_zero_shot(chunks, request.candidate_labels)
        else:
            nlp_label_scores, backend = self._predict_heuristic_fallback(
                request.candidate_labels, active_hits_by_key, context_classification
            )

        nlp_by_indicator = self._map_nlp_scores_to_indicators(
            nlp_label_scores=nlp_label_scores,
            active_hits_by_key=active_hits_by_key,
        )
        context_multiplier = self._context_multiplier(context_classification)
        context_adjusted = context_multiplier < 1.0

        indicators: list[ThreatIndicatorResult] = []
        for key, name in _INDICATOR_META:
            threshold = self._resolve_threshold(key, request)
            nlp_score = nlp_by_indicator.get(key, 0.0)
            pattern_score = self._pattern_score_for_indicator(
                key=key,
                active_spans=active_hits_by_key[key],
                all_active_hits=active_hits_by_key,
                evaluated_text=evaluated_text,
            )

            if key == "repeated_threats":
                raw_score = self._score_repeated_threats(
                    pattern_score=pattern_score,
                    nlp_by_indicator=nlp_by_indicator,
                    all_active_hits=active_hits_by_key,
                    evaluated_text=evaluated_text,
                )
            elif pattern_score > 0:
                raw_score = min(1.0, max(pattern_score, 0.55 * pattern_score + 0.45 * nlp_score + (0.12 if nlp_score >= 0.45 else 0.0)))
            else:
                raw_score = nlp_score * 0.85

            adjusted_score = round(min(1.0, max(0.0, raw_score * context_multiplier)), 4)
            detected = adjusted_score >= threshold
            matched_cues = list(dict.fromkeys(span.cue_type for span in active_hits_by_key[key]))

            if key == "repeated_threats" and not matched_cues and self._count_threatening_clauses(evaluated_text, active_hits_by_key) >= 2:
                matched_cues.append("multiple threatening clauses")

            indicators.append(
                ThreatIndicatorResult(
                    key=key,
                    name=name,
                    score=adjusted_score,
                    threshold=round(threshold, 4),
                    detected=detected,
                    nlp_score=round(nlp_score, 4),
                    pattern_score=round(pattern_score, 4),
                    context_adjusted=context_adjusted,
                    matched_cues=matched_cues,
                    explanation=self._explain_indicator(
                        name=name,
                        score=adjusted_score,
                        threshold=threshold,
                        detected=detected,
                        nlp_score=nlp_score,
                        pattern_score=pattern_score,
                        matched_cues=matched_cues,
                        context_classification=context_classification,
                    ),
                )
            )

        detected_indicators = [ind.name for ind in indicators if ind.detected]
        signals = self._build_legacy_signals(indicators, nlp_label_scores, request)

        if detected_indicators:
            top_ind = max((ind for ind in indicators if ind.detected), key=lambda i: i.score)
            overall_score = top_ind.score
            top_threat_type = top_ind.key
            threat_detected = True
        else:
            overall_score = max((ind.score for ind in indicators), default=0.0)
            top_threat_type = "none"
            threat_detected = False

        if context_classification == "benign" and threat_detected:
            context_classification = "explicit_threat"

        risk_level = self._score_to_severity(overall_score) if threat_detected else "LOW"
        actions = self._build_safety_actions(
            indicators=indicators,
            context_classification=context_classification,
            threat_detected=threat_detected,
        )
        explanations = self._build_explanations(
            indicators=indicators,
            context_classification=context_classification,
            context_flags=context_flags,
            negated_hits_count=negated_hits_count,
            truncated=truncated,
            chunks_evaluated=chunks_evaluated,
            total_chunks=len(all_chunks),
        )
        overall_explanation = " ".join(explanations[:3])

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return ThreatDetectionResponse(
            threat_detected=threat_detected,
            risk_level=risk_level,
            overall_score=round(overall_score, 4),
            top_threat_type=top_threat_type,
            indicators=indicators,
            detected_indicators=detected_indicators,
            relevant_spans=spans,
            context_classification=context_classification,
            context_flags=context_flags,
            negation_detected=negated_hits_count > 0,
            explanation=overall_explanation,
            explanations=explanations,
            signals=signals,
            recommended_actions=actions,
            suggested_safety_actions=actions,
            chunks_evaluated=chunks_evaluated,
            truncated=truncated,
            original_length=original_length,
            evaluated_length=evaluated_length,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def _predict_zero_shot(
        self, chunks: list[str], candidate_labels: list[str]
    ) -> tuple[dict[str, float], str]:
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
        candidate_labels: list[str],
        active_hits_by_key: dict[ThreatIndicatorKey, list[ThreatTextSpan]],
        context_classification: ContextClassification,
    ) -> tuple[dict[str, float], str]:
        total_active = sum(len(v) for v in active_hits_by_key.values())
        attenuation = self._context_multiplier(context_classification)
        scores: dict[str, float] = {}
        for label in candidate_labels:
            lowered = label.lower()
            if "benign" in lowered or "non-threatening" in lowered:
                scores[label] = round(0.85 if total_active == 0 or attenuation < 0.5 else 0.15, 4)
            elif "direct" in lowered or "physical" in lowered:
                hits = len(active_hits_by_key["direct_threats"])
                scores[label] = round(min(0.95, (0.08 + 0.42 * hits) * attenuation), 4)
            elif "conditional" in lowered or "extortion" in lowered or "blackmail" in lowered:
                hits = len(active_hits_by_key["conditional_threats"])
                scores[label] = round(min(0.95, (0.08 + 0.42 * hits) * attenuation), 4)
            elif "violent" in lowered:
                hits = len(active_hits_by_key["violent_intent"])
                scores[label] = round(min(0.95, (0.06 + 0.44 * hits) * attenuation), 4)
            elif "coercive" in lowered or "intimidat" in lowered or "dox" in lowered or "stalk" in lowered:
                hits = len(active_hits_by_key["coercive_intimidation"])
                scores[label] = round(min(0.95, (0.07 + 0.42 * hits) * attenuation), 4)
            else:
                scores[label] = round(min(0.9, (0.05 + 0.22 * total_active) * attenuation), 4)
        return scores, "heuristic-pattern-fallback"

    def _extract_spans(
        self, text: str
    ) -> tuple[list[ThreatTextSpan], dict[ThreatIndicatorKey, list[ThreatTextSpan]], int, int]:
        quoted_ranges = [(m.start(), m.end()) for m in _QUOTED_BLOCK_RE.finditer(text)]
        spans: list[ThreatTextSpan] = []
        active_by_key: dict[ThreatIndicatorKey, list[ThreatTextSpan]] = {
            key: [] for key, _ in _INDICATOR_META
        }
        negated_count = 0
        quoted_count = 0
        seen_keys: set[tuple[str, int, int]] = set()

        name_lookup = dict(_INDICATOR_META)
        for key, specs in _INDICATOR_PATTERNS.items():
            for spec in specs:
                for match in spec.pattern.finditer(text):
                    start, end = match.start(), match.end()
                    dedup_key = (key, start, end)
                    if dedup_key in seen_keys:
                        continue
                    seen_keys.add(dedup_key)

                    mitigated = False
                    mitigation_reason: str | None = None

                    left_window = text[max(0, start - 70) : start]
                    if _NEGATION_BEFORE_SPAN.search(left_window):
                        mitigated = True
                        mitigation_reason = "Preceded by negation or preventive framing."
                        negated_count += 1
                    elif self._is_inside_ranges(start, end, quoted_ranges) or (
                        _QUOTATION_ATTRIBUTION_RE.search(left_window) is not None
                    ):
                        mitigated = True
                        mitigation_reason = "Appears inside quotation marks or reported attribution."
                        quoted_count += 1

                    span = ThreatTextSpan(
                        text=match.group(0),
                        start_char=start,
                        end_char=end,
                        indicator_key=key,
                        indicator_name=name_lookup[key],
                        cue_type=spec.cue_type,
                        mitigated=mitigated,
                        mitigation_reason=mitigation_reason,
                    )
                    spans.append(span)
                    if not mitigated:
                        active_by_key[key].append(span)

        spans.sort(key=lambda item: (item.start_char, item.end_char))
        return spans[:50], active_by_key, negated_count, quoted_count

    @staticmethod
    def _is_inside_ranges(start: int, end: int, ranges: list[tuple[int, int]]) -> bool:
        return any(r_start <= start and end <= r_end for r_start, r_end in ranges)

    @staticmethod
    def _detect_context_flags(
        text: str, negated_hits_count: int, quoted_hits_count: int
    ) -> list[str]:
        flags: list[str] = []
        if negated_hits_count > 0:
            flags.append("negation_present")
        if quoted_hits_count > 0 or _QUOTATION_ATTRIBUTION_RE.search(text):
            flags.append("quotation_or_reported_speech")
        if _JOKE_OR_HYPERBOLE_RE.search(text):
            flags.append("joke_or_hyperbole_cue")
        if _NEWS_REPORTING_RE.search(text):
            flags.append("news_or_media_reporting")
        if _HYPOTHETICAL_RE.search(text):
            flags.append("hypothetical_or_fictional_framing")
        return flags

    @staticmethod
    def _resolve_context_classification(
        context_flags: list[str],
        active_hits_by_key: dict[ThreatIndicatorKey, list[ThreatTextSpan]],
        negated_hits_count: int,
    ) -> ContextClassification:
        total_active = sum(len(v) for v in active_hits_by_key.values())
        if "joke_or_hyperbole_cue" in context_flags:
            return "joke_or_hyperbole"
        if "news_or_media_reporting" in context_flags:
            return "news_reporting"
        if "hypothetical_or_fictional_framing" in context_flags:
            return "hypothetical"
        if "quotation_or_reported_speech" in context_flags and total_active == 0:
            return "quotation"
        if negated_hits_count > 0 and total_active == 0:
            return "negated"
        if "quotation_or_reported_speech" in context_flags and total_active <= 1:
            return "quotation"
        if total_active > 0:
            return "explicit_threat"
        return "benign"

    @staticmethod
    def _context_multiplier(context_classification: ContextClassification) -> float:
        return {
            "explicit_threat": 1.0,
            "benign": 1.0,
            "quotation": 0.42,
            "hypothetical": 0.3,
            "news_reporting": 0.3,
            "joke_or_hyperbole": 0.2,
            "negated": 0.18,
        }[context_classification]

    @staticmethod
    def _map_nlp_scores_to_indicators(
        nlp_label_scores: dict[str, float],
        active_hits_by_key: dict[ThreatIndicatorKey, list[ThreatTextSpan]],
    ) -> dict[ThreatIndicatorKey, float]:
        mapped: dict[ThreatIndicatorKey, float] = {key: 0.0 for key, _ in _INDICATOR_META}
        for label, score in nlp_label_scores.items():
            lowered = label.lower()
            if "benign" in lowered or "non-threatening" in lowered:
                continue
            if "conditional" in lowered or "extortion" in lowered or "blackmail" in lowered:
                mapped["conditional_threats"] = max(mapped["conditional_threats"], score)
            elif "violent" in lowered:
                mapped["violent_intent"] = max(mapped["violent_intent"], score)
            elif "coercive" in lowered or "intimidat" in lowered or "dox" in lowered or "stalk" in lowered:
                mapped["coercive_intimidation"] = max(mapped["coercive_intimidation"], score)
            elif "direct" in lowered or "physical" in lowered or "threat" in lowered:
                mapped["direct_threats"] = max(mapped["direct_threats"], score)
                if "physical violence" in lowered:
                    mapped["violent_intent"] = max(mapped["violent_intent"], round(score * 0.85, 4))

        # Keep direct/violent aligned cleanly if custom labels omitted violent intent
        if mapped["violent_intent"] == 0.0 and active_hits_by_key["violent_intent"]:
            mapped["violent_intent"] = mapped["direct_threats"]
        return mapped

    def _pattern_score_for_indicator(
        self,
        key: ThreatIndicatorKey,
        active_spans: list[ThreatTextSpan],
        all_active_hits: dict[ThreatIndicatorKey, list[ThreatTextSpan]],
        evaluated_text: str,
    ) -> float:
        if key == "repeated_threats":
            clause_count = self._count_threatening_clauses(evaluated_text, all_active_hits)
            explicit_hits = len(active_spans)
            if explicit_hits == 0 and clause_count < 2:
                return 0.0
            base = 0.38 if clause_count >= 2 else 0.0
            return round(min(1.0, base + explicit_hits * 0.55 + max(0, clause_count - 1) * 0.16), 4)

        if not active_spans:
            return 0.0

        weight_lookup = {spec.cue_type: spec.weight for spec in _INDICATOR_PATTERNS[key]}
        strongest = max((weight_lookup.get(span.cue_type, 0.55) for span in active_spans), default=0.0)
        extra_bonus = min(0.22, max(0, len(active_spans) - 1) * 0.11)
        return round(min(1.0, strongest + extra_bonus), 4)

    @staticmethod
    def _count_threatening_clauses(
        text: str, all_active_hits: dict[ThreatIndicatorKey, list[ThreatTextSpan]]
    ) -> int:
        active_ranges = [
            (span.start_char, span.end_char)
            for key, spans in all_active_hits.items()
            if key != "repeated_threats"
            for span in spans
        ]
        if not active_ranges:
            return 0

        clause_indices: set[int] = set()
        clauses = list(re.finditer(r"[^.!?\n;]+", text))
        for idx, clause in enumerate(clauses):
            c_start, c_end = clause.start(), clause.end()
            if any(c_start <= r_start < c_end for r_start, _ in active_ranges):
                clause_indices.add(idx)
        return len(clause_indices)

    def _score_repeated_threats(
        self,
        pattern_score: float,
        nlp_by_indicator: dict[ThreatIndicatorKey, float],
        all_active_hits: dict[ThreatIndicatorKey, list[ThreatTextSpan]],
        evaluated_text: str,
    ) -> float:
        clause_count = self._count_threatening_clauses(evaluated_text, all_active_hits)
        if pattern_score == 0.0 and clause_count < 2:
            return 0.0
        base_threat_nlp = max(
            nlp_by_indicator.get("direct_threats", 0.0),
            nlp_by_indicator.get("conditional_threats", 0.0),
            nlp_by_indicator.get("coercive_intimidation", 0.0),
        )
        return min(1.0, max(pattern_score, 0.65 * pattern_score + 0.35 * base_threat_nlp))

    def _resolve_threshold(self, key: ThreatIndicatorKey, request: ThreatDetectionRequest) -> float:
        if key in request.thresholds:
            return request.thresholds[key]
        if request.threshold is not None:
            return request.threshold
        return self.registry.settings.threat_indicator_thresholds.get(
            key, self.registry.settings.threat_default_threshold
        )

    @staticmethod
    def _explain_indicator(
        name: str,
        score: float,
        threshold: float,
        detected: bool,
        nlp_score: float,
        pattern_score: float,
        matched_cues: list[str],
        context_classification: ContextClassification,
    ) -> str:
        cue_note = f"; cues: {', '.join(matched_cues[:4])}" if matched_cues else ""
        context_suffix = (
            f" Score attenuated due to {context_classification.replace('_', ' ')} framing."
            if context_classification in {"quotation", "joke_or_hyperbole", "news_reporting", "hypothetical", "negated"}
            else ""
        )
        if detected:
            return (
                f"{name} triggered ({score:.2f} >= {threshold:.2f}; NLP={nlp_score:.2f}, "
                f"pattern={pattern_score:.2f}{cue_note}).{context_suffix} "
                f"Automated signal only; requires human assessment."
            )
        return (
            f"{name} remained below threshold ({score:.2f} < {threshold:.2f}; "
            f"NLP={nlp_score:.2f}, pattern={pattern_score:.2f}{cue_note}).{context_suffix}"
        )

    def _build_legacy_signals(
        self,
        indicators: list[ThreatIndicatorResult],
        nlp_label_scores: dict[str, float],
        request: ThreatDetectionRequest,
    ) -> list[ThreatSignal]:
        signals: list[ThreatSignal] = []
        threshold = request.threshold if request.threshold is not None else self.registry.settings.threat_default_threshold
        for ind in indicators:
            if ind.detected:
                signals.append(
                    ThreatSignal(
                        category=ind.key,
                        score=ind.score,
                        severity=self._score_to_severity(ind.score),
                        matched_indicators=ind.matched_cues,
                    )
                )
        if not signals:
            for label, score in sorted(nlp_label_scores.items(), key=lambda kv: kv[1], reverse=True):
                if "benign" in label.lower() or "non-threatening" in label.lower():
                    continue
                if score >= threshold:
                    signals.append(
                        ThreatSignal(
                            category=label,
                            score=round(score, 4),
                            severity=self._score_to_severity(score),
                            matched_indicators=[],
                        )
                    )
        return signals

    @staticmethod
    def _build_safety_actions(
        indicators: list[ThreatIndicatorResult],
        context_classification: ContextClassification,
        threat_detected: bool,
    ) -> list[str]:
        if not threat_detected:
            if context_classification == "quotation":
                return [
                    "Verify who authored the quoted threat and whether this text reports a real safety incident.",
                    "If the quote documents an actual threat directed at someone, preserve the full source screenshot/metadata and review with a human moderator.",
                ]
            if context_classification in {"joke_or_hyperbole", "news_reporting", "hypothetical", "negated"}:
                return [
                    f"Language appears framed as {context_classification.replace('_', ' ')}; confirm full surrounding conversation before closing triage.",
                ]
            return [
                "No threat indicators exceeded configured thresholds; continue routine monitoring and preserve records if concerns persist.",
            ]

        actions: list[str] = []
        for ind in sorted((i for i in indicators if i.detected), key=lambda x: x.score, reverse=True):
            for action in _ACTIONS_BY_INDICATOR.get(ind.key, []):
                if action not in actions:
                    actions.append(action)
        actions.append(
            "Automated tools cannot determine certainty or real-world capability: involve trained human reviewers, "
            "and contact emergency services immediately for urgent danger."
        )
        return actions[:6]

    @staticmethod
    def _build_explanations(
        indicators: list[ThreatIndicatorResult],
        context_classification: ContextClassification,
        context_flags: list[str],
        negated_hits_count: int,
        truncated: bool,
        chunks_evaluated: int,
        total_chunks: int,
    ) -> list[str]:
        explanations: list[str] = []
        if context_classification in {"quotation", "joke_or_hyperbole", "news_reporting", "hypothetical", "negated"}:
            explanations.append(
                f"Contextual classification: {context_classification.replace('_', ' ')} "
                f"(flags: {', '.join(context_flags) if context_flags else 'none'}). "
                "Confidence scores were attenuated accordingly."
            )
        elif negated_hits_count > 0:
            explanations.append(
                f"Negation/preventive framing mitigated {negated_hits_count} matched phrase(s), while other active cues remained."
            )

        detected_exps = [ind.explanation for ind in indicators if ind.detected]
        if detected_exps:
            explanations.extend(detected_exps)
        else:
            explanations.append(
                "No active threat indicators exceeded configured confidence thresholds after contextual evaluation."
            )

        if truncated:
            explanations.append(
                f"Input truncated to {chunks_evaluated} of {total_chunks} chunks to bound CPU inference latency."
            )
        return explanations

    @staticmethod
    def _score_to_severity(score: float) -> Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        if score >= 0.85:
            return "CRITICAL"
        if score >= 0.65:
            return "HIGH"
        if score >= 0.45:
            return "MEDIUM"
        return "LOW"
