from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

ThreatIndicatorKey = Literal[
    "direct_threats",
    "conditional_threats",
    "violent_intent",
    "repeated_threats",
    "coercive_intimidation",
]

ContextClassification = Literal[
    "explicit_threat",
    "quotation",
    "joke_or_hyperbole",
    "news_reporting",
    "hypothetical",
    "negated",
    "benign",
]


class ThreatDetectionRequest(BaseModel):
    text: str = Field(
        ...,
        max_length=100_000,
        description="Text to evaluate for direct, conditional, repeated, violent, or coercive threat language.",
    )
    candidate_labels: list[str] = Field(
        default_factory=lambda: [
            "direct physical threat",
            "conditional threat or extortion",
            "violent intent",
            "coercive or intimidating language",
            "benign or non-threatening context",
        ],
        min_length=2,
        max_length=12,
    )
    threshold: Optional[float] = Field(
        default=None,
        ge=0.05,
        le=0.95,
        description="Optional global confidence threshold override (0.05 to 0.95).",
    )
    thresholds: dict[str, float] = Field(
        default_factory=dict,
        description="Optional per-indicator confidence threshold overrides.",
    )
    max_chunks: Optional[int] = Field(
        default=None,
        ge=1,
        le=64,
        description="Maximum number of chunks evaluated for long inputs.",
    )

    @field_validator("text")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Text input must not be empty or whitespace-only.")
        return value.strip()

    @field_validator("thresholds")
    @classmethod
    def validate_threshold_map(cls, value: dict[str, float]) -> dict[str, float]:
        normalized: dict[str, float] = {}
        for key, score in value.items():
            if not (0.05 <= score <= 0.95):
                raise ValueError(f"Threshold for '{key}' must be between 0.05 and 0.95.")
            normalized[key.strip().lower()] = round(float(score), 4)
        return normalized


class ThreatTextSpan(BaseModel):
    text: str
    start_char: int = Field(..., ge=0)
    end_char: int = Field(..., ge=0)
    indicator_key: ThreatIndicatorKey
    indicator_name: str
    cue_type: str
    mitigated: bool = False
    mitigation_reason: Optional[str] = None


class ThreatIndicatorResult(BaseModel):
    key: ThreatIndicatorKey
    name: str
    score: float = Field(..., ge=0.0, le=1.0)
    threshold: float = Field(..., ge=0.05, le=0.95)
    detected: bool
    nlp_score: float = Field(..., ge=0.0, le=1.0)
    pattern_score: float = Field(..., ge=0.0, le=1.0)
    context_adjusted: bool = False
    matched_cues: list[str] = Field(default_factory=list)
    explanation: str


class ThreatSignal(BaseModel):
    category: str
    score: float = Field(..., ge=0.0, le=1.0)
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    matched_indicators: list[str] = Field(default_factory=list)


class ThreatDetectionResponse(BaseModel):
    threat_detected: bool
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    overall_score: float = Field(..., ge=0.0, le=1.0)
    top_threat_type: str
    indicators: list[ThreatIndicatorResult] = Field(default_factory=list)
    detected_indicators: list[str] = Field(default_factory=list)
    relevant_spans: list[ThreatTextSpan] = Field(default_factory=list)
    context_classification: ContextClassification = "benign"
    context_flags: list[str] = Field(default_factory=list)
    negation_detected: bool = False
    explanation: str = ""
    explanations: list[str] = Field(default_factory=list)
    signals: list[ThreatSignal] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    suggested_safety_actions: list[str] = Field(default_factory=list)
    urgent_assistance_notice: str = (
        "Automated threat-language analysis is probabilistic and never certain. "
        "If anyone faces urgent or imminent real-world danger, contact local emergency services, "
        "law enforcement, or qualified human crisis responders immediately."
    )
    chunks_evaluated: int = Field(default=1, ge=1)
    truncated: bool = False
    original_length: int = Field(default=0, ge=0)
    evaluated_length: int = Field(default=0, ge=0)
    inference_backend: str
    processing_time_ms: float
    disclaimer: str = (
        "Automated NLP and pattern analysis surfaces linguistic threat indicators for human review only; "
        "it cannot establish certainty, speaker intent, or legal guilt."
    )