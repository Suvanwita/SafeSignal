from typing import Literal, Optional

from pydantic import BaseModel, Field, field_validator

IndicatorKey = Literal[
    "toxic_language",
    "insults",
    "harassment",
    "threat_related_language",
    "identity_based_abuse",
    "severe_toxicity",
]


class AbuseDetectionRequest(BaseModel):
    text: str = Field(
        ...,
        max_length=100_000,
        description="Text content to evaluate for abuse indicators.",
    )
    custom_keywords: list[str] = Field(default_factory=list, max_length=50)
    threshold: Optional[float] = Field(
        default=None,
        ge=0.05,
        le=0.95,
        description="Optional global confidence threshold override applied across indicators.",
    )
    thresholds: dict[str, float] = Field(
        default_factory=dict,
        description="Optional per-indicator or per-label confidence thresholds (0.05 to 0.95).",
    )
    max_chunks: Optional[int] = Field(
        default=None,
        ge=1,
        le=64,
        description="Maximum text chunks evaluated for excessively long inputs.",
    )

    @field_validator("text")
    @classmethod
    def validate_non_empty_text(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("Text input must not be empty or whitespace-only.")
        return value.strip()

    @field_validator("thresholds")
    @classmethod
    def validate_threshold_values(cls, value: dict[str, float]) -> dict[str, float]:
        normalized: dict[str, float] = {}
        for key, score in value.items():
            if not (0.05 <= score <= 0.95):
                raise ValueError(f"Threshold for '{key}' must be between 0.05 and 0.95.")
            normalized[key.strip().lower()] = round(float(score), 4)
        return normalized


class AbuseLabelScore(BaseModel):
    label: str
    score: float = Field(..., ge=0.0, le=1.0)
    threshold: float = Field(default=0.5, ge=0.05, le=0.95)
    flagged: bool


class DetectedIndicator(BaseModel):
    key: IndicatorKey
    name: str
    score: float = Field(..., ge=0.0, le=1.0)
    threshold: float = Field(..., ge=0.05, le=0.95)
    detected: bool
    source_labels: list[str] = Field(default_factory=list)
    matched_cues: list[str] = Field(default_factory=list)
    explanation: str


class AbuseDetectionResponse(BaseModel):
    is_abusive: bool
    primary_category: Literal[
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
    severity: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    labels: list[AbuseLabelScore]
    indicators: list[DetectedIndicator] = Field(default_factory=list)
    detected_indicators: list[str] = Field(default_factory=list)
    explanations: list[str] = Field(default_factory=list)
    matched_cues: list[str] = Field(default_factory=list)
    chunks_evaluated: int = Field(default=1, ge=1)
    truncated: bool = False
    original_length: int = Field(default=0, ge=0)
    evaluated_length: int = Field(default=0, ge=0)
    inference_backend: str
    processing_time_ms: float
    disclaimer: str = (
        "Automated ML classification highlights linguistic indicators for human review only. "
        "Toxicity or flagged indicators do not constitute proof of harassment, legal liability, "
        "or guilt of any person or allegation."
    )
    model_limitations: str = (
        "Pretrained toxicity models (such as unitary/toxic-bert) are sensitive to profanity, "
        "sarcasm, reclaimed terms, quotes, and heated benign text, and may exhibit demographic bias. "
        "Interpret scores alongside conversational context."
    )
    context_note: Optional[str] = None
