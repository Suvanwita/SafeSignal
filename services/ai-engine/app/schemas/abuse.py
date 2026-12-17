from typing import Literal, Optional

from pydantic import BaseModel, Field


class AbuseDetectionRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20_000, description="Text content to evaluate for abuse or harassment.")
    custom_keywords: list[str] = Field(default_factory=list, max_length=50)
    threshold: float = Field(default=0.5, ge=0.05, le=0.95)


class AbuseLabelScore(BaseModel):
    label: str
    score: float = Field(..., ge=0.0, le=1.0)
    flagged: bool


class AbuseDetectionResponse(BaseModel):
    is_abusive: bool
    primary_category: Literal[
        "HARASSMENT",
        "HATE_SPEECH",
        "CYBERBULLYING",
        "INSULT",
        "OBSCENITY",
        "NONE",
    ]
    severity: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence: float = Field(..., ge=0.0, le=1.0)
    labels: list[AbuseLabelScore]
    matched_cues: list[str] = Field(default_factory=list)
    inference_backend: str
    processing_time_ms: float
    disclaimer: str = (
        "Automated heuristic and ML classification assists triage; it does not constitute a legal determination."
    )
    context_note: Optional[str] = None
