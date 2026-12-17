from typing import Literal

from pydantic import BaseModel, Field


class ThreatDetectionRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=20_000, description="Text to evaluate for threats, extortion, stalking, or doxxing.")
    candidate_labels: list[str] = Field(
        default_factory=lambda: [
            "physical violence threat",
            "extortion or blackmail",
            "doxxing or privacy threat",
            "stalking or surveillance",
            "benign communication",
        ],
        min_length=2,
        max_length=12,
    )
    threshold: float = Field(default=0.45, ge=0.05, le=0.95)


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
    signals: list[ThreatSignal]
    recommended_actions: list[str]
    inference_backend: str
    processing_time_ms: float
    disclaimer: str = (
        "Automated threat detection estimates risk signals from text patterns and does not establish intent or legal guilt."
    )
