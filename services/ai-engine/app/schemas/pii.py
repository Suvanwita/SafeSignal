from typing import Literal, Optional

from pydantic import BaseModel, Field


class PiiDetectionRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50_000)
    language: str = Field(default="en", min_length=2, max_length=10)
    entities: Optional[list[str]] = Field(default=None, max_length=30)
    score_threshold: float = Field(default=0.35, ge=0.0, le=1.0)


class PiiEntity(BaseModel):
    entity_type: str
    text: str
    start: int = Field(..., ge=0)
    end: int = Field(..., ge=0)
    score: float = Field(..., ge=0.0, le=1.0)
    recognizer: str


class PiiDetectionResponse(BaseModel):
    has_pii: bool
    total_entities: int
    entity_counts: dict[str, int]
    entities: list[PiiEntity]
    inference_backend: str
    processing_time_ms: float


class PiiRedactRequest(PiiDetectionRequest):
    strategy: Literal["CATEGORY_LABEL", "MASK", "HASH", "REPLACE"] = "CATEGORY_LABEL"
    custom_placeholder: Optional[str] = Field(default=None, max_length=50)


class PiiRedactResponse(BaseModel):
    redacted_text: str
    redaction_count: int
    applied_strategy: str
    entity_counts: dict[str, int]
    inference_backend: str
    processing_time_ms: float
