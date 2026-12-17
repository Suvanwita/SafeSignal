from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

RedactionStrategyType = Literal[
    "CATEGORY_LABEL",
    "PARTIAL_MASK",
    "FULL_MASK",
    "MASK",
    "HASH",
    "REPLACE",
    "REMOVE",
]


class CustomIdentifierPattern(BaseModel):
    label: str = Field(..., min_length=2, max_length=40)
    pattern: str = Field(..., min_length=2, max_length=250)
    score: float = Field(default=0.75, ge=0.1, le=1.0)

    @field_validator("label")
    @classmethod
    def normalize_label(cls, value: str) -> str:
        cleaned = value.strip().upper().replace(" ", "_")
        if not cleaned.replace("_", "").isalnum():
            raise ValueError("Custom pattern label must be alphanumeric/underscore only.")
        return cleaned


class PiiDetectionRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=50_000)
    language: str = Field(default="en", min_length=2, max_length=10)
    entities: Optional[list[str]] = Field(default=None, max_length=30)
    score_threshold: float = Field(default=0.35, ge=0.0, le=1.0)
    custom_identifiers: list[str] = Field(
        default_factory=list,
        max_length=50,
        description="Optional literal personal identifiers (e.g., family names, handle, home landmark) to detect.",
    )
    custom_patterns: list[CustomIdentifierPattern] = Field(
        default_factory=list,
        max_length=15,
        description="Optional user-configured regex patterns for domain-specific identifiers.",
    )


class PiiEntity(BaseModel):
    id: str = ""
    entity_type: str
    category: str = "OTHER"
    text: str
    start: int = Field(..., ge=0)
    end: int = Field(..., ge=0)
    score: float = Field(..., ge=0.0, le=1.0)
    score_supported: bool = True
    confidence_level: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"
    recognizer: str
    suggested_redaction: str = ""
    rationale: str = ""
    approved: bool = True


class PiiDetectionResponse(BaseModel):
    has_pii: bool
    total_entities: int
    entity_counts: dict[str, int]
    entities: list[PiiEntity]
    inference_backend: str
    processing_time_ms: float


class PiiRedactRequest(PiiDetectionRequest):
    strategy: RedactionStrategyType = "CATEGORY_LABEL"
    custom_placeholder: Optional[str] = Field(default=None, max_length=50)
    approved_entity_ids: Optional[list[str]] = Field(default=None, max_length=500)
    excluded_entity_ids: list[str] = Field(default_factory=list, max_length=500)


class PiiRedactResponse(BaseModel):
    redacted_text: str
    redaction_count: int
    applied_strategy: str
    entity_counts: dict[str, int]
    inference_backend: str
    processing_time_ms: float


class PrivacyAnalyzeRequest(BaseModel):
    text: Optional[str] = Field(default=None, max_length=100_000)
    image_base64: Optional[str] = Field(default=None, max_length=25_000_000)
    file_base64: Optional[str] = Field(default=None, max_length=25_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)
    content_type: Optional[str] = Field(default=None, max_length=120)
    preprocess_mode: Literal["auto", "high_contrast", "none"] = "auto"
    min_ocr_confidence: float = Field(default=0.4, ge=0.0, le=1.0)
    language: str = Field(default="en", min_length=2, max_length=10)
    entities: Optional[list[str]] = Field(default=None, max_length=30)
    score_threshold: float = Field(default=0.35, ge=0.0, le=1.0)
    custom_identifiers: list[str] = Field(default_factory=list, max_length=50)
    custom_patterns: list[CustomIdentifierPattern] = Field(default_factory=list, max_length=15)
    strategy: RedactionStrategyType = "CATEGORY_LABEL"
    custom_placeholder: Optional[str] = Field(default=None, max_length=50)
    approved_entity_ids: Optional[list[str]] = Field(default=None, max_length=500)
    excluded_entity_ids: list[str] = Field(default_factory=list, max_length=500)

    @model_validator(mode="after")
    def validate_source_present(self) -> "PrivacyAnalyzeRequest":
        has_text = bool(self.text and self.text.strip())
        has_binary = bool(self.image_base64 or self.file_base64)
        if not has_text and not has_binary:
            raise ValueError(
                "Provide non-empty 'text', or an 'image_base64'/'file_base64' screenshot/document for OCR+privacy analysis."
            )
        return self


class RedactionSuggestion(BaseModel):
    entity_id: str
    entity_type: str
    category: str
    original_preview: str
    start: int = Field(..., ge=0)
    end: int = Field(..., ge=0)
    score: float = Field(..., ge=0.0, le=1.0)
    suggested_replacement: str
    approved: bool
    reason: str


class PrivacyAnalysisResponse(BaseModel):
    has_pii: bool
    total_entities: int
    entity_counts: dict[str, int]
    category_counts: dict[str, int]
    entities: list[PiiEntity]
    redaction_suggestions: list[RedactionSuggestion]
    redacted_text: str
    redaction_count: int
    applied_strategy: str
    source_text: str
    source_kind: Literal["text", "ocr_image", "document", "text+ocr"]
    ocr_metadata: Optional[dict[str, Any]] = None
    original_evidence_modified: Literal[False] = False
    external_api_used: Literal[False] = False
    imperfection_notice: str = (
        "Automated PII detection using Presidio, spaCy NER, and regex heuristics is imperfect: "
        "false positives (e.g., benign names or reference numbers) and missed entities (e.g., noisy OCR text or unusual formats) can occur. "
        "Review and approve or exclude every suggested redaction before exporting or sharing."
    )
    review_instructions: str = (
        "Inspect each item in 'entities' or 'redaction_suggestions' and pass 'approved_entity_ids' or 'excluded_entity_ids' "
        "to generate a customized redacted output without altering original evidence."
    )
    inference_backend: str
    processing_time_ms: float
