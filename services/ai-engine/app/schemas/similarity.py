from typing import Literal, Optional

from pydantic import BaseModel, Field

SimilarityIndicatorLevel = Literal[
    "LOW_SIMILARITY",
    "MODERATE_SIMILARITY",
    "HIGH_SIMILARITY",
]


class SuspiciousProfileInput(BaseModel):
    platform: str = Field(..., min_length=1, max_length=50)
    handle: str = Field(..., min_length=1, max_length=120)
    display_name: Optional[str] = Field(default=None, max_length=150)
    bio: Optional[str] = Field(default=None, max_length=2000)
    profile_url: Optional[str] = Field(default=None, max_length=500)
    profile_image_url: Optional[str] = Field(default=None, max_length=1000)
    profile_image_base64: Optional[str] = Field(
        default=None,
        description="Optional base64/data-URI profile image for non-facial visual embedding comparison.",
    )
    image_embedding: Optional[list[float]] = Field(
        default=None,
        max_length=1024,
        description="Optional precomputed non-facial visual embedding vector.",
    )


class OfficialAccountCandidate(BaseModel):
    id: str = Field(..., min_length=1, max_length=100)
    platform: str = Field(..., min_length=1, max_length=50)
    handle: str = Field(..., min_length=1, max_length=120)
    display_name: Optional[str] = Field(default=None, max_length=150)
    bio: Optional[str] = Field(default=None, max_length=2000)
    profile_url: Optional[str] = Field(default=None, max_length=500)
    profile_image_url: Optional[str] = Field(default=None, max_length=1000)
    profile_image_base64: Optional[str] = Field(
        default=None,
        description="Optional base64/data-URI reference avatar image for non-facial visual similarity.",
    )
    image_embedding: Optional[list[float]] = Field(
        default=None,
        max_length=1024,
        description="Optional precomputed non-facial visual embedding vector.",
    )


class ProfileSimilarityRequest(BaseModel):
    suspicious_profile: SuspiciousProfileInput
    official_accounts: list[OfficialAccountCandidate] = Field(..., min_length=1, max_length=50)


class SimilarityDimensionScore(BaseModel):
    score: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    available: bool
    weight: float = Field(..., ge=0.0, le=1.0)
    method: str
    explanation: str


class ProfileMatchBreakdown(BaseModel):
    official_account_id: str
    official_handle: str
    platform: str
    overall_similarity: float = Field(..., ge=0.0, le=1.0)
    overall_similarity_indicator: SimilarityIndicatorLevel
    handle_similarity: float = Field(..., ge=0.0, le=1.0)
    display_name_similarity: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    bio_semantic_similarity: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    profile_image_similarity: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    url_domain_similarity: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    homoglyph_detected: bool
    impersonation_cues: list[str] = Field(default_factory=list)
    matching_signals: list[str] = Field(default_factory=list)
    dimension_scores: dict[str, SimilarityDimensionScore] = Field(default_factory=dict)
    missing_information: list[str] = Field(default_factory=list)
    explanation_summary: str = ""


class ProfileSimilarityResponse(BaseModel):
    likelihood: SimilarityIndicatorLevel
    overall_similarity_indicator: SimilarityIndicatorLevel
    highest_similarity_score: float = Field(..., ge=0.0, le=1.0)
    best_match_account_id: Optional[str] = None
    individual_scores: dict[str, Optional[float]] = Field(default_factory=dict)
    comparisons: list[ProfileMatchBreakdown]
    explanation_of_matching_signals: list[str] = Field(default_factory=list)
    missing_information: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    inference_backend: str
    image_backend: Optional[str] = None
    processing_time_ms: float
    disclaimer: str = (
        "Similarity scores measure lexical, semantic, URL/domain, and non-facial visual likeness against "
        "user-declared official accounts. They do not confirm impersonation or establish that two profiles "
        "belong to the same person."
    )