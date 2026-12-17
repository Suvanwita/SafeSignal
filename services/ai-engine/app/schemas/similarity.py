from typing import Literal, Optional

from pydantic import BaseModel, Field


class SuspiciousProfileInput(BaseModel):
    platform: str = Field(..., min_length=1, max_length=50)
    handle: str = Field(..., min_length=1, max_length=120)
    display_name: Optional[str] = Field(default=None, max_length=150)
    bio: Optional[str] = Field(default=None, max_length=2000)
    profile_url: Optional[str] = Field(default=None, max_length=500)


class OfficialAccountCandidate(BaseModel):
    id: str = Field(..., min_length=1, max_length=100)
    platform: str = Field(..., min_length=1, max_length=50)
    handle: str = Field(..., min_length=1, max_length=120)
    display_name: Optional[str] = Field(default=None, max_length=150)
    bio: Optional[str] = Field(default=None, max_length=2000)
    profile_url: Optional[str] = Field(default=None, max_length=500)


class ProfileSimilarityRequest(BaseModel):
    suspicious_profile: SuspiciousProfileInput
    official_accounts: list[OfficialAccountCandidate] = Field(..., min_length=1, max_length=50)


class ProfileMatchBreakdown(BaseModel):
    official_account_id: str
    official_handle: str
    platform: str
    overall_similarity: float = Field(..., ge=0.0, le=1.0)
    handle_similarity: float = Field(..., ge=0.0, le=1.0)
    display_name_similarity: float = Field(..., ge=0.0, le=1.0)
    bio_semantic_similarity: float = Field(..., ge=0.0, le=1.0)
    homoglyph_detected: bool
    impersonation_cues: list[str] = Field(default_factory=list)


class ProfileSimilarityResponse(BaseModel):
    likelihood: Literal["LOW_SIMILARITY", "MODERATE_SIMILARITY", "HIGH_SIMILARITY"]
    highest_similarity_score: float = Field(..., ge=0.0, le=1.0)
    best_match_account_id: Optional[str] = None
    comparisons: list[ProfileMatchBreakdown]
    inference_backend: str
    processing_time_ms: float
    disclaimer: str = (
        "Similarity scores measure lexical and semantic likeness to user-declared official accounts and do not confirm impersonation."
    )
