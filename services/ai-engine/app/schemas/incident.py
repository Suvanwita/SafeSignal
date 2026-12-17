from typing import Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.similarity import OfficialAccountCandidate, SuspiciousProfileInput


class IncidentReportItem(BaseModel):
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=10_000)
    category: Optional[str] = Field(default=None, max_length=100)
    platform: Optional[str] = Field(default=None, max_length=50)
    severity: Optional[str] = Field(default=None, max_length=30)


class IncidentEvidenceItem(BaseModel):
    title: str = Field(..., min_length=1, max_length=300)
    description: Optional[str] = Field(default=None, max_length=10_000)
    extracted_text: Optional[str] = Field(default=None, max_length=20_000)
    image_base64: Optional[str] = Field(default=None, max_length=25_000_000)


class IncidentProfileCandidate(BaseModel):
    suspicious_profile: SuspiciousProfileInput


class IncidentAnalysisRequest(BaseModel):
    incident_id: Optional[str] = Field(default=None, max_length=100)
    title: str = Field(..., min_length=1, max_length=300)
    description: Optional[str] = Field(default=None, max_length=15_000)
    reports: list[IncidentReportItem] = Field(default_factory=list, max_length=50)
    evidence: list[IncidentEvidenceItem] = Field(default_factory=list, max_length=30)
    official_accounts: list[OfficialAccountCandidate] = Field(default_factory=list, max_length=20)
    suspicious_profiles: list[SuspiciousProfileInput] = Field(default_factory=list, max_length=20)
    run_ocr_on_images: bool = True
    redact_pii_in_summary: bool = True


class RiskFactor(BaseModel):
    source: Literal["ABUSE", "THREAT", "PII_EXPOSURE", "PROFILE_SIMILARITY", "CROSS_REPORT"]
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    score: float = Field(..., ge=0.0, le=1.0)
    summary: str


class IncidentAnalysisResponse(BaseModel):
    incident_id: Optional[str] = None
    overall_risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    overall_risk_score: float = Field(..., ge=0.0, le=1.0)
    primary_category: str
    summary: str
    risk_factors: list[RiskFactor]
    pii_exposure_detected: bool
    pii_entity_counts: dict[str, int]
    ocr_extracted_texts: list[str] = Field(default_factory=list)
    highest_impersonation_similarity: Optional[float] = None
    recommended_actions: list[str]
    processing_time_ms: float
    disclaimer: str = (
        "Unified AI incident analysis aggregates heuristic and ML signals for safety triage only; it does not establish legal proof or intent."
    )
