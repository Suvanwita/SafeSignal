from datetime import datetime, timezone
from typing import Literal, Optional

from pydantic import BaseModel, Field

from app.schemas.similarity import OfficialAccountCandidate, SuspiciousProfileInput


class IncidentReportItem(BaseModel):
    report_id: Optional[str] = Field(default=None, max_length=100)
    title: str = Field(..., min_length=1, max_length=300)
    description: str = Field(..., min_length=1, max_length=10_000)
    category: Optional[str] = Field(default=None, max_length=100)
    platform: Optional[str] = Field(default=None, max_length=50)
    severity: Optional[str] = Field(default=None, max_length=30)
    reported_at: Optional[datetime] = None


class IncidentEvidenceItem(BaseModel):
    evidence_id: Optional[str] = Field(default=None, max_length=100)
    title: str = Field(..., min_length=1, max_length=300)
    description: Optional[str] = Field(default=None, max_length=10_000)
    extracted_text: Optional[str] = Field(default=None, max_length=20_000)
    image_base64: Optional[str] = Field(default=None, max_length=25_000_000)
    file_base64: Optional[str] = Field(default=None, max_length=25_000_000)
    filename: Optional[str] = Field(default=None, max_length=255)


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


class EvidenceReference(BaseModel):
    ref_id: str
    source_type: Literal[
        "incident_description",
        "abuse_report",
        "evidence",
        "suspicious_profile",
    ]
    title: str
    excerpt: str = ""


class RepeatedPatternObservation(BaseModel):
    pattern_type: str
    description: str
    occurrences: int = Field(..., ge=2)
    supporting_ref_ids: list[str] = Field(default_factory=list)
    matched_cues: list[str] = Field(default_factory=list)


class RiskFactor(BaseModel):
    source: Literal["ABUSE", "THREAT", "PII_EXPOSURE", "PROFILE_SIMILARITY", "CROSS_REPORT"]
    indicator_name: str = ""
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    score: float = Field(..., ge=0.0, le=1.0)
    rule_triggered: str = ""
    summary: str
    supporting_references: list[EvidenceReference] = Field(default_factory=list)


class IncidentAnalysisResponse(BaseModel):
    incident_id: Optional[str] = None
    overall_risk_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    overall_risk_score: float = Field(..., ge=0.0, le=1.0)
    aggregation_method: Literal["transparent-rule-based-aggregation"] = (
        "transparent-rule-based-aggregation"
    )
    aggregation_rules_applied: list[str] = Field(default_factory=list)
    primary_category: str
    summary: str
    risk_factors: list[RiskFactor]
    detected_risk_indicators: list[RiskFactor] = Field(default_factory=list)
    evidence_references: list[EvidenceReference] = Field(default_factory=list)
    repeated_pattern_observations: list[RepeatedPatternObservation] = Field(default_factory=list)
    pii_exposure_detected: bool
    pii_entity_counts: dict[str, int]
    ocr_extracted_texts: list[str] = Field(default_factory=list)
    highest_impersonation_similarity: Optional[float] = None
    recommended_actions: list[str]
    recommended_safety_actions: list[str] = Field(default_factory=list)
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    model_versions: dict[str, str] = Field(default_factory=dict)
    processing_time_ms: float
    disclaimer: str = (
        "Unified SafeSignal Incident Intelligence aggregates outputs from independent rule and ML triage modules. "
        "It does not determine whether an incident is genuine, assign personal guilt, or make legal conclusions."
    )
