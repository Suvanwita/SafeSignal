"""Pydantic request and response schemas for SafeSignal AI Engine."""

from app.schemas.abuse import AbuseDetectionRequest, AbuseDetectionResponse, AbuseLabelScore
from app.schemas.common import (
    HealthResponse,
    ModelInfo,
    ModelStatus,
    ModelsStatusResponse,
    ReadinessResponse,
)
from app.schemas.incident import (
    IncidentAnalysisRequest,
    IncidentAnalysisResponse,
    IncidentEvidenceItem,
    IncidentProfileCandidate,
    IncidentReportItem,
    RiskFactor,
)
from app.schemas.ocr import OcrBase64Request, OcrExtractionResponse, OcrTextBlock
from app.schemas.pii import (
    PiiDetectionRequest,
    PiiDetectionResponse,
    PiiEntity,
    PiiRedactRequest,
    PiiRedactResponse,
)
from app.schemas.similarity import (
    OfficialAccountCandidate,
    ProfileMatchBreakdown,
    ProfileSimilarityRequest,
    ProfileSimilarityResponse,
    SuspiciousProfileInput,
)
from app.schemas.threat import ThreatDetectionRequest, ThreatDetectionResponse, ThreatSignal

__all__ = [
    "AbuseDetectionRequest",
    "AbuseDetectionResponse",
    "AbuseLabelScore",
    "HealthResponse",
    "IncidentAnalysisRequest",
    "IncidentAnalysisResponse",
    "IncidentEvidenceItem",
    "IncidentProfileCandidate",
    "IncidentReportItem",
    "ModelInfo",
    "ModelStatus",
    "ModelsStatusResponse",
    "OcrBase64Request",
    "OcrExtractionResponse",
    "OcrTextBlock",
    "OfficialAccountCandidate",
    "PiiDetectionRequest",
    "PiiDetectionResponse",
    "PiiEntity",
    "PiiRedactRequest",
    "PiiRedactResponse",
    "ProfileMatchBreakdown",
    "ProfileSimilarityRequest",
    "ProfileSimilarityResponse",
    "ReadinessResponse",
    "RiskFactor",
    "SuspiciousProfileInput",
    "ThreatDetectionRequest",
    "ThreatDetectionResponse",
    "ThreatSignal",
]
