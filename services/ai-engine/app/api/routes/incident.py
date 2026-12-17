from fastapi import APIRouter, Depends

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.incident import IncidentAnalysisRequest, IncidentAnalysisResponse
from app.services.abuse_detection import AbuseDetectionService
from app.services.incident_analysis import IncidentAnalysisService
from app.services.ocr_service import OcrService
from app.services.pii_detection import PiiDetectionService
from app.services.profile_similarity import ProfileSimilarityService
from app.services.threat_detection import ThreatDetectionService

router = APIRouter(prefix="/api/v1/incident", tags=["Incident Analysis"])
analyze_router = APIRouter(prefix="/analyze", tags=["Incident Analysis"])


def get_incident_analysis_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> IncidentAnalysisService:
    ocr_service = OcrService(registry)
    return IncidentAnalysisService(
        abuse_service=AbuseDetectionService(registry),
        threat_service=ThreatDetectionService(registry),
        similarity_service=ProfileSimilarityService(registry),
        pii_service=PiiDetectionService(registry, ocr_service),
        ocr_service=ocr_service,
    )


@analyze_router.post("/incident", response_model=IncidentAnalysisResponse)
def analyze_incident_unified(
    payload: IncidentAnalysisRequest,
    service: IncidentAnalysisService = Depends(get_incident_analysis_service),
) -> IncidentAnalysisResponse:
    """Run transparent rule-based Unified Incident Intelligence across reports, evidence, OCR, PII, and profiles."""
    return service.analyze(payload)


@router.post("/analyze", response_model=IncidentAnalysisResponse)
def analyze_incident(
    payload: IncidentAnalysisRequest,
    service: IncidentAnalysisService = Depends(get_incident_analysis_service),
) -> IncidentAnalysisResponse:
    """Legacy versioned endpoint delegating to Unified Incident Intelligence."""
    return service.analyze(payload)
