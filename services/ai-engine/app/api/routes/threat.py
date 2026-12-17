from fastapi import APIRouter, Depends

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.threat import ThreatDetectionRequest, ThreatDetectionResponse
from app.services.threat_detection import ThreatDetectionService

router = APIRouter(prefix="/api/v1/threat", tags=["Threat Detection"])
analyze_router = APIRouter(prefix="/analyze", tags=["Threat Detection"])


def get_threat_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> ThreatDetectionService:
    return ThreatDetectionService(registry)


@analyze_router.post("/threat", response_model=ThreatDetectionResponse)
def analyze_threat(
    payload: ThreatDetectionRequest,
    service: ThreatDetectionService = Depends(get_threat_service),
) -> ThreatDetectionResponse:
    """Analyze text for direct, conditional, violent, repeated, and coercive threat indicators."""
    return service.detect(payload)


@router.post("/detect", response_model=ThreatDetectionResponse)
def detect_threat(
    payload: ThreatDetectionRequest,
    service: ThreatDetectionService = Depends(get_threat_service),
) -> ThreatDetectionResponse:
    """Legacy versioned endpoint delegating to specialized threat-language analysis."""
    return service.detect(payload)
