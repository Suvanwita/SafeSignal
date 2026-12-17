from fastapi import APIRouter, Depends

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.threat import ThreatDetectionRequest, ThreatDetectionResponse
from app.services.threat_detection import ThreatDetectionService

router = APIRouter(prefix="/api/v1/threat", tags=["Threat Detection"])


def get_threat_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> ThreatDetectionService:
    return ThreatDetectionService(registry)


@router.post("/detect", response_model=ThreatDetectionResponse)
def detect_threat(
    payload: ThreatDetectionRequest,
    service: ThreatDetectionService = Depends(get_threat_service),
) -> ThreatDetectionResponse:
    """Evaluate text for physical violence threats, extortion, doxxing, and stalking."""
    return service.detect(payload)
