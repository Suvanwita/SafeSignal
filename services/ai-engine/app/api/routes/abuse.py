from fastapi import APIRouter, Depends

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.abuse import AbuseDetectionRequest, AbuseDetectionResponse
from app.services.abuse_detection import AbuseDetectionService

router = APIRouter(prefix="/api/v1/abuse", tags=["Abuse Detection"])
analyze_router = APIRouter(prefix="/analyze", tags=["Abuse Detection"])


def get_abuse_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> AbuseDetectionService:
    return AbuseDetectionService(registry)


@analyze_router.post("/abuse", response_model=AbuseDetectionResponse)
def analyze_abuse(
    payload: AbuseDetectionRequest,
    service: AbuseDetectionService = Depends(get_abuse_service),
) -> AbuseDetectionResponse:
    """Classify text for multi-label abuse indicators using unitary/toxic-bert on CPU."""
    return service.detect(payload)


@router.post("/detect", response_model=AbuseDetectionResponse)
def detect_abuse(
    payload: AbuseDetectionRequest,
    service: AbuseDetectionService = Depends(get_abuse_service),
) -> AbuseDetectionResponse:
    """Legacy versioned endpoint delegating to the multi-label abuse indicator classifier."""
    return service.detect(payload)
