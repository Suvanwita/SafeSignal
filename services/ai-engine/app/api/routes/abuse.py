from fastapi import APIRouter, Depends

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.abuse import AbuseDetectionRequest, AbuseDetectionResponse
from app.services.abuse_detection import AbuseDetectionService

router = APIRouter(prefix="/api/v1/abuse", tags=["Abuse Detection"])


def get_abuse_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> AbuseDetectionService:
    return AbuseDetectionService(registry)


@router.post("/detect", response_model=AbuseDetectionResponse)
def detect_abuse(
    payload: AbuseDetectionRequest,
    service: AbuseDetectionService = Depends(get_abuse_service),
) -> AbuseDetectionResponse:
    """Detect abusive language, harassment, hate speech, and obscenity."""
    return service.detect(payload)
