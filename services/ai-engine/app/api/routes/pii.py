from fastapi import APIRouter, Depends

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.pii import (
    PiiDetectionRequest,
    PiiDetectionResponse,
    PiiRedactRequest,
    PiiRedactResponse,
)
from app.services.pii_detection import PiiDetectionService

router = APIRouter(prefix="/api/v1/pii", tags=["PII Detection"])


def get_pii_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> PiiDetectionService:
    return PiiDetectionService(registry)


@router.post("/detect", response_model=PiiDetectionResponse)
def detect_pii(
    payload: PiiDetectionRequest,
    service: PiiDetectionService = Depends(get_pii_service),
) -> PiiDetectionResponse:
    """Detect sensitive PII entities using Microsoft Presidio."""
    return service.detect(payload)


@router.post("/redact", response_model=PiiRedactResponse)
def redact_pii(
    payload: PiiRedactRequest,
    service: PiiDetectionService = Depends(get_pii_service),
) -> PiiRedactResponse:
    """Detect and redact sensitive PII entities from text."""
    return service.redact(payload)
