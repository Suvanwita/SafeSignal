from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.ocr import OcrBase64Request, OcrExtractionResponse
from app.services.ocr_service import OcrService

router = APIRouter(prefix="/api/v1/ocr", tags=["OCR Extraction"])


def get_ocr_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> OcrService:
    return OcrService(registry)


@router.post("/extract", response_model=OcrExtractionResponse)
async def extract_ocr_upload(
    file: UploadFile = File(...),
    preprocess_mode: Literal["auto", "high_contrast", "none"] = Form(default="auto"),
    min_confidence: float = Form(default=0.4, ge=0.0, le=1.0),
    service: OcrService = Depends(get_ocr_service),
) -> OcrExtractionResponse:
    """Extract text from an uploaded image using OpenCV preprocessing and PaddleOCR."""
    max_bytes = service.registry.settings.max_image_bytes
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded image exceeds maximum allowed size of {max_bytes} bytes.",
        )

    try:
        return service.extract_from_bytes(
            raw_bytes,
            preprocess_mode=preprocess_mode,
            min_confidence=min_confidence,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc


@router.post("/extract-base64", response_model=OcrExtractionResponse)
def extract_ocr_base64(
    payload: OcrBase64Request,
    service: OcrService = Depends(get_ocr_service),
) -> OcrExtractionResponse:
    """Extract text from a base64-encoded image using OpenCV and PaddleOCR."""
    try:
        return service.extract_from_base64(
            payload.image_base64,
            preprocess_mode=payload.preprocess_mode,
            min_confidence=payload.min_confidence,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
