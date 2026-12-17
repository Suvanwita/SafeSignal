from typing import Literal

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.datastructures import UploadFile as StarletteUploadFile
from pydantic import ValidationError

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.ocr import OcrBase64Request, OcrExtractionResponse
from app.services.ocr_service import CorruptedFileError, OcrService, UnsupportedFileError

router = APIRouter(prefix="/api/v1/ocr", tags=["OCR Extraction"])
analyze_router = APIRouter(prefix="/analyze", tags=["OCR Extraction"])


def get_ocr_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> OcrService:
    return OcrService(registry)


def _map_service_error(exc: ValueError) -> HTTPException:
    if isinstance(exc, UnsupportedFileError):
        return HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail=str(exc),
        )
    if isinstance(exc, CorruptedFileError):
        return HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail=str(exc),
    )


async def _handle_upload_file(
    *,
    file: UploadFile,
    preprocess_mode: str,
    min_confidence: float,
    service: OcrService,
) -> OcrExtractionResponse:
    max_bytes = max(
        service.registry.settings.max_image_bytes,
        service.registry.settings.max_document_bytes,
    )
    raw_bytes = await file.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes.",
        )

    try:
        return service.extract_from_bytes(
            raw_bytes,
            filename=file.filename,
            content_type=file.content_type,
            preprocess_mode=preprocess_mode,
            min_confidence=min_confidence,
        )
    except ValueError as exc:
        raise _map_service_error(exc) from exc


@analyze_router.post("/ocr", response_model=OcrExtractionResponse)
async def analyze_ocr(
    request: Request,
    service: OcrService = Depends(get_ocr_service),
) -> OcrExtractionResponse:
    """Analyze uploaded screenshot/image or document (PDF, DOCX, TXT) safely without modifying original evidence."""
    content_type = (request.headers.get("content-type") or "").lower()

    if "application/json" in content_type:
        try:
            body = await request.json()
            payload = OcrBase64Request.model_validate(body)
        except ValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=exc.errors(),
            ) from exc
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Malformed JSON request body.",
            ) from exc

        encoded = payload.file_base64 or payload.image_base64 or ""
        try:
            return service.extract_from_base64(
                encoded,
                filename=payload.filename,
                content_type=payload.content_type,
                preprocess_mode=payload.preprocess_mode,
                min_confidence=payload.min_confidence,
            )
        except ValueError as exc:
            raise _map_service_error(exc) from exc

    if "multipart/form-data" in content_type:
        form = await request.form()
        uploaded = form.get("file")
        if not isinstance(uploaded, (UploadFile, StarletteUploadFile)):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Multipart request must include a 'file' field.",
            )

        preprocess_mode = str(form.get("preprocess_mode") or "auto")
        if preprocess_mode not in {"auto", "high_contrast", "none"}:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="preprocess_mode must be 'auto', 'high_contrast', or 'none'.",
            )

        try:
            min_confidence = float(form.get("min_confidence") or 0.4)
        except (TypeError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="min_confidence must be a float between 0.0 and 1.0.",
            ) from exc
        if not (0.0 <= min_confidence <= 1.0):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="min_confidence must be between 0.0 and 1.0.",
            )

        return await _handle_upload_file(
            file=uploaded,
            preprocess_mode=preprocess_mode,
            min_confidence=min_confidence,
            service=service,
        )

    raise HTTPException(
        status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
        detail="Send either multipart/form-data with 'file' or application/json with base64 payload.",
    )


@analyze_router.post("/ocr/base64", response_model=OcrExtractionResponse)
def analyze_ocr_base64(
    payload: OcrBase64Request,
    service: OcrService = Depends(get_ocr_service),
) -> OcrExtractionResponse:
    """Extract text from a base64-encoded image or document without modifying original evidence."""
    encoded = payload.file_base64 or payload.image_base64 or ""
    try:
        return service.extract_from_base64(
            encoded,
            filename=payload.filename,
            content_type=payload.content_type,
            preprocess_mode=payload.preprocess_mode,
            min_confidence=payload.min_confidence,
        )
    except ValueError as exc:
        raise _map_service_error(exc) from exc


@router.post("/extract", response_model=OcrExtractionResponse)
async def extract_ocr_upload(
    file: UploadFile = File(...),
    preprocess_mode: Literal["auto", "high_contrast", "none"] = Form(default="auto"),
    min_confidence: float = Form(default=0.4, ge=0.0, le=1.0),
    service: OcrService = Depends(get_ocr_service),
) -> OcrExtractionResponse:
    """Legacy versioned upload endpoint for image/document text extraction."""
    return await _handle_upload_file(
        file=file,
        preprocess_mode=preprocess_mode,
        min_confidence=min_confidence,
        service=service,
    )


@router.post("/extract-base64", response_model=OcrExtractionResponse)
def extract_ocr_base64(
    payload: OcrBase64Request,
    service: OcrService = Depends(get_ocr_service),
) -> OcrExtractionResponse:
    """Legacy versioned base64 endpoint for image/document text extraction."""
    encoded = payload.file_base64 or payload.image_base64 or ""
    try:
        return service.extract_from_base64(
            encoded,
            filename=payload.filename,
            content_type=payload.content_type,
            preprocess_mode=payload.preprocess_mode,
            min_confidence=payload.min_confidence,
        )
    except ValueError as exc:
        raise _map_service_error(exc) from exc
