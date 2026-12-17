import json

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status
from fastapi.datastructures import UploadFile as StarletteUploadFile
from pydantic import ValidationError

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.pii import (
    PiiDetectionRequest,
    PiiDetectionResponse,
    PiiRedactRequest,
    PiiRedactResponse,
    PrivacyAnalysisResponse,
    PrivacyAnalyzeRequest,
)
from app.services.ocr_service import CorruptedFileError, OcrService, UnsupportedFileError
from app.services.pii_detection import PiiDetectionService

router = APIRouter(prefix="/api/v1/pii", tags=["PII Detection"])
analyze_router = APIRouter(prefix="/analyze", tags=["PII Detection"])


def get_pii_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> PiiDetectionService:
    return PiiDetectionService(registry, OcrService(registry))


@analyze_router.post("/privacy", response_model=PrivacyAnalysisResponse)
async def analyze_privacy(
    request: Request,
    service: PiiDetectionService = Depends(get_pii_service),
) -> PrivacyAnalysisResponse:
    """Analyze text and/or OCR-extracted screenshot/document content for sensitive PII locally without external APIs."""
    content_type = (request.headers.get("content-type") or "").lower()

    if "application/json" in content_type:
        try:
            body = await request.json()
            payload = PrivacyAnalyzeRequest.model_validate(body)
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

        try:
            return service.analyze_privacy(payload)
        except UnsupportedFileError as exc:
            raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail=str(exc)) from exc
        except (CorruptedFileError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if "multipart/form-data" in content_type:
        form = await request.form()
        uploaded = form.get("file")
        raw_bytes: bytes | None = None
        filename: str | None = None
        file_ct: str | None = None

        if isinstance(uploaded, (UploadFile, StarletteUploadFile)):
            max_bytes = max(
                service.registry.settings.max_image_bytes,
                service.registry.settings.max_document_bytes,
            )
            raw_bytes = await uploaded.read(max_bytes + 1)
            if len(raw_bytes) > max_bytes:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"Uploaded file exceeds maximum allowed size of {max_bytes} bytes.",
                )
            filename = uploaded.filename
            file_ct = uploaded.content_type

        def _optional_json_list(field_name: str):
            raw_val = form.get(field_name)
            if raw_val is None or str(raw_val).strip() == "":
                return None
            try:
                parsed = json.loads(str(raw_val))
                if isinstance(parsed, list):
                    return parsed
            except json.JSONDecodeError:
                pass
            return [item.strip() for item in str(raw_val).split(",") if item.strip()]

        text_val = form.get("text")
        try:
            payload = PrivacyAnalyzeRequest(
                text=str(text_val) if text_val is not None else None,
                file_base64=None if raw_bytes is not None else None,
                filename=filename,
                content_type=file_ct,
                preprocess_mode=str(form.get("preprocess_mode") or "auto"),  # type: ignore[arg-type]
                min_ocr_confidence=float(form.get("min_ocr_confidence") or 0.4),
                strategy=str(form.get("strategy") or "CATEGORY_LABEL"),  # type: ignore[arg-type]
                score_threshold=float(form.get("score_threshold") or 0.35),
                custom_identifiers=_optional_json_list("custom_identifiers") or [],
                approved_entity_ids=_optional_json_list("approved_entity_ids"),
                excluded_entity_ids=_optional_json_list("excluded_entity_ids") or [],
            ) if raw_bytes is None else PrivacyAnalyzeRequest.model_construct(
                text=str(text_val) if text_val is not None else None,
                filename=filename,
                content_type=file_ct,
                preprocess_mode=str(form.get("preprocess_mode") or "auto"),
                min_ocr_confidence=float(form.get("min_ocr_confidence") or 0.4),
                language=str(form.get("language") or "en"),
                entities=None,
                score_threshold=float(form.get("score_threshold") or 0.35),
                custom_identifiers=_optional_json_list("custom_identifiers") or [],
                custom_patterns=[],
                strategy=str(form.get("strategy") or "CATEGORY_LABEL"),
                custom_placeholder=str(form.get("custom_placeholder")) if form.get("custom_placeholder") else None,
                approved_entity_ids=_optional_json_list("approved_entity_ids"),
                excluded_entity_ids=_optional_json_list("excluded_entity_ids") or [],
            )
        except ValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail=exc.errors(),
            ) from exc

        try:
            return service.analyze_privacy(
                payload,
                uploaded_bytes=raw_bytes,
                uploaded_filename=filename,
                uploaded_content_type=file_ct,
            )
        except UnsupportedFileError as exc:
            raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail=str(exc)) from exc
        except (CorruptedFileError, ValueError) as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    raise HTTPException(
        status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
        detail="Send application/json or multipart/form-data to /analyze/privacy.",
    )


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
