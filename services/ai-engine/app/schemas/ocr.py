from typing import Literal

from pydantic import BaseModel, Field


class OcrBase64Request(BaseModel):
    image_base64: str = Field(..., min_length=8, max_length=25_000_000)
    preprocess_mode: Literal["auto", "high_contrast", "none"] = "auto"
    min_confidence: float = Field(default=0.4, ge=0.0, le=1.0)


class OcrTextBlock(BaseModel):
    text: str
    confidence: float = Field(..., ge=0.0, le=1.0)
    bbox: list[list[float]] = Field(default_factory=list)


class OcrExtractionResponse(BaseModel):
    full_text: str
    line_count: int
    word_count: int
    average_confidence: float = Field(..., ge=0.0, le=1.0)
    image_width: int = Field(..., ge=0)
    image_height: int = Field(..., ge=0)
    preprocessing_applied: str
    blocks: list[OcrTextBlock]
    inference_backend: str
    processing_time_ms: float
