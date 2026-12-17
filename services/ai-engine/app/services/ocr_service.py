from __future__ import annotations

import time

import cv2
import numpy as np

from app.models.inference import decode_base64_image, decode_image_bytes
from app.models.registry import ModelRegistry
from app.schemas.ocr import OcrExtractionResponse, OcrTextBlock


class OcrService:
    """OpenCV + Pillow image preprocessing and PaddleOCR text extraction."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def extract_from_bytes(
        self,
        raw_bytes: bytes,
        *,
        preprocess_mode: str = "auto",
        min_confidence: float = 0.4,
    ) -> OcrExtractionResponse:
        rgb_img, width, height = decode_image_bytes(
            raw_bytes,
            max_bytes=self.registry.settings.max_image_bytes,
            max_pixels=self.registry.settings.max_image_pixels,
        )
        return self._run_ocr(
            rgb_img,
            width=width,
            height=height,
            preprocess_mode=preprocess_mode,
            min_confidence=min_confidence,
        )

    def extract_from_base64(
        self,
        image_base64: str,
        *,
        preprocess_mode: str = "auto",
        min_confidence: float = 0.4,
    ) -> OcrExtractionResponse:
        rgb_img, width, height = decode_base64_image(
            image_base64,
            max_bytes=self.registry.settings.max_image_bytes,
            max_pixels=self.registry.settings.max_image_pixels,
        )
        return self._run_ocr(
            rgb_img,
            width=width,
            height=height,
            preprocess_mode=preprocess_mode,
            min_confidence=min_confidence,
        )

    def _run_ocr(
        self,
        rgb_img: np.ndarray,
        *,
        width: int,
        height: int,
        preprocess_mode: str,
        min_confidence: float,
    ) -> OcrExtractionResponse:
        t0 = time.perf_counter()
        processed, applied_label = self._preprocess_with_opencv(rgb_img, preprocess_mode)

        blocks: list[OcrTextBlock] = []
        if self.registry.ocr_engine is not None:
            raw_result = self.registry.ocr_engine.ocr(processed, cls=True)
            blocks = self._parse_paddle_result(raw_result, min_confidence=min_confidence)
            backend = f"paddleocr:{self.registry.settings.ocr_lang}"
        else:
            backend = "paddleocr-unavailable"

        full_text = "\n".join(block.text for block in blocks).strip()
        avg_conf = (
            round(sum(b.confidence for b in blocks) / len(blocks), 4)
            if blocks
            else 0.0
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return OcrExtractionResponse(
            full_text=full_text,
            line_count=len(blocks),
            word_count=len(full_text.split()) if full_text else 0,
            average_confidence=avg_conf,
            image_width=width,
            image_height=height,
            preprocessing_applied=applied_label,
            blocks=blocks,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    @staticmethod
    def _preprocess_with_opencv(rgb_img: np.ndarray, mode: str) -> tuple[np.ndarray, str]:
        bgr = cv2.cvtColor(rgb_img, cv2.COLOR_RGB2BGR)
        if mode == "none":
            return bgr, "none"

        gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
        if mode == "high_contrast":
            clahe = cv2.createCLAHE(clipLimit=2.5, tileGridSize=(8, 8))
            enhanced = clahe.apply(gray)
            denoised = cv2.GaussianBlur(enhanced, (3, 3), 0)
            thresh = cv2.adaptiveThreshold(
                denoised,
                255,
                cv2.ADAPTIVE_THRESH_GAUSSIAN_C,
                cv2.THRESH_BINARY,
                15,
                4,
            )
            return cv2.cvtColor(thresh, cv2.COLOR_GRAY2BGR), "opencv-clahe-adaptive-threshold"

        # Auto preprocessing: gentle CLAHE contrast boost while preserving natural text edges
        clahe = cv2.createCLAHE(clipLimit=1.8, tileGridSize=(8, 8))
        enhanced = clahe.apply(gray)
        return cv2.cvtColor(enhanced, cv2.COLOR_GRAY2BGR), "opencv-clahe-grayscale"

    @staticmethod
    def _parse_paddle_result(raw_result: object, *, min_confidence: float) -> list[OcrTextBlock]:
        blocks: list[OcrTextBlock] = []
        if not raw_result or not isinstance(raw_result, list):
            return blocks

        for page in raw_result:
            if not page or not isinstance(page, list):
                continue
            for item in page:
                if not isinstance(item, (list, tuple)) or len(item) < 2:
                    continue
                bbox_raw, text_info = item[0], item[1]
                if not isinstance(text_info, (list, tuple)) or len(text_info) < 2:
                    continue
                text = str(text_info[0]).strip()
                conf = float(text_info[1])
                if not text or conf < min_confidence:
                    continue
                bbox = [
                    [float(pt[0]), float(pt[1])]
                    for pt in (bbox_raw or [])
                    if isinstance(pt, (list, tuple)) and len(pt) >= 2
                ]
                blocks.append(
                    OcrTextBlock(
                        text=text,
                        confidence=round(max(0.0, min(1.0, conf)), 4),
                        bbox=bbox,
                    )
                )
        return blocks
