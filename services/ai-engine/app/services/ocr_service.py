from __future__ import annotations

import base64
import binascii
import hashlib
import io
import os
import re
import time
import zipfile
from typing import Any, Optional
from xml.etree import ElementTree

import cv2
import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

from app.models.registry import ModelRegistry
from app.schemas.ocr import OcrExtractionResponse, OcrTextBlock, ProcessingMetadata

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_IMAGE_FORMAT_INFO: dict[str, tuple[str, str]] = {
    "PNG": ("PNG", "image/png"),
    "JPEG": ("JPEG", "image/jpeg"),
    "WEBP": ("WEBP", "image/webp"),
    "BMP": ("BMP", "image/bmp"),
    "TIFF": ("TIFF", "image/tiff"),
    "GIF": ("GIF", "image/gif"),
}

_EXECUTABLE_MAGICS: tuple[bytes, ...] = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xca\xfe\xba\xbe",
)

_MAX_DOCX_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
_MAX_DOCX_ENTRIES = 500


class UnsupportedFileError(ValueError):
    """Raised when uploaded evidence format is outside allowed image/document types."""


class CorruptedFileError(ValueError):
    """Raised when uploaded image or document fails structural parsing."""


class OcrService:
    """Safe image OCR (OpenCV + Pillow + PaddleOCR) and lightweight document parser for Evidence Vault."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def extract_from_bytes(
        self,
        raw_bytes: bytes,
        *,
        filename: Optional[str] = None,
        content_type: Optional[str] = None,
        preprocess_mode: str = "auto",
        min_confidence: float = 0.4,
    ) -> OcrExtractionResponse:
        """Analyze raw image or document bytes without mutating original evidence."""
        if not raw_bytes:
            raise CorruptedFileError("Uploaded evidence payload is empty (0 bytes).")

        max_limit = max(
            self.registry.settings.max_image_bytes,
            self.registry.settings.max_document_bytes,
        )
        if len(raw_bytes) > max_limit:
            raise ValueError(
                f"Evidence payload exceeds maximum allowed size of {max_limit} bytes."
            )

        sha256_digest = hashlib.sha256(raw_bytes).hexdigest()
        safe_name = _sanitize_filename(filename)

        for sig in _EXECUTABLE_MAGICS:
            if raw_bytes.startswith(sig):
                raise UnsupportedFileError(
                    "Executable or binary object files are not permitted for analysis."
                )

        if raw_bytes.startswith(b"%PDF-"):
            return self._extract_pdf(
                raw_bytes=raw_bytes,
                sha256_digest=sha256_digest,
                filename=safe_name,
            )

        if raw_bytes.startswith(b"PK\x03\x04"):
            return self._extract_docx_zip(
                raw_bytes=raw_bytes,
                sha256_digest=sha256_digest,
                filename=safe_name,
            )

        if _looks_like_image_bytes(raw_bytes):
            return self._extract_image(
                raw_bytes=raw_bytes,
                sha256_digest=sha256_digest,
                filename=safe_name,
                preprocess_mode=preprocess_mode,
                min_confidence=min_confidence,
            )

        if _is_allowed_plain_text(safe_name, content_type, raw_bytes):
            return self._extract_plain_text(
                raw_bytes=raw_bytes,
                sha256_digest=sha256_digest,
                filename=safe_name,
                content_type=content_type,
            )

        raise UnsupportedFileError(
            f"Unsupported or unrecognized file format for '{safe_name or 'upload'}'. "
            "Supported inputs: PNG, JPEG, WEBP, BMP, TIFF, GIF, PDF, DOCX, and UTF-8 TXT/CSV/LOG/MD."
        )

    def extract_from_base64(
        self,
        encoded_payload: str,
        *,
        filename: Optional[str] = None,
        content_type: Optional[str] = None,
        preprocess_mode: str = "auto",
        min_confidence: float = 0.4,
    ) -> OcrExtractionResponse:
        """Decode base64/data-URI payload safely and run image OCR or document parsing."""
        payload = encoded_payload.strip()
        inferred_mime = content_type
        if "," in payload and payload.lower().startswith("data:"):
            header, payload = payload.split(",", 1)
            if ";" in header:
                inferred_mime = header[5:].split(";", 1)[0].strip().lower() or content_type

        try:
            raw_bytes = base64.b64decode(payload, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CorruptedFileError("Invalid base64-encoded evidence payload.") from exc

        return self.extract_from_bytes(
            raw_bytes,
            filename=filename,
            content_type=inferred_mime,
            preprocess_mode=preprocess_mode,
            min_confidence=min_confidence,
        )

    def _extract_image(
        self,
        *,
        raw_bytes: bytes,
        sha256_digest: str,
        filename: Optional[str],
        preprocess_mode: str,
        min_confidence: float,
    ) -> OcrExtractionResponse:
        t0 = time.perf_counter()
        if len(raw_bytes) > self.registry.settings.max_image_bytes:
            raise ValueError(
                f"Image exceeds maximum allowed size of {self.registry.settings.max_image_bytes} bytes."
            )

        previous_max_pixels = Image.MAX_IMAGE_PIXELS
        Image.MAX_IMAGE_PIXELS = self.registry.settings.max_image_pixels
        try:
            with Image.open(io.BytesIO(raw_bytes)) as img:
                pil_format = (img.format or "").upper()
                if pil_format not in _IMAGE_FORMAT_INFO:
                    raise UnsupportedFileError(
                        f"Unsupported image format '{pil_format or 'unknown'}'. "
                        "Supported image formats: PNG, JPEG, WEBP, BMP, TIFF, GIF."
                    )
                img.verify()

            with Image.open(io.BytesIO(raw_bytes)) as img:
                transposed = ImageOps.exif_transpose(img)
                rgb_img = np.asarray(transposed.convert("RGB"))
                height, width = rgb_img.shape[:2]
                if width <= 0 or height <= 0 or (width * height) > self.registry.settings.max_image_pixels:
                    raise CorruptedFileError("Image dimensions are invalid or exceed pixel limit.")
        except UnsupportedFileError:
            raise
        except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError) as exc:
            raise CorruptedFileError(f"Corrupted or unreadable image file: {exc}") from exc
        finally:
            Image.MAX_IMAGE_PIXELS = previous_max_pixels

        detected_fmt, mime_type = _IMAGE_FORMAT_INFO[pil_format]
        processed, applied_label = self._preprocess_with_opencv(rgb_img, preprocess_mode)
        cv_regions = self._detect_text_regions_opencv(processed)

        warnings: list[str] = []
        blocks: list[OcrTextBlock] = []
        if self.registry.ocr_engine is not None:
            raw_result = self.registry.ocr_engine.ocr(processed, cls=True)
            blocks = self._parse_paddle_result(raw_result, min_confidence=min_confidence)
            backend = f"paddleocr:{self.registry.settings.ocr_lang}"
        else:
            backend = "paddleocr-unavailable"
            warnings.append(
                "PaddleOCR weights unavailable; returned OpenCV morphological candidate text regions."
            )

        text_regions = blocks if blocks else cv_regions
        joined_text = "\n".join(block.text for block in blocks).strip()
        sanitized_text, truncated = _sanitize_untrusted_text(
            joined_text, self.registry.settings.max_extracted_text_chars
        )

        avg_conf = (
            round(sum(b.confidence for b in blocks) / len(blocks), 4)
            if blocks
            else 0.0
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return OcrExtractionResponse(
            full_text=sanitized_text,
            line_count=len(blocks),
            word_count=len(sanitized_text.split()) if sanitized_text else 0,
            region_count=len(text_regions),
            average_confidence=avg_conf,
            image_width=width,
            image_height=height,
            preprocessing_applied=applied_label,
            blocks=blocks,
            text_regions=text_regions,
            processing_metadata=ProcessingMetadata(
                original_filename=filename,
                detected_format=detected_fmt,
                mime_type=mime_type,
                file_size_bytes=len(raw_bytes),
                sha256=sha256_digest,
                source_kind="image",
                parser_used=f"{backend}+{applied_label}+pillow",
                document_metadata={
                    "width": width,
                    "height": height,
                    "opencv_candidate_regions": len(cv_regions),
                },
                truncated=truncated,
                warnings=warnings,
            ),
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def _extract_pdf(
        self,
        *,
        raw_bytes: bytes,
        sha256_digest: str,
        filename: Optional[str],
    ) -> OcrExtractionResponse:
        t0 = time.perf_counter()
        if len(raw_bytes) > self.registry.settings.max_document_bytes:
            raise ValueError(
                f"PDF exceeds maximum allowed size of {self.registry.settings.max_document_bytes} bytes."
            )

        try:
            from pypdf import PdfReader
        except ImportError as exc:
            raise UnsupportedFileError(
                "PDF parsing library (pypdf) is not installed in this runtime."
            ) from exc

        warnings: list[str] = []
        try:
            reader = PdfReader(io.BytesIO(raw_bytes), strict=False)
            if reader.is_encrypted:
                raise CorruptedFileError(
                    "Encrypted or password-protected PDF documents cannot be parsed automatically."
                )
            total_pages = len(reader.pages)
        except CorruptedFileError:
            raise
        except Exception as exc:
            raise CorruptedFileError(f"Corrupted or unreadable PDF document: {exc}") from exc

        max_pages = self.registry.settings.max_pdf_pages
        pages_to_process = min(total_pages, max_pages)
        truncated = total_pages > max_pages
        if truncated:
            warnings.append(
                f"PDF truncated to {pages_to_process} of {total_pages} pages to preserve service latency."
            )

        blocks: list[OcrTextBlock] = []
        page_texts: list[str] = []
        for idx in range(pages_to_process):
            try:
                raw_page_text = reader.pages[idx].extract_text() or ""
            except Exception as exc:
                warnings.append(f"Page {idx + 1} failed text extraction: {exc}")
                continue
            cleaned_page, page_trunc = _sanitize_untrusted_text(
                raw_page_text, self.registry.settings.max_extracted_text_chars
            )
            truncated = truncated or page_trunc
            if cleaned_page:
                page_texts.append(cleaned_page)
                blocks.append(
                    OcrTextBlock(
                        text=cleaned_page,
                        confidence=1.0,
                        bbox=[],
                        page_number=idx + 1,
                    )
                )

        if not page_texts:
            warnings.append(
                "No embedded selectable text found in PDF (possibly scanned/image-only pages)."
            )

        combined_text = "\n\n".join(page_texts)
        final_text, text_trunc = _sanitize_untrusted_text(
            combined_text, self.registry.settings.max_extracted_text_chars
        )
        truncated = truncated or text_trunc

        doc_meta: dict[str, Any] = {}
        try:
            meta = reader.metadata
            if meta:
                for key in ("title", "author", "subject", "creator", "producer"):
                    val = getattr(meta, key, None)
                    if isinstance(val, str) and val.strip():
                        clean_val, _ = _sanitize_untrusted_text(val, 500)
                        doc_meta[key] = clean_val
        except Exception:
            pass

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return OcrExtractionResponse(
            full_text=final_text,
            line_count=len(final_text.splitlines()) if final_text else 0,
            word_count=len(final_text.split()) if final_text else 0,
            region_count=len(blocks),
            average_confidence=1.0 if blocks else 0.0,
            image_width=0,
            image_height=0,
            preprocessing_applied="none",
            blocks=blocks,
            text_regions=blocks,
            processing_metadata=ProcessingMetadata(
                original_filename=filename,
                detected_format="PDF",
                mime_type="application/pdf",
                file_size_bytes=len(raw_bytes),
                sha256=sha256_digest,
                source_kind="document",
                parser_used="pypdf",
                page_count=total_pages,
                pages_processed=pages_to_process,
                document_metadata=doc_meta,
                truncated=truncated,
                warnings=warnings,
            ),
            inference_backend="pypdf-document-parser",
            processing_time_ms=elapsed_ms,
        )

    def _extract_docx_zip(
        self,
        *,
        raw_bytes: bytes,
        sha256_digest: str,
        filename: Optional[str],
    ) -> OcrExtractionResponse:
        t0 = time.perf_counter()
        if len(raw_bytes) > self.registry.settings.max_document_bytes:
            raise ValueError(
                f"Document exceeds maximum allowed size of {self.registry.settings.max_document_bytes} bytes."
            )

        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                infos = zf.infolist()
                if len(infos) > _MAX_DOCX_ENTRIES:
                    raise CorruptedFileError("Archive contains excessive entries (zip-bomb guard).")
                total_uncompressed = sum(info.file_size for info in infos)
                if total_uncompressed > _MAX_DOCX_UNCOMPRESSED_BYTES:
                    raise CorruptedFileError("Document archive uncompressed size exceeds safety limit.")
                if "word/document.xml" not in zf.namelist():
                    raise UnsupportedFileError(
                        "ZIP archive is not a valid DOCX document (missing word/document.xml)."
                    )
                xml_bytes = zf.read("word/document.xml")
        except (UnsupportedFileError, CorruptedFileError):
            raise
        except Exception as exc:
            raise CorruptedFileError(f"Corrupted or malformed DOCX archive: {exc}") from exc

        try:
            # Disallow DTD/ENTITY constructs before XML parsing
            if b"<!DOCTYPE" in xml_bytes[:4096].upper() or b"<!ENTITY" in xml_bytes[:4096].upper():
                raise CorruptedFileError("Disallowed XML DTD/ENTITY declaration detected in DOCX.")
            root = ElementTree.fromstring(xml_bytes)
        except CorruptedFileError:
            raise
        except ElementTree.ParseError as exc:
            raise CorruptedFileError(f"Corrupted DOCX XML payload: {exc}") from exc

        paragraphs: list[str] = []
        w_ns = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
        for para in root.iter(f"{w_ns}p"):
            runs = [elem.text for elem in para.iter(f"{w_ns}t") if elem.text]
            joined = "".join(runs).strip()
            if joined:
                paragraphs.append(joined)

        blocks = [
            OcrTextBlock(text=p, confidence=1.0, bbox=[])
            for p in paragraphs
        ]
        raw_full = "\n".join(paragraphs)
        final_text, truncated = _sanitize_untrusted_text(
            raw_full, self.registry.settings.max_extracted_text_chars
        )
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return OcrExtractionResponse(
            full_text=final_text,
            line_count=len(blocks),
            word_count=len(final_text.split()) if final_text else 0,
            region_count=len(blocks),
            average_confidence=1.0 if blocks else 0.0,
            image_width=0,
            image_height=0,
            preprocessing_applied="none",
            blocks=blocks,
            text_regions=blocks,
            processing_metadata=ProcessingMetadata(
                original_filename=filename,
                detected_format="DOCX",
                mime_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                file_size_bytes=len(raw_bytes),
                sha256=sha256_digest,
                source_kind="document",
                parser_used="zipfile-xml-docx-parser",
                document_metadata={"paragraph_count": len(blocks)},
                truncated=truncated,
            ),
            inference_backend="docx-xml-parser",
            processing_time_ms=elapsed_ms,
        )

    def _extract_plain_text(
        self,
        *,
        raw_bytes: bytes,
        sha256_digest: str,
        filename: Optional[str],
        content_type: Optional[str],
    ) -> OcrExtractionResponse:
        t0 = time.perf_counter()
        if len(raw_bytes) > self.registry.settings.max_document_bytes:
            raise ValueError(
                f"Text document exceeds maximum allowed size of {self.registry.settings.max_document_bytes} bytes."
            )

        try:
            decoded = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CorruptedFileError("File is not valid UTF-8 text or recognized binary format.") from exc

        final_text, truncated = _sanitize_untrusted_text(
            decoded, self.registry.settings.max_extracted_text_chars
        )
        lines = [line.strip() for line in final_text.splitlines() if line.strip()]
        blocks = [OcrTextBlock(text=line, confidence=1.0, bbox=[]) for line in lines[:500]]
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return OcrExtractionResponse(
            full_text=final_text,
            line_count=len(lines),
            word_count=len(final_text.split()) if final_text else 0,
            region_count=len(blocks),
            average_confidence=1.0 if final_text else 0.0,
            image_width=0,
            image_height=0,
            preprocessing_applied="none",
            blocks=blocks,
            text_regions=blocks,
            processing_metadata=ProcessingMetadata(
                original_filename=filename,
                detected_format="TXT",
                mime_type=content_type or "text/plain",
                file_size_bytes=len(raw_bytes),
                sha256=sha256_digest,
                source_kind="document",
                parser_used="utf8-text-parser",
                truncated=truncated,
            ),
            inference_backend="utf8-text-parser",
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

        clahe = cv2.createCLAHE(clipLimit=1.8, tileGridSize=(8, 8))
        enhanced = clahe.apply(gray)
        return cv2.cvtColor(enhanced, cv2.COLOR_GRAY2BGR), "opencv-clahe-grayscale"

    @staticmethod
    def _detect_text_regions_opencv(processed_bgr: np.ndarray) -> list[OcrTextBlock]:
        """Locate geometric candidate text-line regions using OpenCV morphological gradients."""
        gray = cv2.cvtColor(processed_bgr, cv2.COLOR_BGR2GRAY)
        grad_kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
        grad = cv2.morphologyEx(gray, cv2.MORPH_GRADIENT, grad_kernel)
        _, binary = cv2.threshold(grad, 0, 255, cv2.THRESH_BINARY | cv2.THRESH_OTSU)
        connect_kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (15, 3))
        connected = cv2.morphologyEx(binary, cv2.MORPH_CLOSE, connect_kernel)

        contours, _ = cv2.findContours(connected, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
        regions: list[OcrTextBlock] = []
        img_h, img_w = gray.shape[:2]
        for cnt in contours:
            x, y, w, h = cv2.boundingRect(cnt)
            if w < 12 or h < 6:
                continue
            if w >= img_w * 0.98 and h >= img_h * 0.98:
                continue
            bbox = [
                [float(x), float(y)],
                [float(x + w), float(y)],
                [float(x + w), float(y + h)],
                [float(x), float(y + h)],
            ]
            regions.append(
                OcrTextBlock(
                    text="",
                    confidence=0.0,
                    bbox=bbox,
                    bounding_rect={
                        "x": float(x),
                        "y": float(y),
                        "width": float(w),
                        "height": float(h),
                    },
                )
            )
        regions.sort(key=lambda r: (r.bounding_rect["y"] if r.bounding_rect else 0.0))
        return regions[:200]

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
                text, _ = _sanitize_untrusted_text(str(text_info[0]).strip(), 20_000)
                conf = float(text_info[1])
                if not text or conf < min_confidence:
                    continue
                bbox = [
                    [float(pt[0]), float(pt[1])]
                    for pt in (bbox_raw or [])
                    if isinstance(pt, (list, tuple)) and len(pt) >= 2
                ]
                bounding_rect = None
                if bbox:
                    xs = [pt[0] for pt in bbox]
                    ys = [pt[1] for pt in bbox]
                    bounding_rect = {
                        "x": min(xs),
                        "y": min(ys),
                        "width": max(0.0, max(xs) - min(xs)),
                        "height": max(0.0, max(ys) - min(ys)),
                    }
                blocks.append(
                    OcrTextBlock(
                        text=text,
                        confidence=round(max(0.0, min(1.0, conf)), 4),
                        bbox=bbox,
                        bounding_rect=bounding_rect,
                    )
                )
        return blocks


def _looks_like_image_bytes(raw_bytes: bytes) -> bool:
    if raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return True
    if raw_bytes.startswith(b"\xff\xd8\xff"):
        return True
    if raw_bytes.startswith((b"GIF87a", b"GIF89a")):
        return True
    if raw_bytes.startswith(b"BM"):
        return True
    if raw_bytes.startswith((b"II*\x00", b"MM\x00*")):
        return True
    if len(raw_bytes) >= 12 and raw_bytes[:4] == b"RIFF" and raw_bytes[8:12] == b"WEBP":
        return True
    return False


def _is_allowed_plain_text(
    filename: Optional[str], content_type: Optional[str], raw_bytes: bytes
) -> bool:
    if b"\x00" in raw_bytes[:4096]:
        return False
    ext = os.path.splitext(filename or "")[1].lower()
    allowed_exts = {".txt", ".log", ".csv", ".md", ".json"}
    allowed_mimes = {"text/plain", "text/csv", "text/markdown", "application/json"}
    if ext in allowed_exts:
        return True
    if content_type and content_type.split(";")[0].strip().lower() in allowed_mimes:
        return True
    return False


def _sanitize_filename(filename: Optional[str]) -> Optional[str]:
    if not filename:
        return None
    base = os.path.basename(filename.replace("\\", "/"))
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip()
    return cleaned[:255] if cleaned else None


def _sanitize_untrusted_text(text: str, max_chars: int) -> tuple[str, bool]:
    cleaned = _CONTROL_CHARS_RE.sub("", text).strip()
    if len(cleaned) > max_chars:
        return cleaned[:max_chars], True
    return cleaned, False
