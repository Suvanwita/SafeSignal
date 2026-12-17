from __future__ import annotations

import time
from typing import Literal

from app.schemas.abuse import AbuseDetectionRequest
from app.schemas.incident import IncidentAnalysisRequest, IncidentAnalysisResponse, RiskFactor
from app.schemas.pii import PiiDetectionRequest, PiiRedactRequest
from app.schemas.similarity import ProfileSimilarityRequest
from app.schemas.threat import ThreatDetectionRequest
from app.services.abuse_detection import AbuseDetectionService
from app.services.ocr_service import OcrService
from app.services.pii_detection import PiiDetectionService
from app.services.profile_similarity import ProfileSimilarityService
from app.services.threat_detection import ThreatDetectionService


class IncidentAnalysisService:
    """Aggregates abuse, threat, PII, OCR, and profile similarity modules for unified triage."""

    def __init__(
        self,
        *,
        abuse_service: AbuseDetectionService,
        threat_service: ThreatDetectionService,
        similarity_service: ProfileSimilarityService,
        pii_service: PiiDetectionService,
        ocr_service: OcrService,
    ) -> None:
        self.abuse_service = abuse_service
        self.threat_service = threat_service
        self.similarity_service = similarity_service
        self.pii_service = pii_service
        self.ocr_service = ocr_service

    def analyze(self, request: IncidentAnalysisRequest) -> IncidentAnalysisResponse:
        t0 = time.perf_counter()

        sections: list[str] = [f"Title: {request.title}"]
        if request.description:
            sections.append(f"Description: {request.description}")

        for rep in request.reports:
            sections.append(f"Report ({rep.platform or 'unknown'}): {rep.title}. {rep.description}")

        ocr_texts: list[str] = []
        for ev in request.evidence:
            ev_parts = [f"Evidence: {ev.title}"]
            if ev.description:
                ev_parts.append(ev.description)
            if ev.extracted_text:
                ev_parts.append(ev.extracted_text)
            if request.run_ocr_on_images and ev.image_base64:
                try:
                    ocr_res = self.ocr_service.extract_from_base64(ev.image_base64)
                    if ocr_res.full_text:
                        ocr_texts.append(ocr_res.full_text)
                        ev_parts.append(f"OCR: {ocr_res.full_text}")
                except ValueError:
                    pass
            sections.append(" ".join(ev_parts))

        aggregated_text = "\n\n".join(sections)[:20_000]

        abuse_res = self.abuse_service.detect(AbuseDetectionRequest(text=aggregated_text))
        threat_res = self.threat_service.detect(ThreatDetectionRequest(text=aggregated_text))
        pii_res = self.pii_service.detect(PiiDetectionRequest(text=aggregated_text))

        risk_factors: list[RiskFactor] = []
        if abuse_res.is_abusive:
            risk_factors.append(
                RiskFactor(
                    source="ABUSE",
                    severity=abuse_res.severity if abuse_res.severity != "NONE" else "LOW",
                    score=abuse_res.confidence,
                    summary=f"Detected {abuse_res.primary_category} signals (confidence {abuse_res.confidence:.2f}).",
                )
            )

        if threat_res.threat_detected:
            risk_factors.append(
                RiskFactor(
                    source="THREAT",
                    severity=threat_res.risk_level,
                    score=threat_res.overall_score,
                    summary=f"Detected {threat_res.top_threat_type} threat indicator (score {threat_res.overall_score:.2f}).",
                )
            )

        if pii_res.has_pii:
            pii_score = min(1.0, 0.4 + 0.15 * pii_res.total_entities)
            risk_factors.append(
                RiskFactor(
                    source="PII_EXPOSURE",
                    severity="HIGH" if pii_res.total_entities >= 3 else "MEDIUM",
                    score=round(pii_score, 4),
                    summary=f"Detected {pii_res.total_entities} sensitive PII entities in incident content.",
                )
            )

        highest_similarity: float | None = None
        if request.official_accounts and request.suspicious_profiles:
            for profile in request.suspicious_profiles:
                sim_res = self.similarity_service.compare(
                    ProfileSimilarityRequest(
                        suspicious_profile=profile,
                        official_accounts=request.official_accounts,
                    )
                )
                if highest_similarity is None or sim_res.highest_similarity_score > highest_similarity:
                    highest_similarity = sim_res.highest_similarity_score
                if sim_res.highest_similarity_score >= 0.45:
                    risk_factors.append(
                        RiskFactor(
                            source="PROFILE_SIMILARITY",
                            severity="HIGH" if sim_res.highest_similarity_score >= 0.75 else "MEDIUM",
                            score=sim_res.highest_similarity_score,
                            summary=f"Suspicious handle @{profile.handle} has {sim_res.likelihood} ({sim_res.highest_similarity_score:.2f}).",
                        )
                    )

        if len(request.reports) >= 2:
            cross_score = min(1.0, 0.45 + 0.1 * len(request.reports))
            risk_factors.append(
                RiskFactor(
                    source="CROSS_REPORT",
                    severity="HIGH" if len(request.reports) >= 3 else "MEDIUM",
                    score=round(cross_score, 4),
                    summary=f"Multiple linked abuse reports ({len(request.reports)}) indicate repeated activity.",
                )
            )

        overall_score = max((rf.score for rf in risk_factors), default=0.1)
        overall_level = self._score_to_level(overall_score)
        primary_category = self._resolve_primary_category(
            threat_detected=threat_res.threat_detected,
            top_threat=threat_res.top_threat_type,
            abuse_category=abuse_res.primary_category,
            has_pii=pii_res.has_pii,
            highest_similarity=highest_similarity,
        )

        raw_summary = (
            f"Evaluated incident '{request.title}' across {len(request.reports)} report(s), "
            f"{len(request.evidence)} evidence item(s), and {len(request.suspicious_profiles)} profile(s). "
            f"Overall risk assessed as {overall_level} ({overall_score:.2f})."
        )
        if request.redact_pii_in_summary and pii_res.has_pii:
            summary = self.pii_service.redact(
                PiiRedactRequest(text=raw_summary, strategy="CATEGORY_LABEL")
            ).redacted_text
        else:
            summary = raw_summary

        actions = list(dict.fromkeys(threat_res.recommended_actions))
        if pii_res.has_pii:
            actions.append("Redact exposed PII before sharing or exporting external incident reports.")
        if highest_similarity and highest_similarity >= 0.75:
            actions.append("File impersonation takedown with platform trust & safety teams.")

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return IncidentAnalysisResponse(
            incident_id=request.incident_id,
            overall_risk_level=overall_level,
            overall_risk_score=round(overall_score, 4),
            primary_category=primary_category,
            summary=summary,
            risk_factors=risk_factors,
            pii_exposure_detected=pii_res.has_pii,
            pii_entity_counts=pii_res.entity_counts,
            ocr_extracted_texts=ocr_texts,
            highest_impersonation_similarity=highest_similarity,
            recommended_actions=actions[:6],
            processing_time_ms=elapsed_ms,
        )

    @staticmethod
    def _score_to_level(score: float) -> Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
        if score >= 0.85:
            return "CRITICAL"
        if score >= 0.65:
            return "HIGH"
        if score >= 0.45:
            return "MEDIUM"
        return "LOW"

    @staticmethod
    def _resolve_primary_category(
        *,
        threat_detected: bool,
        top_threat: str,
        abuse_category: str,
        has_pii: bool,
        highest_similarity: float | None,
    ) -> str:
        if threat_detected and "extortion" in top_threat.lower():
            return "EXTORTION"
        if threat_detected and "doxx" in top_threat.lower():
            return "DOXXING"
        if threat_detected:
            return "THREATS"
        if highest_similarity and highest_similarity >= 0.75:
            return "IMPERSONATION"
        if abuse_category != "NONE":
            return abuse_category
        if has_pii:
            return "PRIVACY_VIOLATION"
        return "OTHER"
