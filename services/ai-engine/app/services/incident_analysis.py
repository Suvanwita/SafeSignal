from __future__ import annotations

import re
import time
from collections import Counter
from datetime import datetime, timezone
from typing import Literal

from app.schemas.abuse import AbuseDetectionRequest
from app.schemas.incident import (
    EvidenceReference,
    IncidentAnalysisRequest,
    IncidentAnalysisResponse,
    RepeatedPatternObservation,
    RiskFactor,
)
from app.schemas.pii import PiiDetectionRequest, PiiRedactRequest
from app.schemas.similarity import ProfileSimilarityRequest
from app.schemas.threat import ThreatDetectionRequest
from app.services.abuse_detection import AbuseDetectionService
from app.services.ocr_service import OcrService
from app.services.pii_detection import PiiDetectionService
from app.services.profile_similarity import ProfileSimilarityService
from app.services.threat_detection import ThreatDetectionService

_WORD_TOKEN_RE = re.compile(r"\b[a-z0-9]{4,}\b")

_STOPWORDS = frozenset(
    {
        "this",
        "that",
        "with",
        "from",
        "they",
        "them",
        "their",
        "there",
        "where",
        "when",
        "what",
        "were",
        "been",
        "have",
        "will",
        "would",
        "could",
        "should",
        "about",
        "after",
        "before",
        "because",
        "report",
        "incident",
        "evidence",
        "description",
        "message",
        "messages",
        "account",
        "user",
    }
)


class IncidentAnalysisService:
    """Transparent rule-based aggregator combining abuse, threat, PII, OCR, and profile similarity modules."""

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
        analyzed_at = datetime.now(timezone.utc)

        source_records: list[tuple[EvidenceReference, str]] = []
        inc_desc = (request.description or "").strip()
        inc_base_text = f"{request.title}. {inc_desc}".strip()
        inc_ref = EvidenceReference(
            ref_id=request.incident_id or "incident-summary",
            source_type="incident_description",
            title=request.title,
            excerpt=self._safe_excerpt(inc_base_text, request.redact_pii_in_summary),
        )
        source_records.append((inc_ref, inc_base_text))

        report_texts: list[tuple[EvidenceReference, str, str | None]] = []
        for idx, rep in enumerate(request.reports):
            rep_id = rep.report_id or f"report-{idx + 1}"
            rep_text = f"{rep.title}. {rep.description}".strip()
            ref = EvidenceReference(
                ref_id=rep_id,
                source_type="abuse_report",
                title=f"Abuse Report ({rep.platform or 'unspecified'}): {rep.title}",
                excerpt=self._safe_excerpt(rep_text, request.redact_pii_in_summary),
            )
            source_records.append((ref, rep_text))
            report_texts.append((ref, rep_text, rep.platform))

        ocr_texts: list[str] = []
        ocr_backends: list[str] = []
        for idx, ev in enumerate(request.evidence):
            ev_id = ev.evidence_id or f"evidence-{idx + 1}"
            ev_parts: list[str] = [ev.title]
            if ev.description:
                ev_parts.append(ev.description)
            if ev.extracted_text:
                ev_parts.append(ev.extracted_text)

            binary_b64 = ev.file_base64 or ev.image_base64
            if request.run_ocr_on_images and binary_b64:
                try:
                    ocr_res = self.ocr_service.extract_from_base64(
                        binary_b64,
                        filename=ev.filename,
                    )
                    ocr_backends.append(ocr_res.inference_backend)
                    if ocr_res.full_text:
                        ocr_texts.append(ocr_res.full_text)
                        ev_parts.append(ocr_res.full_text)
                except ValueError:
                    pass

            ev_combined = " ".join(ev_parts).strip()
            ev_ref = EvidenceReference(
                ref_id=ev_id,
                source_type="evidence",
                title=f"Evidence: {ev.title}",
                excerpt=self._safe_excerpt(ev_combined, request.redact_pii_in_summary),
            )
            source_records.append((ev_ref, ev_combined))

        aggregated_text = "\n\n".join(text for _, text in source_records)[:20_000]

        # Run core text detectors across full incident text AND inspect per-source hits for precise references
        abuse_res = self.abuse_service.detect(AbuseDetectionRequest(text=aggregated_text))
        threat_res = self.threat_service.detect(ThreatDetectionRequest(text=aggregated_text))
        pii_res = self.pii_service.detect(PiiDetectionRequest(text=aggregated_text))

        abuse_refs = self._match_supporting_sources(
            source_records,
            lambda txt: self.abuse_service.detect(AbuseDetectionRequest(text=txt)).is_abusive,
        )
        threat_refs = self._match_supporting_sources(
            source_records,
            lambda txt: self.threat_service.detect(ThreatDetectionRequest(text=txt)).threat_detected,
        )
        pii_refs = self._match_supporting_sources(
            source_records,
            lambda txt: self.pii_service.detect(PiiDetectionRequest(text=txt)).has_pii,
        )

        risk_factors: list[RiskFactor] = []
        rules_applied: list[str] = []

        if abuse_res.is_abusive:
            detected_names = ", ".join(abuse_res.detected_indicators) or abuse_res.primary_category
            risk_factors.append(
                RiskFactor(
                    source="ABUSE",
                    indicator_name=detected_names,
                    severity=abuse_res.severity if abuse_res.severity != "NONE" else "LOW",
                    score=abuse_res.confidence,
                    rule_triggered="Abuse indicator(s) exceeded configured classification threshold.",
                    summary=f"Detected abuse-language indicators ({detected_names}; score {abuse_res.confidence:.2f}).",
                    supporting_references=abuse_refs or [inc_ref],
                )
            )
            rules_applied.append(
                f"ABUSE_RULE: Flagged {detected_names} (severity={abuse_res.severity}, backend={abuse_res.inference_backend})."
            )

        if threat_res.threat_detected:
            threat_names = ", ".join(threat_res.detected_indicators) or threat_res.top_threat_type
            risk_factors.append(
                RiskFactor(
                    source="THREAT",
                    indicator_name=threat_names,
                    severity=threat_res.risk_level,
                    score=threat_res.overall_score,
                    rule_triggered=f"Threat-language indicators exceeded threshold under '{threat_res.context_classification}' context.",
                    summary=f"Detected threat indicators ({threat_names}; score {threat_res.overall_score:.2f}).",
                    supporting_references=threat_refs or [inc_ref],
                )
            )
            rules_applied.append(
                f"THREAT_RULE: Flagged {threat_names} (risk={threat_res.risk_level}, context={threat_res.context_classification})."
            )

        if pii_res.has_pii:
            pii_sev: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = (
                "HIGH" if pii_res.total_entities >= 3 else "MEDIUM"
            )
            pii_score = round(min(1.0, 0.4 + 0.15 * pii_res.total_entities), 4)
            entity_list = ", ".join(
                f"{k}={v}" for k, v in sorted(pii_res.entity_counts.items())
            )
            risk_factors.append(
                RiskFactor(
                    source="PII_EXPOSURE",
                    indicator_name=f"Sensitive entities ({pii_res.total_entities})",
                    severity=pii_sev,
                    score=pii_score,
                    rule_triggered="Presidio/regex sensitive entity count >= 3 triggers HIGH exposure; 1-2 triggers MEDIUM.",
                    summary=f"Detected {pii_res.total_entities} sensitive entity exposure(s): {entity_list}.",
                    supporting_references=pii_refs or [inc_ref],
                )
            )
            rules_applied.append(
                f"PII_RULE: Detected {pii_res.total_entities} sensitive entity(ies) ({entity_list})."
            )

        highest_similarity: float | None = None
        sim_backends: list[str] = []
        sim_refs: list[EvidenceReference] = []
        if request.official_accounts and request.suspicious_profiles:
            for idx, profile in enumerate(request.suspicious_profiles):
                sim_res = self.similarity_service.compare(
                    ProfileSimilarityRequest(
                        suspicious_profile=profile,
                        official_accounts=request.official_accounts,
                    )
                )
                sim_backends.append(sim_res.inference_backend)
                if sim_res.image_backend:
                    sim_backends.append(sim_res.image_backend)
                if (
                    highest_similarity is None
                    or sim_res.highest_similarity_score > highest_similarity
                ):
                    highest_similarity = sim_res.highest_similarity_score

                if sim_res.highest_similarity_score >= 0.45:
                    prof_ref = EvidenceReference(
                        ref_id=f"profile-{idx + 1}",
                        source_type="suspicious_profile",
                        title=f"Suspicious Profile @{profile.handle} ({profile.platform})",
                        excerpt=self._safe_excerpt(
                            f"Display: {profile.display_name or 'none'}; URL: {profile.profile_url or 'none'}",
                            request.redact_pii_in_summary,
                        ),
                    )
                    sim_refs.append(prof_ref)
                    prof_sev: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = (
                        "HIGH" if sim_res.highest_similarity_score >= 0.72 else "MEDIUM"
                    )
                    risk_factors.append(
                        RiskFactor(
                            source="PROFILE_SIMILARITY",
                            indicator_name=sim_res.overall_similarity_indicator,
                            severity=prof_sev,
                            score=sim_res.highest_similarity_score,
                            rule_triggered="Profile similarity >= 0.72 maps to HIGH indicator; >= 0.45 maps to MEDIUM indicator.",
                            summary=(
                                f"Profile @{profile.handle} ({profile.platform}) shows "
                                f"{sim_res.overall_similarity_indicator} ({sim_res.highest_similarity_score:.2f})."
                            ),
                            supporting_references=[prof_ref],
                        )
                    )
                    rules_applied.append(
                        f"SIMILARITY_RULE: @{profile.handle} scored {sim_res.highest_similarity_score:.2f} ({sim_res.overall_similarity_indicator})."
                    )

        repeated_observations, cross_refs = self._detect_repeated_patterns(
            report_texts=report_texts,
            source_records=source_records,
            suspicious_profiles=request.suspicious_profiles,
        )
        if repeated_observations:
            cross_sev: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = (
                "HIGH"
                if len(request.reports) >= 3 or len(repeated_observations) >= 2
                else "MEDIUM"
            )
            cross_score = round(
                min(1.0, 0.45 + 0.1 * len(request.reports) + 0.1 * len(repeated_observations)),
                4,
            )
            risk_factors.append(
                RiskFactor(
                    source="CROSS_REPORT",
                    indicator_name="Repeated cross-report patterns",
                    severity=cross_sev,
                    score=cross_score,
                    rule_triggered="Multiple abuse reports/sources share overlapping keywords, targets, or platforms.",
                    summary="; ".join(obs.description for obs in repeated_observations[:3]),
                    supporting_references=cross_refs,
                )
            )
            rules_applied.append(
                f"REPEATED_PATTERN_RULE: Observed {len(repeated_observations)} repeated pattern(s) across linked sources."
            )

        # Transparent deterministic rule-based triage aggregation (not an unvalidated predictive model)
        overall_level, overall_score, level_rule = self._aggregate_rule_based_level(
            risk_factors=risk_factors,
            threat_detected=threat_res.threat_detected,
            threat_level=threat_res.risk_level,
            abuse_detected=abuse_res.is_abusive,
            abuse_severity=abuse_res.severity,
        )
        rules_applied.append(level_rule)

        primary_category = self._resolve_primary_category(
            threat_detected=threat_res.threat_detected,
            top_threat=threat_res.top_threat_type,
            abuse_category=abuse_res.primary_category,
            has_pii=pii_res.has_pii,
            highest_similarity=highest_similarity,
        )

        all_refs_map: dict[str, EvidenceReference] = {}
        for ref in [*abuse_refs, *threat_refs, *pii_refs, *sim_refs, *cross_refs]:
            all_refs_map[ref.ref_id] = ref
        if not all_refs_map:
            all_refs_map[inc_ref.ref_id] = inc_ref
        evidence_references = list(all_refs_map.values())

        raw_summary = (
            f"Rule-based unified review of incident '{request.title}' evaluated {len(request.reports)} report(s), "
            f"{len(request.evidence)} evidence item(s), and {len(request.suspicious_profiles)} suspicious profile(s). "
            f"Identified {len(risk_factors)} risk indicator(s) and {len(repeated_observations)} repeated-pattern observation(s); "
            f"triage priority assessed as {overall_level} (non-conclusive heuristic aggregation)."
        )
        summary = (
            self.pii_service.redact(
                PiiRedactRequest(text=raw_summary, strategy="CATEGORY_LABEL")
            ).redacted_text
            if request.redact_pii_in_summary and pii_res.has_pii
            else raw_summary
        )

        actions = list(dict.fromkeys(threat_res.suggested_safety_actions))
        if abuse_res.is_abusive:
            actions.append(
                "Preserve full unedited message threads, timestamps, and URLs in the Evidence Vault for human review."
            )
        if pii_res.has_pii:
            actions.append(
                "Review and redact detected sensitive PII entities before exporting or sharing external incident reports."
            )
        if highest_similarity is not None and highest_similarity >= 0.72:
            actions.append(
                "Verify profile ownership details manually and submit impersonation documentation to the platform trust & safety team if unauthorized."
            )
        if repeated_observations:
            actions.append(
                "Review repeated-pattern observations chronologically across reports to identify sustained targeting."
            )
        if not actions:
            actions.append(
                "Continue routine monitoring and preserve source materials with cryptographic hashes."
            )
        unique_actions = list(dict.fromkeys(actions))[:6]

        model_versions = {
            "abuse_detector": abuse_res.inference_backend,
            "threat_detector": threat_res.inference_backend,
            "pii_detector": pii_res.inference_backend,
            "profile_similarity": (
                ", ".join(dict.fromkeys(sim_backends))
                if sim_backends
                else self.similarity_service._bio_backend_name()
            ),
            "ocr_document_parser": (
                ", ".join(dict.fromkeys(ocr_backends)) if ocr_backends else "not-invoked"
            ),
            "aggregation_engine": "transparent-rule-based-v1",
        }

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return IncidentAnalysisResponse(
            incident_id=request.incident_id,
            overall_risk_level=overall_level,
            overall_risk_score=round(overall_score, 4),
            aggregation_rules_applied=rules_applied,
            primary_category=primary_category,
            summary=summary,
            risk_factors=risk_factors,
            detected_risk_indicators=risk_factors,
            evidence_references=evidence_references,
            repeated_pattern_observations=repeated_observations,
            pii_exposure_detected=pii_res.has_pii,
            pii_entity_counts=pii_res.entity_counts,
            ocr_extracted_texts=ocr_texts,
            highest_impersonation_similarity=highest_similarity,
            recommended_actions=unique_actions,
            recommended_safety_actions=unique_actions,
            analyzed_at=analyzed_at,
            model_versions=model_versions,
            processing_time_ms=elapsed_ms,
        )

    def _safe_excerpt(self, raw: str, redact_pii: bool) -> str:
        snippet = " ".join(raw.split())[:220]
        if not redact_pii or not snippet:
            return snippet
        return self.pii_service.redact(
            PiiRedactRequest(text=snippet, strategy="CATEGORY_LABEL")
        ).redacted_text

    @staticmethod
    def _match_supporting_sources(
        source_records: list[tuple[EvidenceReference, str]],
        predicate,
    ) -> list[EvidenceReference]:
        matched: list[EvidenceReference] = []
        for ref, text in source_records:
            if not text.strip():
                continue
            try:
                if predicate(text):
                    matched.append(ref)
            except Exception:
                continue
        return matched

    @staticmethod
    def _detect_repeated_patterns(
        *,
        report_texts: list[tuple[EvidenceReference, str, str | None]],
        source_records: list[tuple[EvidenceReference, str]],
        suspicious_profiles: list,
    ) -> tuple[list[RepeatedPatternObservation], list[EvidenceReference]]:
        observations: list[RepeatedPatternObservation] = []
        ref_map: dict[str, EvidenceReference] = {}

        if len(report_texts) >= 2:
            platform_counts = Counter(
                (plat or "unspecified").upper()
                for _, _, plat in report_texts
                if plat
            )
            repeated_platforms = [
                (plat, count) for plat, count in platform_counts.items() if count >= 2
            ]
            if repeated_platforms:
                plat_str = ", ".join(f"{p} ({c}x)" for p, c in repeated_platforms)
                refs = [ref for ref, _, _ in report_texts]
                for r in refs:
                    ref_map[r.ref_id] = r
                observations.append(
                    RepeatedPatternObservation(
                        pattern_type="REPEATED_PLATFORM_REPORTS",
                        description=f"Multiple linked abuse reports originate from the same platform(s): {plat_str}.",
                        occurrences=len(report_texts),
                        supporting_ref_ids=[r.ref_id for r in refs],
                        matched_cues=[p for p, _ in repeated_platforms],
                    )
                )

        # Cross-source shared distinctive vocabulary across >= 2 sources
        if len(source_records) >= 2:
            token_to_refs: dict[str, list[EvidenceReference]] = {}
            for ref, txt in source_records:
                tokens = {
                    tok
                    for tok in _WORD_TOKEN_RE.findall(txt.lower())
                    if tok not in _STOPWORDS and not tok.isdigit()
                }
                for tok in tokens:
                    token_to_refs.setdefault(tok, []).append(ref)

            shared_terms = [
                (tok, refs)
                for tok, refs in token_to_refs.items()
                if len(refs) >= 2
            ]
            shared_terms.sort(key=lambda kv: len(kv[1]), reverse=True)
            if shared_terms:
                top_terms = shared_terms[:6]
                involved_refs: dict[str, EvidenceReference] = {}
                for _, refs in top_terms:
                    for r in refs:
                        involved_refs[r.ref_id] = r
                        ref_map[r.ref_id] = r
                cues = [tok for tok, _ in top_terms]
                observations.append(
                    RepeatedPatternObservation(
                        pattern_type="RECURRING_TERMINOLOGY_ACROSS_SOURCES",
                        description=(
                            f"Shared recurring terms ({', '.join(cues[:4])}) appear across "
                            f"{len(involved_refs)} separate incident sources."
                        ),
                        occurrences=max(len(refs) for _, refs in top_terms),
                        supporting_ref_ids=list(involved_refs.keys()),
                        matched_cues=cues,
                    )
                )

        if len(suspicious_profiles) >= 2:
            handles = [f"@{p.handle}" for p in suspicious_profiles]
            observations.append(
                RepeatedPatternObservation(
                    pattern_type="MULTIPLE_SUSPICIOUS_PROFILES",
                    description=f"Multiple suspicious profiles ({', '.join(handles[:4])}) are linked to this incident.",
                    occurrences=len(suspicious_profiles),
                    supporting_ref_ids=[
                        f"profile-{i + 1}" for i in range(len(suspicious_profiles))
                    ],
                    matched_cues=handles[:5],
                )
            )

        return observations, list(ref_map.values())

    @staticmethod
    def _aggregate_rule_based_level(
        *,
        risk_factors: list[RiskFactor],
        threat_detected: bool,
        threat_level: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        abuse_detected: bool,
        abuse_severity: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
    ) -> tuple[Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"], float, str]:
        if not risk_factors:
            return (
                "LOW",
                0.1,
                "TRIAGE_LEVEL_RULE: Assigned LOW priority (no active indicator rules triggered).",
            )

        max_factor_score = max(rf.score for rf in risk_factors)
        active_sources = {rf.source for rf in risk_factors}

        if (threat_detected and threat_level == "CRITICAL") or (
            abuse_detected and abuse_severity == "CRITICAL" and threat_detected
        ):
            return (
                "CRITICAL",
                max(0.85, max_factor_score),
                "TRIAGE_LEVEL_RULE: Assigned CRITICAL priority due to CRITICAL threat or combined CRITICAL abuse+threat indicator.",
            )

        if (
            (threat_detected and threat_level == "HIGH")
            or (abuse_detected and abuse_severity in {"HIGH", "CRITICAL"})
            or len(active_sources) >= 3
        ):
            return (
                "HIGH",
                max(0.7, max_factor_score),
                "TRIAGE_LEVEL_RULE: Assigned HIGH priority due to HIGH threat/abuse severity or >=3 concurrent risk domains.",
            )

        return (
            "MEDIUM",
            max(0.5, max_factor_score),
            "TRIAGE_LEVEL_RULE: Assigned MEDIUM priority because >=1 risk indicator rule triggered.",
        )

    @staticmethod
    def _resolve_primary_category(
        *,
        threat_detected: bool,
        top_threat: str,
        abuse_category: str,
        has_pii: bool,
        highest_similarity: float | None,
    ) -> str:
        if threat_detected and ("extortion" in top_threat.lower() or "conditional" in top_threat.lower()):
            return "EXTORTION"
        if threat_detected and ("doxx" in top_threat.lower() or "coercive" in top_threat.lower()):
            return "DOXXING"
        if threat_detected:
            return "THREATS"
        if highest_similarity and highest_similarity >= 0.72:
            return "IMPERSONATION"
        if abuse_category != "NONE":
            return abuse_category
        if has_pii:
            return "PRIVACY_VIOLATION"
        return "OTHER"
