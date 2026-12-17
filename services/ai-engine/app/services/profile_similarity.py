from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

import cv2
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.models.inference import (
    cosine_similarity_vectors,
    decode_base64_image,
    levenshtein_similarity,
    normalize_homoglyphs,
    run_in_inference_mode,
)
from app.models.registry import ModelRegistry
from app.schemas.similarity import (
    OfficialAccountCandidate,
    ProfileMatchBreakdown,
    ProfileSimilarityRequest,
    ProfileSimilarityResponse,
    SimilarityDimensionScore,
    SimilarityIndicatorLevel,
    SuspiciousProfileInput,
)

_DIMENSION_WEIGHTS: dict[str, float] = {
    "username": 0.35,
    "display_name": 0.20,
    "bio": 0.20,
    "url_domain": 0.15,
    "profile_image": 0.10,
}

_IMPERSONATION_AFFIXES: tuple[str, ...] = (
    "official",
    "real",
    "support",
    "help",
    "helpdesk",
    "team",
    "admin",
    "verify",
    "verified",
    "security",
    "backup",
    "news",
    "hq",
    "staff",
    "service",
    "desk",
)

_EXPECTED_PLATFORM_HOSTS: dict[str, tuple[str, ...]] = {
    "X": ("x.com", "twitter.com"),
    "TWITTER": ("x.com", "twitter.com"),
    "INSTAGRAM": ("instagram.com",),
    "FACEBOOK": ("facebook.com", "fb.com"),
    "TIKTOK": ("tiktok.com",),
    "YOUTUBE": ("youtube.com", "youtu.be"),
    "LINKEDIN": ("linkedin.com",),
    "TELEGRAM": ("t.me", "telegram.me"),
    "WHATSAPP": ("wa.me", "whatsapp.com"),
    "DISCORD": ("discord.com", "discord.gg"),
    "REDDIT": ("reddit.com",),
}

_KNOWN_SOCIAL_HOSTS: set[str] = {
    host for hosts in _EXPECTED_PLATFORM_HOSTS.values() for host in hosts
}

_STANDARD_LIMITATIONS: list[str] = [
    "Similarity indicators do not declare or prove impersonation; fan, parody, commentary, or coincidentally similar handles can score high.",
    "Image similarity uses non-facial visual color, spatial layout, edge-orientation, and texture embeddings only. It does NOT use face recognition, does NOT identify individuals, and must NOT be treated as proof that two profiles belong to the same person.",
    "Baseline official accounts are user-declared and not independently verified by external platforms.",
    "Cross-platform formatting differences, missing fields, and shortened or unprovided URLs reduce comparability.",
]


@dataclass
class _ImageRepresentation:
    embedding: Optional[np.ndarray]
    hsv_hist: Optional[np.ndarray]
    source: str
    error: Optional[str] = None


class ProfileSimilarityService:
    """NLP + computer-vision profile similarity service for SafeSignal Identity Protection."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def compare(self, request: ProfileSimilarityRequest) -> ProfileSimilarityResponse:
        t0 = time.perf_counter()
        suspicious = request.suspicious_profile

        bio_texts = [(suspicious.bio or "").strip()] + [
            (acc.bio or "").strip() for acc in request.official_accounts
        ]
        bio_scores, bio_backend = self._compute_bio_similarities(bio_texts)

        susp_img_rep = self._extract_image_representation(
            image_base64=suspicious.profile_image_base64,
            precomputed_embedding=suspicious.image_embedding,
        )
        image_backend_used: Optional[str] = None

        comparisons: list[ProfileMatchBreakdown] = []
        for idx, official in enumerate(request.official_accounts):
            off_img_rep = self._extract_image_representation(
                image_base64=official.profile_image_base64,
                precomputed_embedding=official.image_embedding,
            )

            breakdown, used_img_backend = self._compare_single(
                suspicious=suspicious,
                official=official,
                bio_score=bio_scores[idx],
                bio_backend=bio_backend,
                susp_img=susp_img_rep,
                off_img=off_img_rep,
            )
            if used_img_backend:
                image_backend_used = used_img_backend
            comparisons.append(breakdown)

        comparisons.sort(key=lambda item: item.overall_similarity, reverse=True)
        best = comparisons[0] if comparisons else None
        highest = best.overall_similarity if best else 0.0
        best_id = best.official_account_id if best else None
        indicator_level = self._classify_level(highest)

        individual_scores: dict[str, Optional[float]] = (
            {
                "username_similarity": best.handle_similarity,
                "display_name_similarity": best.display_name_similarity,
                "bio_semantic_similarity": best.bio_semantic_similarity,
                "profile_image_similarity": best.profile_image_similarity,
                "url_domain_similarity": best.url_domain_similarity,
            }
            if best
            else {}
        )

        explanation_of_matching_signals = list(best.matching_signals) if best else []
        if best and not explanation_of_matching_signals:
            explanation_of_matching_signals.append(best.explanation_summary)

        missing_information = list(best.missing_information) if best else []
        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)

        return ProfileSimilarityResponse(
            likelihood=indicator_level,
            overall_similarity_indicator=indicator_level,
            highest_similarity_score=round(highest, 4),
            best_match_account_id=best_id,
            individual_scores=individual_scores,
            comparisons=comparisons,
            explanation_of_matching_signals=explanation_of_matching_signals,
            missing_information=missing_information,
            limitations=list(_STANDARD_LIMITATIONS),
            inference_backend=bio_backend,
            image_backend=image_backend_used,
            processing_time_ms=elapsed_ms,
        )

    def _compare_single(
        self,
        suspicious: SuspiciousProfileInput,
        official: OfficialAccountCandidate,
        bio_score: float,
        bio_backend: str,
        susp_img: _ImageRepresentation,
        off_img: _ImageRepresentation,
    ) -> tuple[ProfileMatchBreakdown, Optional[str]]:
        missing_info: list[str] = []
        cues: list[str] = []
        matching_signals: list[str] = []

        # 1. Username character-level similarity
        handle_sim, homoglyph_detected, handle_cues, handle_expl = self._score_username(
            suspicious.handle, official.handle
        )
        cues.extend(handle_cues)
        if handle_sim >= 0.65 or homoglyph_detected:
            matching_signals.append(handle_expl)

        username_dim = SimilarityDimensionScore(
            score=round(handle_sim, 4),
            available=True,
            weight=_DIMENSION_WEIGHTS["username"],
            method="character-levenshtein+homoglyph+ngram-tfidf",
            explanation=handle_expl,
        )

        # 2. Display-name similarity
        susp_name = (suspicious.display_name or "").strip()
        off_name = (official.display_name or "").strip()
        if susp_name and off_name:
            name_sim, name_cues, name_expl = self._score_display_name(
                susp_name, off_name, official.handle
            )
            cues.extend(name_cues)
            if name_sim >= 0.6:
                matching_signals.append(name_expl)
            display_dim = SimilarityDimensionScore(
                score=round(name_sim, 4),
                available=True,
                weight=_DIMENSION_WEIGHTS["display_name"],
                method="character-levenshtein+token-jaccard+ngram-tfidf",
                explanation=name_expl,
            )
            name_score_out: Optional[float] = round(name_sim, 4)
        else:
            if not susp_name:
                missing_info.append("Suspicious profile display name was not provided.")
            if not off_name:
                missing_info.append(
                    f"Declared official account @{official.handle} has no display name set."
                )
            display_dim = SimilarityDimensionScore(
                score=None,
                available=False,
                weight=_DIMENSION_WEIGHTS["display_name"],
                method="character-levenshtein+token-jaccard",
                explanation="Display-name similarity skipped because one or both display names are missing.",
            )
            name_score_out = None

        # 3. Bio semantic similarity (Sentence Transformers)
        susp_bio = (suspicious.bio or "").strip()
        off_bio = (official.bio or "").strip()
        if susp_bio and off_bio:
            bio_val = round(max(0.0, min(1.0, bio_score)), 4)
            if bio_val >= 0.55:
                cue_msg = f"High semantic bio similarity ({round(bio_val * 100)}%)"
                cues.append(cue_msg)
                matching_signals.append(
                    f"Bio text shows {round(bio_val * 100)}% semantic similarity via {bio_backend}."
                )
            bio_expl = (
                f"Semantic bio similarity is {round(bio_val * 100)}% using {bio_backend}."
            )
            bio_dim = SimilarityDimensionScore(
                score=bio_val,
                available=True,
                weight=_DIMENSION_WEIGHTS["bio"],
                method=bio_backend,
                explanation=bio_expl,
            )
            bio_score_out: Optional[float] = bio_val
        else:
            if not susp_bio:
                missing_info.append("Suspicious profile bio text was not provided.")
            if not off_bio:
                missing_info.append(
                    f"Declared official account @{official.handle} has no bio or baseline description text."
                )
            bio_dim = SimilarityDimensionScore(
                score=None,
                available=False,
                weight=_DIMENSION_WEIGHTS["bio"],
                method=bio_backend,
                explanation="Bio semantic comparison skipped because bio text is missing on one or both profiles.",
            )
            bio_score_out = None

        # 4. Profile image visual similarity (non-facial OpenCV + Pillow embeddings)
        used_img_backend: Optional[str] = None
        if susp_img.embedding is not None and off_img.embedding is not None:
            img_sim = self._compare_image_representations(susp_img, off_img)
            used_img_backend = "opencv-pillow-nonfacial-embedding"
            if img_sim >= 0.72:
                cues.append(f"Visual avatar likeness ({round(img_sim * 100)}%, non-facial)")
                matching_signals.append(
                    f"Non-facial avatar visual embedding similarity is {round(img_sim * 100)}% "
                    "(color/layout/edge similarity only; does not identify individuals or prove same ownership)."
                )
            img_expl = (
                f"Non-facial visual embedding similarity is {round(img_sim * 100)}% "
                "(color histogram, spatial layout, Sobel edges, DCT texture). Does not use face recognition or confirm identity."
            )
            img_dim = SimilarityDimensionScore(
                score=round(img_sim, 4),
                available=True,
                weight=_DIMENSION_WEIGHTS["profile_image"],
                method=used_img_backend,
                explanation=img_expl,
            )
            img_score_out: Optional[float] = round(img_sim, 4)
        else:
            if susp_img.error:
                missing_info.append(f"Suspicious profile image could not be decoded: {susp_img.error}")
            elif susp_img.embedding is None:
                if suspicious.profile_image_url:
                    missing_info.append(
                        "Suspicious profile image URL was supplied without raw image bytes; automatic remote image fetching is disabled for security."
                    )
                else:
                    missing_info.append("Suspicious profile avatar image was not supplied.")

            if off_img.error:
                missing_info.append(f"Official account reference image could not be decoded: {off_img.error}")
            elif off_img.embedding is None:
                if official.profile_image_url:
                    missing_info.append(
                        f"Official account @{official.handle} image URL provided without image bytes."
                    )
                else:
                    missing_info.append(
                        f"No reference avatar image supplied for declared official account @{official.handle}."
                    )

            img_dim = SimilarityDimensionScore(
                score=None,
                available=False,
                weight=_DIMENSION_WEIGHTS["profile_image"],
                method="opencv-pillow-nonfacial-embedding",
                explanation="Visual image comparison skipped because avatar image bytes or embeddings were not available for both profiles.",
            )
            img_score_out = None

        # 5. URL and domain comparison
        url_sim, url_available, url_cues, url_expl = self._score_url_and_domain(
            suspicious_platform=suspicious.platform,
            suspicious_url=suspicious.profile_url,
            official_handle=official.handle,
            official_url=official.profile_url,
        )
        cues.extend(url_cues)
        if url_available and url_sim is not None and url_sim >= 0.55:
            matching_signals.append(url_expl)
        if not url_available:
            missing_info.append("Suspicious profile URL was missing or invalid for domain comparison.")

        url_dim = SimilarityDimensionScore(
            score=round(url_sim, 4) if url_sim is not None else None,
            available=url_available,
            weight=_DIMENSION_WEIGHTS["url_domain"],
            method="url-domain-host-and-slug",
            explanation=url_expl,
        )

        dimension_scores = {
            "username": username_dim,
            "display_name": display_dim,
            "bio": bio_dim,
            "url_domain": url_dim,
            "profile_image": img_dim,
        }

        available_dims = [dim for dim in dimension_scores.values() if dim.available and dim.score is not None]
        total_weight = sum(dim.weight for dim in available_dims)
        overall = (
            sum((dim.score or 0.0) * dim.weight for dim in available_dims) / total_weight
            if total_weight > 0
            else handle_sim
        )
        overall_bounded = round(max(0.0, min(1.0, overall)), 4)
        indicator_level = self._classify_level(overall_bounded)

        summary = (
            f"{indicator_level.replace('_', ' ').title()} ({round(overall_bounded * 100)}%) "
            f"comparing @{suspicious.handle.lstrip('@')} to user-declared @{official.handle.lstrip('@')} "
            f"across {len(available_dims)} available signal(s). Automated indicator only; does not confirm impersonation."
        )

        breakdown = ProfileMatchBreakdown(
            official_account_id=official.id,
            official_handle=official.handle,
            platform=official.platform,
            overall_similarity=overall_bounded,
            overall_similarity_indicator=indicator_level,
            handle_similarity=round(handle_sim, 4),
            display_name_similarity=name_score_out,
            bio_semantic_similarity=bio_score_out,
            profile_image_similarity=img_score_out,
            url_domain_similarity=round(url_sim, 4) if url_sim is not None else None,
            homoglyph_detected=homoglyph_detected,
            impersonation_cues=list(dict.fromkeys(cues)),
            matching_signals=list(dict.fromkeys(matching_signals)),
            dimension_scores=dimension_scores,
            missing_information=list(dict.fromkeys(missing_info)),
            explanation_summary=summary,
        )
        return breakdown, used_img_backend

    def _score_username(
        self, suspicious_handle: str, official_handle: str
    ) -> tuple[float, bool, list[str], str]:
        susp_raw = suspicious_handle.lower().strip().lstrip("@")
        off_raw = official_handle.lower().strip().lstrip("@")
        susp_norm = normalize_homoglyphs(susp_raw)
        off_norm = normalize_homoglyphs(off_raw)

        raw_lev = levenshtein_similarity(susp_raw, off_raw)
        norm_lev = levenshtein_similarity(susp_norm, off_norm)
        ngram_sim = self._char_ngram_cosine(susp_norm, off_norm)

        handle_sim = max(raw_lev, norm_lev, (0.7 * norm_lev) + (0.3 * ngram_sim))
        homoglyph_detected = susp_raw != susp_norm and norm_lev > raw_lev

        cues: list[str] = []
        notes: list[str] = []
        if homoglyph_detected:
            cues.append("Homoglyph or leetspeak character substitution in handle")
            notes.append("homoglyph/leetspeak lookalike substitution detected")

        if off_norm and off_norm in susp_norm and off_norm != susp_norm:
            cues.append("Suspicious handle embeds official brand handle")
            notes.append(f'contains official handle token "{off_raw}"')
            handle_sim = max(handle_sim, 0.82)

        tokens = {tok for tok in re.split(r"[^a-z0-9]+", susp_norm) if tok}
        matched_affixes = [aff for aff in _IMPERSONATION_AFFIXES if aff in tokens]
        if matched_affixes and (handle_sim >= 0.55 or (off_norm and off_norm in susp_norm)):
            cues.append(f"Impersonation-style affix ({', '.join(matched_affixes[:3])})")
            notes.append(f"uses support/official affix ({', '.join(matched_affixes[:3])})")
            handle_sim = max(handle_sim, 0.8)

        if handle_sim >= 0.75:
            cues.append(f"High handle similarity ({round(handle_sim * 100)}%)")

        explanation = (
            f'Username "@{susp_raw}" scored {round(handle_sim * 100)}% character-level similarity '
            f'against "@{off_raw}"'
            + (f" ({'; '.join(notes)})." if notes else ".")
        )
        return min(1.0, handle_sim), homoglyph_detected, cues, explanation

    def _score_display_name(
        self, suspicious_name: str, official_name: str, official_handle: str
    ) -> tuple[float, list[str], str]:
        s_lower = suspicious_name.lower().strip()
        o_lower = official_name.lower().strip()
        s_norm = normalize_homoglyphs(s_lower)
        o_norm = normalize_homoglyphs(o_lower)

        lev = max(
            levenshtein_similarity(s_lower, o_lower),
            levenshtein_similarity(s_norm, o_norm),
        )
        ngram = self._char_ngram_cosine(s_norm, o_norm)

        s_tokens = {t for t in re.split(r"[^a-z0-9]+", s_norm) if len(t) > 1}
        o_tokens = {t for t in re.split(r"[^a-z0-9]+", o_norm) if len(t) > 1}
        union = s_tokens | o_tokens
        jaccard = (len(s_tokens & o_tokens) / len(union)) if union else 0.0

        score = max(lev, (0.5 * lev) + (0.3 * jaccard) + (0.2 * ngram))
        off_handle_clean = re.sub(r"[^a-z0-9]", "", normalize_homoglyphs(official_handle))
        s_compact = re.sub(r"[^a-z0-9]", "", s_norm)
        if len(off_handle_clean) >= 4 and off_handle_clean in s_compact:
            score = max(score, 0.78)

        cues: list[str] = []
        if score >= 0.75:
            cues.append(f"Matching display name ({round(score * 100)}%)")

        explanation = (
            f'Display name "{suspicious_name}" shows {round(score * 100)}% similarity '
            f'to "{official_name}".'
        )
        return min(1.0, score), cues, explanation

    @staticmethod
    def _score_url_and_domain(
        suspicious_platform: str,
        suspicious_url: Optional[str],
        official_handle: str,
        official_url: Optional[str],
    ) -> tuple[Optional[float], bool, list[str], str]:
        if not suspicious_url or not suspicious_url.strip():
            return None, False, [], "No suspicious profile URL was provided for domain analysis."

        sus_parsed = _safe_parse_url(suspicious_url)
        if sus_parsed is None:
            return None, False, [], "Submitted profile URL could not be parsed as a valid http/https URL."

        sus_host, sus_slug = sus_parsed
        off_parsed = _safe_parse_url(official_url) if official_url else None
        off_norm_handle = normalize_homoglyphs(official_handle)

        expected_hosts = _EXPECTED_PLATFORM_HOSTS.get(suspicious_platform.upper(), ())
        matches_platform_host = not expected_hosts or any(
            sus_host == exp or sus_host.endswith(f".{exp}") for exp in expected_hosts
        )

        cues: list[str] = []
        reasons: list[str] = []
        score = 0.0

        if not matches_platform_host:
            score = max(score, 0.55)
            cues.append("Non-standard domain for declared platform")
            reasons.append(
                f'domain "{sus_host}" does not match expected {suspicious_platform} host(s)'
            )

        if sus_slug and off_norm_handle:
            slug_norm = normalize_homoglyphs(sus_slug)
            slug_sim = max(
                levenshtein_similarity(sus_slug, official_handle.lower().lstrip("@")),
                levenshtein_similarity(slug_norm, off_norm_handle),
            )
            if off_norm_handle in slug_norm and off_norm_handle != slug_norm:
                slug_sim = max(slug_sim, 0.8)
            if slug_sim >= 0.7:
                score = max(score, slug_sim)
                cues.append("URL handle slug resembles official handle")
                reasons.append(
                    f'URL path "/{sus_slug}" closely resembles "{official_handle}" ({round(slug_sim * 100)}%)'
                )

        if off_parsed is not None:
            off_host, _ = off_parsed
            both_known_social = sus_host in _KNOWN_SOCIAL_HOSTS and off_host in _KNOWN_SOCIAL_HOSTS
            if sus_host == off_host and not both_known_social:
                score = max(score, 0.85)
                reasons.append(f'shares custom domain "{sus_host}"')
            elif not both_known_social:
                host_sim = max(
                    levenshtein_similarity(sus_host, off_host),
                    levenshtein_similarity(normalize_homoglyphs(sus_host), normalize_homoglyphs(off_host)) * 0.96,
                )
                if host_sim >= 0.7:
                    score = max(score, host_sim)
                    cues.append(f'Lookalike domain "{sus_host}" vs "{off_host}"')
                    reasons.append(
                        f'domain "{sus_host}" is {round(host_sim * 100)}% similar to "{off_host}"'
                    )
            elif sus_host == off_host:
                score = max(score, 0.3)
                reasons.append(f'hosted on same platform domain "{sus_host}"')

        score = round(min(1.0, max(0.0, score)), 4)
        explanation = (
            f"URL/domain comparison ({round(score * 100)}%): {'; '.join(reasons)}."
            if reasons
            else f'URL "{sus_host}" shows low domain/slug overlap ({round(score * 100)}%).'
        )
        return score, True, cues, explanation

    def _extract_image_representation(
        self,
        image_base64: Optional[str],
        precomputed_embedding: Optional[list[float]],
    ) -> _ImageRepresentation:
        if precomputed_embedding:
            vec = np.asarray(precomputed_embedding, dtype=np.float32)
            norm = float(np.linalg.norm(vec))
            if norm > 0:
                vec = vec / norm
            return _ImageRepresentation(
                embedding=vec,
                hsv_hist=None,
                source="precomputed-embedding",
            )

        if not image_base64 or not image_base64.strip():
            return _ImageRepresentation(embedding=None, hsv_hist=None, source="missing")

        try:
            rgb, _, _ = decode_base64_image(
                image_base64,
                max_bytes=self.registry.settings.max_image_bytes,
                max_pixels=self.registry.settings.max_image_pixels,
            )
        except ValueError as exc:
            return _ImageRepresentation(
                embedding=None,
                hsv_hist=None,
                source="invalid",
                error=str(exc),
            )

        # Non-facial visual embedding pipeline (OpenCV + NumPy): color, spatial layout, edges, DCT
        resized = cv2.resize(rgb, (64, 64), interpolation=cv2.INTER_AREA)

        hsv = cv2.cvtColor(resized, cv2.COLOR_RGB2HSV)
        hsv_hist = cv2.calcHist([hsv], [0, 1, 2], None, [8, 4, 4], [0, 180, 0, 256, 0, 256])
        cv2.normalize(hsv_hist, hsv_hist)
        hsv_flat = hsv_hist.flatten().astype(np.float32)

        # 4x4 mean-centered RGB grid to prevent unrelated images sharing a high DC offset
        grid = cv2.resize(resized, (4, 4), interpolation=cv2.INTER_AREA).astype(np.float32) / 255.0
        grid_vec = (grid - float(grid.mean())).flatten()

        gray = cv2.cvtColor(resized, cv2.COLOR_RGB2GRAY).astype(np.float32) / 255.0
        gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
        gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
        mag, angle = cv2.cartToPolar(gx, gy, angleInDegrees=True)
        edge_hist, _ = np.histogram(angle, bins=8, range=(0.0, 360.0), weights=mag)
        edge_norm = float(np.linalg.norm(edge_hist))
        if edge_norm > 0:
            edge_hist = (edge_hist / edge_norm).astype(np.float32)
        else:
            edge_hist = np.zeros(8, dtype=np.float32)

        dct = cv2.dct(cv2.resize(gray, (32, 32), interpolation=cv2.INTER_AREA))
        dct_low = dct[:4, :4].flatten()
        # Drop DC term [0] so structural shape outweighs flat brightness
        dct_ac = dct_low[1:].astype(np.float32)
        dct_norm = float(np.linalg.norm(dct_ac))
        if dct_norm > 0:
            dct_ac = dct_ac / dct_norm

        combined = np.concatenate([hsv_flat, grid_vec, edge_hist, dct_ac]).astype(np.float32)
        comb_norm = float(np.linalg.norm(combined))
        if comb_norm > 0:
            combined = combined / comb_norm

        return _ImageRepresentation(
            embedding=combined,
            hsv_hist=hsv_flat,
            source="opencv-pillow-nonfacial",
        )

    @staticmethod
    def _compare_image_representations(
        a: _ImageRepresentation, b: _ImageRepresentation
    ) -> float:
        assert a.embedding is not None and b.embedding is not None
        if a.embedding.shape != b.embedding.shape:
            return 0.0

        embed_cos = cosine_similarity_vectors(a.embedding, b.embedding)
        if a.hsv_hist is not None and b.hsv_hist is not None:
            bhatt = float(
                cv2.compareHist(
                    a.hsv_hist.reshape(-1, 1),
                    b.hsv_hist.reshape(-1, 1),
                    cv2.HISTCMP_BHATTACHARYYA,
                )
            )
            hist_sim = max(0.0, min(1.0, 1.0 - bhatt))
            blended = (0.55 * embed_cos) + (0.45 * hist_sim)
            return round(max(0.0, min(1.0, blended)), 4)

        return round(embed_cos, 4)

    def _compute_bio_similarities(self, bio_texts: list[str]) -> tuple[list[float], str]:
        if len(bio_texts) <= 1 or not bio_texts[0]:
            return [0.0] * max(0, len(bio_texts) - 1), self._bio_backend_name()

        if self.registry.embedding_model is not None:
            def _encode():
                return self.registry.embedding_model.encode(bio_texts, convert_to_numpy=True)

            embeddings = run_in_inference_mode(_encode)
            query_vec = embeddings[0]
            scores = [
                cosine_similarity_vectors(query_vec, embeddings[i])
                for i in range(1, len(bio_texts))
            ]
            return scores, f"sentence-transformers:{self.registry.settings.embedding_model_id}"

        non_empty = [t if t else "empty" for t in bio_texts]
        vectorizer = TfidfVectorizer(lowercase=True, stop_words="english")
        try:
            matrix = vectorizer.fit_transform(non_empty)
            sims = cosine_similarity(matrix[0:1], matrix[1:])[0]
            return [max(0.0, min(1.0, float(s))) for s in sims], "sklearn-tfidf-fallback"
        except ValueError:
            return [0.0] * (len(bio_texts) - 1), "sklearn-tfidf-fallback"

    @staticmethod
    def _char_ngram_cosine(a: str, b: str) -> float:
        if not a or not b:
            return 0.0
        vectorizer = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), lowercase=True)
        try:
            matrix = vectorizer.fit_transform([a, b])
            sim = float(cosine_similarity(matrix[0:1], matrix[1:2])[0][0])
            return max(0.0, min(1.0, sim))
        except ValueError:
            return 0.0

    def _bio_backend_name(self) -> str:
        if self.registry.embedding_model is not None:
            return f"sentence-transformers:{self.registry.settings.embedding_model_id}"
        return "sklearn-tfidf-fallback"

    @staticmethod
    def _classify_level(score: float) -> SimilarityIndicatorLevel:
        if score >= 0.72:
            return "HIGH_SIMILARITY"
        if score >= 0.45:
            return "MODERATE_SIMILARITY"
        return "LOW_SIMILARITY"


def _safe_parse_url(raw_url: str) -> tuple[str, str] | None:
    try:
        parsed = urlparse(raw_url.strip())
    except ValueError:
        return None
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return None
    host = parsed.hostname.lower().removeprefix("www.")
    segments = [seg for seg in parsed.path.split("/") if seg]
    slug = ""
    if segments:
        candidate = segments[-1].lower().lstrip("@")
        if candidate not in {"login", "about", "contact", "home", "user", "u", "in", "company"}:
            slug = candidate
        elif len(segments) >= 2:
            slug = segments[-2].lower().lstrip("@")
    return host, slug
