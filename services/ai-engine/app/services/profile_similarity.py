from __future__ import annotations

import time
from typing import Literal

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.models.inference import (
    cosine_similarity_vectors,
    levenshtein_similarity,
    normalize_homoglyphs,
    run_in_inference_mode,
)
from app.models.registry import ModelRegistry
from app.schemas.similarity import (
    ProfileMatchBreakdown,
    ProfileSimilarityRequest,
    ProfileSimilarityResponse,
)


class ProfileSimilarityService:
    """Computes lexical + semantic similarity between suspicious and official profiles."""

    def __init__(self, registry: ModelRegistry) -> None:
        self.registry = registry

    def compare(self, request: ProfileSimilarityRequest) -> ProfileSimilarityResponse:
        t0 = time.perf_counter()
        suspicious = request.suspicious_profile
        susp_norm_handle = normalize_homoglyphs(suspicious.handle)
        susp_raw_handle = suspicious.handle.lower().strip().lstrip("@")
        susp_name = (suspicious.display_name or "").lower().strip()
        susp_bio = (suspicious.bio or "").strip()

        bio_texts = [susp_bio] + [(acc.bio or "").strip() for acc in request.official_accounts]
        bio_scores, backend = self._compute_bio_similarities(bio_texts)

        comparisons: list[ProfileMatchBreakdown] = []
        for idx, official in enumerate(request.official_accounts):
            off_norm_handle = normalize_homoglyphs(official.handle)
            off_raw_handle = official.handle.lower().strip().lstrip("@")
            off_name = (official.display_name or "").lower().strip()

            raw_handle_sim = levenshtein_similarity(susp_raw_handle, off_raw_handle)
            norm_handle_sim = levenshtein_similarity(susp_norm_handle, off_norm_handle)
            handle_sim = max(raw_handle_sim, norm_handle_sim)

            homoglyph_detected = (
                susp_raw_handle != susp_norm_handle and norm_handle_sim > raw_handle_sim
            )

            name_sim = (
                levenshtein_similarity(susp_name, off_name)
                if susp_name and off_name
                else 0.0
            )
            bio_sim = bio_scores[idx] if susp_bio and (official.bio or "").strip() else 0.0

            cues: list[str] = []
            if homoglyph_detected:
                cues.append("Homoglyph or leetspeak character substitution in handle")
            if handle_sim >= 0.75:
                cues.append(f"High handle similarity ({round(handle_sim * 100)}%)")
            if name_sim >= 0.75:
                cues.append(f"Matching display name ({round(name_sim * 100)}%)")
            if bio_sim >= 0.6:
                cues.append(f"High semantic bio similarity ({round(bio_sim * 100)}%)")
            if off_norm_handle and off_norm_handle in susp_norm_handle and off_norm_handle != susp_norm_handle:
                cues.append("Suspicious handle embeds official brand handle")
                handle_sim = max(handle_sim, 0.82)

            if susp_bio and (official.bio or "").strip():
                overall = (0.50 * handle_sim) + (0.25 * name_sim) + (0.25 * bio_sim)
            elif susp_name and off_name:
                overall = (0.65 * handle_sim) + (0.35 * name_sim)
            else:
                overall = handle_sim

            comparisons.append(
                ProfileMatchBreakdown(
                    official_account_id=official.id,
                    official_handle=official.handle,
                    platform=official.platform,
                    overall_similarity=round(min(1.0, overall), 4),
                    handle_similarity=round(handle_sim, 4),
                    display_name_similarity=round(name_sim, 4),
                    bio_semantic_similarity=round(bio_sim, 4),
                    homoglyph_detected=homoglyph_detected,
                    impersonation_cues=cues,
                )
            )

        comparisons.sort(key=lambda item: item.overall_similarity, reverse=True)
        highest = comparisons[0].overall_similarity if comparisons else 0.0
        best_id = comparisons[0].official_account_id if comparisons else None

        likelihood: Literal["LOW_SIMILARITY", "MODERATE_SIMILARITY", "HIGH_SIMILARITY"]
        if highest >= 0.75:
            likelihood = "HIGH_SIMILARITY"
        elif highest >= 0.45:
            likelihood = "MODERATE_SIMILARITY"
        else:
            likelihood = "LOW_SIMILARITY"

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        return ProfileSimilarityResponse(
            likelihood=likelihood,
            highest_similarity_score=round(highest, 4),
            best_match_account_id=best_id,
            comparisons=comparisons,
            inference_backend=backend,
            processing_time_ms=elapsed_ms,
        )

    def _compute_bio_similarities(self, bio_texts: list[str]) -> tuple[list[float], str]:
        if len(bio_texts) <= 1 or not bio_texts[0]:
            return [0.0] * max(0, len(bio_texts) - 1), self._backend_name()

        if self.registry.embedding_model is not None:
            def _encode():
                return self.registry.embedding_model.encode(bio_texts, convert_to_numpy=True)

            embeddings = run_in_inference_mode(_encode)
            query_vec = embeddings[0]
            scores = [cosine_similarity_vectors(query_vec, embeddings[i]) for i in range(1, len(bio_texts))]
            return scores, f"sentence-transformers:{self.registry.settings.embedding_model_id}"

        non_empty = [t if t else "empty" for t in bio_texts]
        vectorizer = TfidfVectorizer(lowercase=True, stop_words="english")
        try:
            matrix = vectorizer.fit_transform(non_empty)
            sims = cosine_similarity(matrix[0:1], matrix[1:])[0]
            return [max(0.0, min(1.0, float(s))) for s in sims], "sklearn-tfidf-fallback"
        except ValueError:
            return [0.0] * (len(bio_texts) - 1), "sklearn-tfidf-fallback"

    def _backend_name(self) -> str:
        if self.registry.embedding_model is not None:
            return f"sentence-transformers:{self.registry.settings.embedding_model_id}"
        return "sklearn-tfidf-fallback"
