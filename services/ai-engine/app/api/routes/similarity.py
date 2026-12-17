from fastapi import APIRouter, Depends

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.similarity import ProfileSimilarityRequest, ProfileSimilarityResponse
from app.services.profile_similarity import ProfileSimilarityService

router = APIRouter(prefix="/api/v1/similarity", tags=["Profile Similarity"])
analyze_router = APIRouter(prefix="/analyze", tags=["Profile Similarity"])


def get_similarity_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> ProfileSimilarityService:
    return ProfileSimilarityService(registry)


@analyze_router.post("/profile-similarity", response_model=ProfileSimilarityResponse)
def analyze_profile_similarity(
    payload: ProfileSimilarityRequest,
    service: ProfileSimilarityService = Depends(get_similarity_service),
) -> ProfileSimilarityResponse:
    """Compare suspicious profile against official accounts using NLP and non-facial CV embeddings."""
    return service.compare(payload)


@router.post("/profile", response_model=ProfileSimilarityResponse)
def compare_profiles(
    payload: ProfileSimilarityRequest,
    service: ProfileSimilarityService = Depends(get_similarity_service),
) -> ProfileSimilarityResponse:
    """Legacy versioned endpoint delegating to NLP + non-facial CV profile similarity."""
    return service.compare(payload)
