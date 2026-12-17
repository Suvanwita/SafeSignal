from fastapi import APIRouter, Depends

from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.similarity import ProfileSimilarityRequest, ProfileSimilarityResponse
from app.services.profile_similarity import ProfileSimilarityService

router = APIRouter(prefix="/api/v1/similarity", tags=["Profile Similarity"])


def get_similarity_service(
    registry: ModelRegistry = Depends(get_model_registry),
) -> ProfileSimilarityService:
    return ProfileSimilarityService(registry)


@router.post("/profile", response_model=ProfileSimilarityResponse)
def compare_profiles(
    payload: ProfileSimilarityRequest,
    service: ProfileSimilarityService = Depends(get_similarity_service),
) -> ProfileSimilarityResponse:
    """Score lexical, homoglyph, and semantic bio similarity against official accounts."""
    return service.compare(payload)
