from fastapi import APIRouter, Depends

from app.core.config import Settings, get_settings
from app.models.registry import ModelRegistry, get_model_registry
from app.schemas.common import (
    HealthResponse,
    ModelStatus,
    ModelsStatusResponse,
    ReadinessResponse,
)

router = APIRouter(tags=["Health & Models"])


@router.get("/health", response_model=HealthResponse)
def health(
    settings: Settings = Depends(get_settings),
    registry: ModelRegistry = Depends(get_model_registry),
) -> HealthResponse:
    """Service liveness endpoint."""
    return HealthResponse(
        status="ok",
        service=settings.service_name,
        version=settings.service_version,
        device=registry.device,
    )


@router.get("/ready", response_model=ReadinessResponse)
def readiness(
    registry: ModelRegistry = Depends(get_model_registry),
) -> ReadinessResponse:
    """Readiness check indicating how many models are loaded vs degraded."""
    statuses = list(registry.model_statuses.values())
    ready_count = sum(1 for item in statuses if item.status == ModelStatus.READY)
    degraded_count = sum(1 for item in statuses if item.status == ModelStatus.DEGRADED)
    failed_count = sum(1 for item in statuses if item.status == ModelStatus.FAILED)

    return ReadinessResponse(
        ready=failed_count == 0 and (ready_count > 0 or degraded_count > 0),
        device=registry.device,
        ready_models=ready_count,
        total_models=len(statuses),
        degraded_models=degraded_count,
    )


@router.get("/models/status", response_model=ModelsStatusResponse)
def models_status(
    settings: Settings = Depends(get_settings),
    registry: ModelRegistry = Depends(get_model_registry),
) -> ModelsStatusResponse:
    """Return startup loading status, license, device, and fallback state for every ML model."""
    return ModelsStatusResponse(
        device=registry.device,
        torch_num_threads=settings.torch_num_threads,
        eager_load_enabled=settings.enable_eager_load,
        models=registry.model_statuses,
    )
