from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class ModelStatus(str, Enum):
    READY = "ready"
    DEGRADED = "degraded"
    UNLOADED = "unloaded"
    FAILED = "failed"


class ModelInfo(BaseModel):
    name: str
    task: str
    model_id: str
    license: str
    device: str
    status: ModelStatus
    loaded_at: Optional[datetime] = None
    load_time_ms: Optional[float] = None
    fallback_active: bool = False
    detail: Optional[str] = None


class HealthResponse(BaseModel):
    status: str = Field(default="ok")
    service: str
    version: str
    device: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ReadinessResponse(BaseModel):
    ready: bool
    device: str
    ready_models: int
    total_models: int
    degraded_models: int


class ModelsStatusResponse(BaseModel):
    device: str
    torch_num_threads: int
    eager_load_enabled: bool
    models: dict[str, ModelInfo]
