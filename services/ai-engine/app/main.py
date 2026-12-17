from contextlib import asynccontextmanager
import hmac
from typing import Optional

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.router import api_router
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging
from app.models.registry import get_model_registry

_PUBLIC_PROBE_PATHS = frozenset({"/health", "/ready"})


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Load ML models once on startup and release cleanly on shutdown."""
    settings = get_settings()
    logger = configure_logging(settings.log_level)
    registry = get_model_registry()
    logger.info("Starting %s (device=%s)", settings.service_name, settings.device)
    registry.load_all()
    try:
        yield
    finally:
        logger.info("Shutting down %s", settings.service_name)
        registry.unload_all()


def create_app(settings_override: Optional[Settings] = None) -> FastAPI:
    """Create and configure the modular FastAPI application."""
    settings = settings_override or get_settings()

    app = FastAPI(
        title="SafeSignal AI/ML Engine",
        description=(
            "Internal stateless Python AI/ML inference service for abuse detection, "
            "threat detection, profile similarity, PII detection, OCR, and unified incident analysis."
        ),
        version=settings.service_version,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_allow_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "Accept", "Authorization", "X-Internal-Auth"],
    )

    @app.middleware("http")
    async def verify_internal_service_auth(request: Request, call_next):
        configured_secret = settings.internal_auth_secret.strip()
        if configured_secret and request.url.path not in _PUBLIC_PROBE_PATHS:
            provided = (request.headers.get("x-internal-auth") or "").strip()
            if not provided or not hmac.compare_digest(provided, configured_secret):
                return JSONResponse(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    content={
                        "detail": "Missing or invalid internal service authentication credentials."
                    },
                )

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.include_router(api_router)
    return app


app = create_app()
