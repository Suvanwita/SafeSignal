from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.models.registry import get_model_registry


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


def create_app() -> FastAPI:
    """Create and configure the modular FastAPI application."""
    settings = get_settings()

    app = FastAPI(
        title="SafeSignal AI/ML Engine",
        description=(
            "Stateless Python AI/ML inference service for abuse detection, "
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
        allow_headers=["Content-Type", "Accept", "Authorization"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.include_router(api_router)
    return app


app = create_app()
