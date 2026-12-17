from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.models.registry import ModelRegistry, get_model_registry


def _build_authenticated_client(secret: str) -> TestClient:
    settings = Settings(
        enable_eager_load=False,
        allow_degraded_startup=True,
        device="cpu",
        internal_auth_secret=secret,
    )
    app = create_app(settings_override=settings)
    registry = ModelRegistry(settings=settings)
    registry.load_all()
    app.dependency_overrides[get_model_registry] = lambda: registry
    return TestClient(app)


def test_internal_service_auth_blocks_unauthenticated_calls_but_allows_health():
    secret = "super-secret-internal-service-key-32chars"
    with _build_authenticated_client(secret) as client:
        health_res = client.get("/health")
        assert health_res.status_code == 200

        no_header = client.post("/analyze/abuse", json={"text": "test message"})
        assert no_header.status_code == 401

        wrong_header = client.post(
            "/analyze/abuse",
            json={"text": "test message"},
            headers={"X-Internal-Auth": "wrong-secret"},
        )
        assert wrong_header.status_code == 401

        valid_res = client.post(
            "/analyze/abuse",
            json={"text": "Routine safe message."},
            headers={"X-Internal-Auth": secret},
        )
        assert valid_res.status_code == 200
