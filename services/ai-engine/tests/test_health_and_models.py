from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.models.registry import ModelRegistry, get_model_registry


def test_health_ready_and_models_status():
    app = create_app()
    test_settings = Settings(
        enable_eager_load=False,
        allow_degraded_startup=True,
        device="cpu",
    )
    test_registry = ModelRegistry(settings=test_settings)
    test_registry.load_all()

    app.dependency_overrides[get_model_registry] = lambda: test_registry

    with TestClient(app) as client:
        health_res = client.get("/health")
        assert health_res.status_code == 200
        assert health_res.json()["status"] == "ok"
        assert health_res.json()["device"] == "cpu"

        ready_res = client.get("/ready")
        assert ready_res.status_code == 200
        assert ready_res.json()["ready"] is True
        assert ready_res.json()["total_models"] == 5

        status_res = client.get("/models/status")
        assert status_res.status_code == 200
        body = status_res.json()
        assert body["device"] == "cpu"
        assert set(body["models"].keys()) == {
            "abuse_detector",
            "threat_detector",
            "profile_similarity",
            "pii_detector",
            "ocr_extractor",
        }
