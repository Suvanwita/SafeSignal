import base64
import io

from fastapi.testclient import TestClient
from PIL import Image

from app.core.config import Settings
from app.main import create_app
from app.models.registry import ModelRegistry, get_model_registry


def _build_test_client() -> TestClient:
    app = create_app()
    settings = Settings(
        enable_eager_load=False,
        allow_degraded_startup=True,
        device="cpu",
    )
    registry = ModelRegistry(settings=settings)
    registry.load_all()
    app.dependency_overrides[get_model_registry] = lambda: registry
    return TestClient(app)


def test_abuse_and_threat_detection_endpoints():
    with _build_test_client() as client:
        abuse_res = client.post(
            "/api/v1/abuse/detect",
            json={"text": "Shut up you worthless coward, nobody likes you!"},
        )
        assert abuse_res.status_code == 200
        abuse_data = abuse_res.json()
        assert abuse_data["is_abusive"] is True
        assert len(abuse_data["matched_cues"]) >= 1

        threat_res = client.post(
            "/api/v1/threat/detect",
            json={
                "text": "I know where you live. Pay me or I will leak your photos!"
            },
        )
        assert threat_res.status_code == 200
        threat_data = threat_res.json()
        assert threat_data["threat_detected"] is True
        assert threat_data["risk_level"] in {"HIGH", "CRITICAL", "MEDIUM"}


def test_profile_similarity_and_pii_endpoints():
    with _build_test_client() as client:
        sim_res = client.post(
            "/api/v1/similarity/profile",
            json={
                "suspicious_profile": {
                    "platform": "X",
                    "handle": "s4fesignal_hq",
                    "display_name": "SafeSignal Support",
                    "bio": "Official customer support desk for SafeSignal.",
                },
                "official_accounts": [
                    {
                        "id": "official-1",
                        "platform": "X",
                        "handle": "safesignal_hq",
                        "display_name": "SafeSignal Official",
                        "bio": "Official support and security channel for SafeSignal.",
                    }
                ],
            },
        )
        assert sim_res.status_code == 200
        sim_data = sim_res.json()
        assert sim_data["likelihood"] == "HIGH_SIMILARITY"
        assert sim_data["comparisons"][0]["homoglyph_detected"] is True

        pii_res = client.post(
            "/api/v1/pii/redact",
            json={
                "text": "Contact victim@safesignal.org or +91 98765 43210.",
                "strategy": "CATEGORY_LABEL",
            },
        )
        assert pii_res.status_code == 200
        pii_data = pii_res.json()
        assert pii_data["redaction_count"] >= 2
        assert "victim@safesignal.org" not in pii_data["redacted_text"]


def test_ocr_and_unified_incident_endpoints():
    buf = io.BytesIO()
    Image.new("RGB", (120, 60), color=(255, 255, 255)).save(buf, format="PNG")
    b64_img = base64.b64encode(buf.getvalue()).decode("ascii")

    with _build_test_client() as client:
        ocr_res = client.post(
            "/api/v1/ocr/extract-base64",
            json={"image_base64": b64_img, "preprocess_mode": "auto"},
        )
        assert ocr_res.status_code == 200
        assert ocr_res.json()["image_width"] == 120

        inc_res = client.post(
            "/api/v1/incident/analyze",
            json={
                "incident_id": "inc-101",
                "title": "Extortion & Impersonation Case",
                "description": "Email victim@safesignal.org targeted with threats.",
                "reports": [
                    {
                        "title": "Threat DM",
                        "description": "Pay me or I will leak your photos!",
                    }
                ],
                "evidence": [
                    {
                        "title": "Screenshot",
                        "image_base64": b64_img,
                    }
                ],
            },
        )
        assert inc_res.status_code == 200
        inc_data = inc_res.json()
        assert inc_data["pii_exposure_detected"] is True
        assert inc_data["overall_risk_level"] in {"MEDIUM", "HIGH", "CRITICAL"}
