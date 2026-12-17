import base64
import io

from fastapi.testclient import TestClient
from PIL import Image

from app.core.config import Settings
from app.main import create_app
from app.models.registry import ModelRegistry, get_model_registry


def _build_client(mock_ocr=None) -> TestClient:
    app = create_app()
    settings = Settings(
        enable_eager_load=False,
        allow_degraded_startup=True,
        device="cpu",
    )
    registry = ModelRegistry(settings=settings)
    registry.load_all()
    if mock_ocr is not None:
        registry.ocr_engine = mock_ocr
    app.dependency_overrides[get_model_registry] = lambda: registry
    return TestClient(app)


def test_unified_incident_analysis_aggregates_all_signals_with_evidence_references():
    class FakePaddleOcr:
        def ocr(self, _img, cls: bool = True):
            return [
                [
                    [
                        [[10, 10], [200, 10], [200, 30], [10, 30]],
                        ("Pay me or I will leak photos of victim@safesignal.org", 0.92),
                    ]
                ]
            ]

    buf = io.BytesIO()
    Image.new("RGB", (180, 60), color=(255, 255, 255)).save(buf, format="PNG")
    b64_img = base64.b64encode(buf.getvalue()).decode("ascii")

    with _build_client(mock_ocr=FakePaddleOcr()) as client:
        res = client.post(
            "/analyze/incident",
            json={
                "incident_id": "inc-uuid-1",
                "title": "Coordinated Impersonation & Extortion Case",
                "description": "Reported by victim@safesignal.org after repeated hostile messages.",
                "reports": [
                    {
                        "report_id": "rep-1",
                        "title": "Blackmail message",
                        "platform": "X",
                        "description": "Pay me or I will leak your photos! Call +91 98765 43210.",
                    },
                    {
                        "report_id": "rep-2",
                        "title": "Follow-up insult and threat",
                        "platform": "X",
                        "description": "You worthless coward, leak your photos if you ignore me!",
                    },
                ],
                "evidence": [
                    {
                        "evidence_id": "ev-1",
                        "title": "Extortion DM screenshot",
                        "image_base64": b64_img,
                        "filename": "dm.png",
                    }
                ],
                "official_accounts": [
                    {
                        "id": "off-1",
                        "platform": "X",
                        "handle": "safesignal_hq",
                        "display_name": "SafeSignal Official",
                    }
                ],
                "suspicious_profiles": [
                    {
                        "platform": "X",
                        "handle": "safes1gnal_hq",
                        "display_name": "SafeSignal Official Support",
                    }
                ],
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["incident_id"] == "inc-uuid-1"
        assert data["aggregation_method"] == "transparent-rule-based-aggregation"
        assert len(data["aggregation_rules_applied"]) >= 4
        assert data["overall_risk_level"] in {"HIGH", "CRITICAL"}
        assert data["pii_exposure_detected"] is True
        assert data["highest_impersonation_similarity"] >= 0.72
        assert len(data["ocr_extracted_texts"]) == 1

        sources = {rf["source"] for rf in data["detected_risk_indicators"]}
        assert {"ABUSE", "THREAT", "PII_EXPOSURE", "PROFILE_SIMILARITY", "CROSS_REPORT"}.issubset(sources)
        assert all(len(rf["supporting_references"]) >= 1 for rf in data["detected_risk_indicators"])

        ref_ids = {ref["ref_id"] for ref in data["evidence_references"]}
        assert "rep-1" in ref_ids
        assert "ev-1" in ref_ids
        assert len(data["repeated_pattern_observations"]) >= 1
        assert len(data["recommended_safety_actions"]) >= 2
        assert "analyzed_at" in data
        assert "aggregation_engine" in data["model_versions"]
        assert "does not determine whether an incident is genuine" in data["disclaimer"]


def test_benign_incident_yields_low_rule_based_priority():
    with _build_client() as client:
        res = client.post(
            "/analyze/incident",
            json={
                "incident_id": "inc-benign",
                "title": "Routine Monthly Audit Check",
                "description": "Quarterly community review log with no threats or exposed personal info.",
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["overall_risk_level"] == "LOW"
        assert data["detected_risk_indicators"] == []
        assert "transparent-rule-based-v1" == data["model_versions"]["aggregation_engine"]
