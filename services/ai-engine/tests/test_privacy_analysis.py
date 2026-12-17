import io

from fastapi.testclient import TestClient
from PIL import Image

from app.core.config import Settings
from app.main import create_app
from app.models.registry import ModelRegistry, get_model_registry


def _build_client(mock_presidio=None, mock_ocr=None) -> TestClient:
    app = create_app()
    settings = Settings(
        enable_eager_load=False,
        allow_degraded_startup=True,
        device="cpu",
    )
    registry = ModelRegistry(settings=settings)
    registry.load_all()
    if mock_presidio is not None:
        registry.pii_analyzer = mock_presidio
    if mock_ocr is not None:
        registry.ocr_engine = mock_ocr
    app.dependency_overrides[get_model_registry] = lambda: registry
    return TestClient(app)


def test_detects_emails_indian_and_intl_phones_addresses_names_and_custom_identifiers():
    text = (
        "Dr. Priya Nair can be reached at priya.nair@example.org or +91 98765 43210. "
        "UK desk: +44 20 7946 0958. Address: 221B Baker Street, Sector 4, Bengaluru 560102. "
        "Badge ID: EMP-9042."
    )

    with _build_client() as client:
        res = client.post(
            "/analyze/privacy",
            json={
                "text": text,
                "custom_identifiers": ["Bengaluru"],
                "custom_patterns": [
                    {"label": "EMPLOYEE_BADGE", "pattern": r"\bEMP-\d{4}\b", "score": 0.9}
                ],
                "strategy": "CATEGORY_LABEL",
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["has_pii"] is True
        assert data["original_evidence_modified"] is False
        assert data["external_api_used"] is False
        assert "imperfect" in data["imperfection_notice"].lower()
        assert "review" in data["imperfection_notice"].lower()

        categories = set(data["category_counts"].keys())
        assert {
            "EMAIL",
            "PHONE_INDIAN",
            "PHONE_INTERNATIONAL",
            "PHYSICAL_ADDRESS",
            "PERSON_NAME",
            "CUSTOM_IDENTIFIER",
        }.issubset(categories)

        for entity in data["entities"]:
            assert text[entity["start"] : entity["end"]] == entity["text"]
            assert entity["suggested_redaction"]

        assert "priya.nair@example.org" not in data["redacted_text"]
        assert "+91 98765 43210" not in data["redacted_text"]
        assert "EMP-9042" not in data["redacted_text"]


def test_allows_user_review_to_exclude_or_approve_specific_redactions():
    text = "Contact alice@example.com or +91 98765 43210."
    with _build_client() as client:
        scan_res = client.post("/analyze/privacy", json={"text": text})
        assert scan_res.status_code == 200
        entities = scan_res.json()["entities"]
        assert len(entities) == 2

        email_entity = next(e for e in entities if e["entity_type"] == "EMAIL_ADDRESS")
        phone_entity = next(e for e in entities if e["entity_type"] == "IN_PHONE_NUMBER")

        reviewed_res = client.post(
            "/analyze/privacy",
            json={
                "text": text,
                "excluded_entity_ids": [email_entity["id"]],
                "strategy": "PARTIAL_MASK",
            },
        )
        assert reviewed_res.status_code == 200
        reviewed_data = reviewed_res.json()
        assert reviewed_data["redaction_count"] == 1
        assert "alice@example.com" in reviewed_data["redacted_text"]
        assert "+91 98765 43210" not in reviewed_data["redacted_text"]
        assert any(
            s["entity_id"] == phone_entity["id"] and s["approved"] is True
            for s in reviewed_data["redaction_suggestions"]
        )
        assert any(
            s["entity_id"] == email_entity["id"] and s["approved"] is False
            for s in reviewed_data["redaction_suggestions"]
        )


def test_scans_ocr_extracted_text_from_uploaded_screenshot():
    class FakePaddleOcr:
        def ocr(self, _img, cls: bool = True):
            return [
                [
                    [
                        [[10, 10], [200, 10], [200, 30], [10, 30]],
                        ("Email leak@example.com or call +91 98765 43210", 0.94),
                    ]
                ]
            ]

    buf = io.BytesIO()
    Image.new("RGB", (240, 80), color=(255, 255, 255)).save(buf, format="PNG")
    raw_png = buf.getvalue()

    with _build_client(mock_ocr=FakePaddleOcr()) as client:
        res = client.post(
            "/analyze/privacy",
            files={"file": ("chat_screenshot.png", raw_png, "image/png")},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["source_kind"] == "ocr_image"
        assert data["has_pii"] is True
        assert data["ocr_metadata"]["original_file_modified"] is False
        assert data["original_evidence_modified"] is False
        assert "leak@example.com" not in data["redacted_text"]
        assert "+91 98765 43210" not in data["redacted_text"]


def test_rejects_unsafe_custom_regex_patterns():
    with _build_client() as client:
        res = client.post(
            "/analyze/privacy",
            json={
                "text": "Sample text",
                "custom_patterns": [{"label": "BAD_REGEX", "pattern": "(a+)+", "score": 0.8}],
            },
        )
        assert res.status_code == 400
