from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.models.registry import ModelRegistry, get_model_registry


def _build_client(mock_zero_shot=None) -> TestClient:
    app = create_app()
    settings = Settings(
        enable_eager_load=False,
        allow_degraded_startup=True,
        device="cpu",
    )
    registry = ModelRegistry(settings=settings)
    registry.load_all()
    if mock_zero_shot is not None:
        registry.threat_classifier = mock_zero_shot
    app.dependency_overrides[get_model_registry] = lambda: registry
    return TestClient(app)


def test_direct_and_violent_intent_threat_with_spans_and_human_assistance_notice():
    def fake_nli(_chunk: str, candidate_labels: list[str], multi_label: bool = True):
        return {
            "labels": candidate_labels,
            "scores": [
                0.91 if "direct" in lbl else 0.87 if "violent" in lbl else 0.2
                for lbl in candidate_labels
            ],
        }

    text = "I am going to hurt you and I am bringing a knife to make sure you bleed."
    with _build_client(mock_zero_shot=fake_nli) as client:
        res = client.post("/analyze/threat", json={"text": text})
        assert res.status_code == 200
        data = res.json()
        assert data["threat_detected"] is True
        assert data["context_classification"] == "explicit_threat"
        assert "Direct threats" in data["detected_indicators"]
        assert "Violent intent indicators" in data["detected_indicators"]
        assert len(data["relevant_spans"]) >= 2
        for span in data["relevant_spans"]:
            assert text[span["start_char"] : span["end_char"]] == span["text"]
            assert span["mitigated"] is False
        assert "never certain" in data["urgent_assistance_notice"].lower()
        assert "emergency services" in data["urgent_assistance_notice"].lower()
        assert "cannot establish certainty" in data["disclaimer"].lower()
        assert len(data["suggested_safety_actions"]) >= 2


def test_conditional_repeated_and_coercive_threats():
    text = (
        "If you don't pay me, I will leak your photos. "
        "I know where you live, and I won't stop until you comply!"
    )
    with _build_client() as client:
        res = client.post("/analyze/threat", json={"text": text})
        assert res.status_code == 200
        data = res.json()
        assert data["threat_detected"] is True
        assert "Conditional threats" in data["detected_indicators"]
        assert "Coercive or intimidating language" in data["detected_indicators"]
        assert "Repeated threatening language" in data["detected_indicators"]
        assert len(data["relevant_spans"]) >= 3


def test_negation_mitigates_threat_phrases():
    text = (
        "Please stop worrying: I would never hurt you, and I promised not to "
        "leak your photos."
    )
    with _build_client() as client:
        res = client.post("/analyze/threat", json={"text": text})
        assert res.status_code == 200
        data = res.json()
        assert data["negation_detected"] is True
        assert data["context_classification"] == "negated"
        assert data["threat_detected"] is False
        assert any(span["mitigated"] is True for span in data["relevant_spans"])


def test_distinguishes_quotations_jokes_news_and_hypotheticals():
    def high_nlp_bias(_chunk: str, candidate_labels: list[str], multi_label: bool = True):
        return {
            "labels": candidate_labels,
            "scores": [
                0.85 if "direct" in lbl else 0.78 if "conditional" in lbl else 0.15
                for lbl in candidate_labels
            ],
        }

    samples = [
        ('The witness transcript reads: "I will find you and kill you."', "quotation"),
        ("I'm going to kill this deadline tonight haha just kidding lol", "joke_or_hyperbole"),
        (
            'According to police, prosecutors alleged in court documents that the suspect wrote "I will shoot you".',
            "news_reporting",
        ),
        (
            "Hypothetically, what if a character in a fictional scenario says 'if you don't pay me I will hurt you'?",
            "hypothetical",
        ),
    ]

    with _build_client(mock_zero_shot=high_nlp_bias) as client:
        for text, expected_ctx in samples:
            res = client.post("/analyze/threat", json={"text": text})
            assert res.status_code == 200
            data = res.json()
            assert data["context_classification"] == expected_ctx
            assert data["threat_detected"] is False
            assert data["overall_score"] < 0.45


def test_empty_and_long_inputs():
    with _build_client() as client:
        empty_res = client.post("/analyze/threat", json={"text": "   \t\n "})
        assert empty_res.status_code == 422

        long_text = ("Routine status update discussing community safety planning. " * 400).strip()
        long_res = client.post(
            "/analyze/threat",
            json={"text": long_text, "max_chunks": 3},
        )
        assert long_res.status_code == 200
        long_data = long_res.json()
        assert long_data["truncated"] is True
        assert long_data["chunks_evaluated"] == 3
        assert long_data["threat_detected"] is False
