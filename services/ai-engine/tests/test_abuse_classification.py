from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from app.models.registry import ModelRegistry, get_model_registry


def _build_client(mock_pipeline=None) -> TestClient:
    app = create_app()
    settings = Settings(
        enable_eager_load=False,
        allow_degraded_startup=True,
        device="cpu",
    )
    registry = ModelRegistry(settings=settings)
    registry.load_all()
    if mock_pipeline is not None:
        registry.abuse_classifier = mock_pipeline
    app.dependency_overrides[get_model_registry] = lambda: registry
    return TestClient(app)


def test_benign_text_produces_no_abuse_indicators():
    with _build_client() as client:
        res = client.post(
            "/analyze/abuse",
            json={
                "text": "Thank you for sharing the community safety guidelines and meeting schedule."
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["is_abusive"] is False
        assert data["primary_category"] == "NONE"
        assert data["severity"] == "NONE"
        assert data["detected_indicators"] == []
        assert len(data["indicators"]) == 6
        assert any("No abuse indicators exceeded" in exp for exp in data["explanations"])
        assert "not constitute proof of harassment" in data["disclaimer"]


def test_abusive_multilabel_text_with_toxic_bert_outputs():
    def fake_toxic_bert(_chunk: str):
        return [
            [
                {"label": "toxic", "score": 0.94},
                {"label": "insult", "score": 0.89},
                {"label": "severe_toxic", "score": 0.81},
                {"label": "threat", "score": 0.78},
                {"label": "identity_hate", "score": 0.72},
                {"label": "obscene", "score": 0.65},
            ]
        ]

    with _build_client(mock_pipeline=fake_toxic_bert) as client:
        res = client.post(
            "/analyze/abuse",
            json={
                "text": (
                    "You worthless idiot, nobody likes you and I will find you "
                    "and ruin your life, you subhuman scum."
                )
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["is_abusive"] is True
        assert data["inference_backend"] == "transformers:unitary/toxic-bert"
        assert set(data["detected_indicators"]) == {
            "Toxic language",
            "Insults",
            "Harassment",
            "Threat-related language",
            "Identity-based abuse",
            "Severe toxicity",
        }
        assert len(data["labels"]) == 6
        assert all("not a determination of guilt" in exp or "does not prove harassment or guilt" in exp for exp in data["explanations"])


def test_toxicity_alone_does_not_prove_harassment():
    def fake_toxic_only(_chunk: str):
        return [
            [
                {"label": "toxic", "score": 0.91},
                {"label": "insult", "score": 0.12},
                {"label": "severe_toxic", "score": 0.08},
                {"label": "threat", "score": 0.03},
                {"label": "identity_hate", "score": 0.02},
                {"label": "obscene", "score": 0.61},
            ]
        ]

    with _build_client(mock_pipeline=fake_toxic_only) as client:
        res = client.post(
            "/analyze/abuse",
            json={"text": "This whole software update process is complete garbage."},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["is_abusive"] is True
        assert "Toxic language" in data["detected_indicators"]
        assert "Harassment" not in data["detected_indicators"]
        assert data["primary_category"] == "TOXIC_LANGUAGE"
        assert data["context_note"] is not None
        assert "does not establish harassment" in data["context_note"]


def test_ambiguous_and_quoted_text_includes_cautious_context_and_borderline_notes():
    def fake_borderline(_chunk: str):
        return [
            [
                {"label": "toxic", "score": 0.44},
                {"label": "insult", "score": 0.41},
                {"label": "severe_toxic", "score": 0.05},
                {"label": "threat", "score": 0.10},
                {"label": "identity_hate", "score": 0.03},
                {"label": "obscene", "score": 0.15},
            ]
        ]

    with _build_client(mock_pipeline=fake_borderline) as client:
        res = client.post(
            "/analyze/abuse",
            json={
                "text": 'For example, the witness transcript said: "you are acting pathetic right now".'
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["is_abusive"] is False
        assert data["context_note"] is not None
        assert "quoted, reported, or potentially ambiguous" in data["context_note"]
        assert any("borderline/ambiguous" in exp for exp in data["explanations"])


def test_configurable_global_and_per_indicator_thresholds():
    def fake_scores(_chunk: str):
        return [
            [
                {"label": "toxic", "score": 0.72},
                {"label": "insult", "score": 0.64},
                {"label": "severe_toxic", "score": 0.20},
                {"label": "threat", "score": 0.15},
                {"label": "identity_hate", "score": 0.10},
                {"label": "obscene", "score": 0.30},
            ]
        ]

    with _build_client(mock_pipeline=fake_scores) as client:
        high_threshold_res = client.post(
            "/analyze/abuse",
            json={
                "text": "You are an idiot.",
                "threshold": 0.8,
            },
        )
        assert high_threshold_res.status_code == 200
        assert high_threshold_res.json()["is_abusive"] is False

        custom_per_indicator_res = client.post(
            "/analyze/abuse",
            json={
                "text": "You are an idiot.",
                "threshold": 0.8,
                "thresholds": {"insults": 0.6},
            },
        )
        assert custom_per_indicator_res.status_code == 200
        custom_data = custom_per_indicator_res.json()
        assert custom_data["is_abusive"] is True
        assert custom_data["detected_indicators"] == ["Insults"]


def test_empty_and_excessively_long_text_handling():
    with _build_client() as client:
        empty_res = client.post("/analyze/abuse", json={"text": "   \n\t  "})
        assert empty_res.status_code == 422

        too_large_res = client.post("/analyze/abuse", json={"text": "a" * 100_001})
        assert too_large_res.status_code == 422

        long_sentence = "Community report entry describing normal conversation context. "
        long_text = (long_sentence * 450).strip()  # ~27,450 chars -> > 16 chunks
        long_res = client.post(
            "/analyze/abuse",
            json={"text": long_text, "max_chunks": 4},
        )
        assert long_res.status_code == 200
        long_data = long_res.json()
        assert long_data["truncated"] is True
        assert long_data["chunks_evaluated"] == 4
        assert long_data["original_length"] == len(long_text)
        assert long_data["evaluated_length"] < long_data["original_length"]
        assert long_data["context_note"] is not None
        assert "Evaluated first" in long_data["context_note"]
