import base64
import io

import numpy as np
from fastapi.testclient import TestClient
from PIL import Image, ImageDraw

from app.core.config import Settings
from app.main import create_app
from app.models.registry import ModelRegistry, get_model_registry


def _png_base64(bg_color: tuple[int, int, int], shape: str = "box") -> str:
    img = Image.new("RGB", (64, 64), color=bg_color)
    draw = ImageDraw.Draw(img)
    if shape == "box":
        draw.rectangle([12, 12, 52, 52], fill=(255, 255, 255))
    else:
        draw.ellipse([10, 10, 54, 54], fill=(20, 20, 20))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode("ascii")


def _build_client(mock_embedder=None) -> TestClient:
    app = create_app()
    settings = Settings(
        enable_eager_load=False,
        allow_degraded_startup=True,
        device="cpu",
    )
    registry = ModelRegistry(settings=settings)
    registry.load_all()
    if mock_embedder is not None:
        registry.embedding_model = mock_embedder
    app.dependency_overrides[get_model_registry] = lambda: registry
    return TestClient(app)


def test_profile_similarity_combines_nlp_urls_and_non_facial_image_embeddings():
    class FakeSentenceTransformer:
        def encode(self, texts: list[str], convert_to_numpy: bool = True):
            # Suspicious bio [0] and official bio [1] closely aligned; unrelated [2] orthogonal
            vecs = []
            for t in texts:
                if "support" in t.lower() or "security" in t.lower():
                    vecs.append([0.9, 0.2, 0.05])
                else:
                    vecs.append([0.05, 0.1, 0.98])
            return np.asarray(vecs, dtype=np.float32)

    avatar_official = _png_base64((20, 90, 210), shape="box")
    avatar_lookalike = _png_base64((22, 92, 208), shape="box")
    avatar_unrelated = _png_base64((240, 120, 10), shape="circle")

    with _build_client(mock_embedder=FakeSentenceTransformer()) as client:
        res = client.post(
            "/analyze/profile-similarity",
            json={
                "suspicious_profile": {
                    "platform": "X",
                    "handle": "s4fesignal_support",
                    "display_name": "SafeSignal Official Support",
                    "bio": "Official SafeSignal customer support and security updates.",
                    "profile_url": "https://safes1gnal.org/safes1gnal_support",
                    "profile_image_base64": avatar_lookalike,
                },
                "official_accounts": [
                    {
                        "id": "official-1",
                        "platform": "X",
                        "handle": "safesignal_hq",
                        "display_name": "SafeSignal Official",
                        "bio": "Official security channel and support portal for SafeSignal.",
                        "profile_url": "https://safesignal.org",
                        "profile_image_base64": avatar_official,
                    },
                    {
                        "id": "official-2",
                        "platform": "INSTAGRAM",
                        "handle": "unrelated_photography",
                        "display_name": "Landscape Gallery",
                        "bio": "Daily coastal hiking and nature photography.",
                        "profile_url": "https://instagram.com/unrelated_photography",
                        "profile_image_base64": avatar_unrelated,
                    },
                ],
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["overall_similarity_indicator"] == "HIGH_SIMILARITY"
        assert data["best_match_account_id"] == "official-1"
        assert data["inference_backend"] == "sentence-transformers:sentence-transformers/all-MiniLM-L6-v2"
        assert data["image_backend"] == "opencv-pillow-nonfacial-embedding"

        scores = data["individual_scores"]
        assert scores["username_similarity"] >= 0.75
        assert scores["display_name_similarity"] >= 0.75
        assert scores["bio_semantic_similarity"] >= 0.9
        assert scores["profile_image_similarity"] >= 0.85
        assert scores["url_domain_similarity"] >= 0.75

        best = data["comparisons"][0]
        unrelated = data["comparisons"][1]
        assert best["homoglyph_detected"] is True
        assert unrelated["profile_image_similarity"] < best["profile_image_similarity"]
        assert len(data["explanation_of_matching_signals"]) >= 3
        assert any("does NOT use face recognition" in lim for lim in data["limitations"])
        assert any("do not declare or prove impersonation" in lim for lim in data["limitations"])
        assert "do not confirm impersonation" in data["disclaimer"]


def test_profile_similarity_reports_missing_information_when_fields_absent():
    with _build_client() as client:
        res = client.post(
            "/analyze/profile-similarity",
            json={
                "suspicious_profile": {
                    "platform": "X",
                    "handle": "random_user_999",
                    "profile_image_url": "https://cdn.example.org/avatar.png",
                },
                "official_accounts": [
                    {
                        "id": "official-1",
                        "platform": "X",
                        "handle": "safesignal_hq",
                    }
                ],
            },
        )
        assert res.status_code == 200
        data = res.json()
        assert data["overall_similarity_indicator"] == "LOW_SIMILARITY"
        missing = " ".join(data["missing_information"]).lower()
        assert "display name" in missing
        assert "bio" in missing
        assert "image" in missing
        assert "url" in missing
        assert data["individual_scores"]["display_name_similarity"] is None
        assert data["individual_scores"]["bio_semantic_similarity"] is None
        assert data["individual_scores"]["profile_image_similarity"] is None
