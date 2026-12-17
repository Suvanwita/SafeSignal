# SafeSignal AI/ML Engine (`services/ai-engine`)

Stateless Python FastAPI service providing local CPU-default AI/ML inference for SafeSignal. This service is completely independent of NestJS and PostgreSQL.

## Capabilities & Endpoints

| Module | Endpoint(s) | Underlying Stack |
| --- | --- | --- |
| Health & Models | `GET /health`, `GET /ready`, `GET /models/status` | FastAPI lifespan + `ModelRegistry` |
| Abuse Detection | `POST /analyze/abuse`, `POST /api/v1/abuse/detect` | `transformers` (`unitary/toxic-bert`) + `scikit-learn` fallback |
| Threat Detection | `POST /analyze/threat`, `POST /api/v1/threat/detect` | `transformers` (`facebook/bart-large-mnli` zero-shot) + contextual pattern/negation analysis |
| Profile Similarity | `POST /analyze/profile-similarity`, `POST /api/v1/similarity/profile` | `sentence-transformers` (`all-MiniLM-L6-v2`) + `scikit-learn` + OpenCV/Pillow non-facial visual embeddings |
| PII Detection & Redaction | `POST /analyze/privacy`, `POST /api/v1/pii/detect`, `POST /api/v1/pii/redact` | Microsoft Presidio + spaCy NER + custom regexes + OCR screenshot/document scanning |
| OCR & Document Analysis | `POST /analyze/ocr`, `POST /analyze/ocr/base64`, `POST /api/v1/ocr/extract`, `POST /api/v1/ocr/extract-base64` | Pillow + OpenCV preprocessing + PaddleOCR + lightweight `pypdf`/DOCX/TXT parsers |
| Incident Analysis | `POST /analyze/incident`, `POST /api/v1/incident/analyze` | Transparent rule-based aggregation across all modules |

## Local Setup (CPU Default)

```bash
cd services/ai-engine
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
python -m spacy download en_core_web_sm
cp .env.example .env
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Interactive OpenAPI documentation is available at `http://localhost:8000/docs`.

## Docker Usage

```bash
cd services/ai-engine
docker compose up --build
```

Or build and run directly with Docker:

```bash
docker build -t safesignal-ai-engine ./services/ai-engine
docker run --rm -p 8000:8000 -e AI_DEVICE=cpu safesignal-ai-engine
```

## Model Licenses & Offline Caching

See [MODEL_LICENSES.md](./MODEL_LICENSES.md) for model licenses, download sizes, and air-gapped caching instructions.
