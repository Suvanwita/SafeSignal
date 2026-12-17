# Model Licenses & Download Requirements

All models configured by default in `services/ai-engine` are open-source and support local CPU inference without third-party cloud API keys.

## Model Inventory & Licenses

| Module | Model / Engine ID | Source | License | Approx. Download Size |
| --- | --- | --- | --- | --- |
| Abuse Detection | `unitary/toxic-bert` | Hugging Face (`transformers`) | **Apache-2.0** | ~420 MB |
| Threat Detection | `facebook/bart-large-mnli` | Hugging Face (`transformers`) | **MIT** | ~1.63 GB |
| Profile Similarity | `sentence-transformers/all-MiniLM-L6-v2` | Hugging Face (`sentence-transformers`) | **Apache-2.0** | ~90 MB |
| PII Detection | Microsoft Presidio + `en_core_web_sm` | `presidio-analyzer` + spaCy | **MIT** | ~15 MB |
| OCR Extraction | PaddleOCR (`en` PP-OCRv4 mobile/server) | `paddleocr` / PaddlePaddle | **Apache-2.0** | ~15–20 MB (auto-fetched on init) |
| Document Parsing | `pypdf` + stdlib ZIP/XML DOCX & UTF-8 text parsers | PyPI (`pypdf`) / Python stdlib | **BSD-3-Clause** | < 1 MB (lightweight pure-Python) |

> [!NOTE]
> Review upstream model cards before redistributing weights or deploying in regulated environments. All default models above permit commercial and open-source usage under Apache-2.0 or MIT terms.

## Abuse Classification Model Card Notes (`unitary/toxic-bert`)

- **Model**: `unitary/toxic-bert` (BERT-base uncased fine-tuned on the Jigsaw Toxic Comment Classification Challenge dataset).
- **License**: **Apache-2.0**.
- **Outputs**: Multi-label probabilities across `toxic`, `severe_toxic`, `obscene`, `threat`, `insult`, and `identity_hate`.
- **Intended Use**: Assisting human moderators/reviewers by flagging potentially toxic text for triage and research—**not** for automated disciplinary action, guilt determination, or legal adjudication.
- **Documented Limitations**:
  - **Tone & intent blindness**: Profanity, self-deprecating remarks, quoted statements, or benign sarcasm can trigger toxicity scores regardless of intent.
  - **Unintended demographic bias**: Training corpora can exhibit elevated false-positive sensitivity toward identity terms and vulnerable groups.
  - **Non-equivalence to harassment**: `unitary/toxic-bert` measures linguistic toxicity indicators, not contextual harassment or legal fault. SafeSignal isolates `Harassment` from `Toxic language` and flags indicators strictly for human review.

## Download & Caching Behavior

1. **Startup Preloading (`AI_ENABLE_EAGER_LOAD=true`)**:
   - Models are loaded **once** during FastAPI `lifespan` startup and stored in `ModelRegistry`.
   - Hugging Face weights are cached inside `AI_MODEL_CACHE_DIR` (`./model_cache` locally, `/app/model_cache` in Docker).
   - PaddleOCR caches detection/recognition/angle-classification models under `~/.paddleocr`.

2. **spaCy Model Prerequisite**:
   - The `en_core_web_sm` NLP pipeline for Presidio must be installed before running Presidio:
     ```bash
     python -m spacy download en_core_web_sm
     ```
   - The `Dockerfile` installs `en_core_web_sm` during image build.

3. **Offline / Air-Gapped Pre-warming**:
   - Pre-download Hugging Face weights into `AI_MODEL_CACHE_DIR` in an environment with network access:
     ```bash
     python -c "
     from transformers import pipeline
     from sentence_transformers import SentenceTransformer
     pipeline('text-classification', model='unitary/toxic-bert', model_kwargs={'cache_dir': './model_cache'})
     pipeline('zero-shot-classification', model='facebook/bart-large-mnli', model_kwargs={'cache_dir': './model_cache'})
     SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2', cache_folder='./model_cache')
     "
     ```
   - Then set `AI_LOCAL_FILES_ONLY=true` to prevent any outbound network calls at runtime.

4. **Degraded Startup Fallback (`AI_ALLOW_DEGRADED_STARTUP=true`)**:
   - If a model weight is unavailable offline, startup logs a warning, marks that model `"degraded"` in `GET /models/status`, and routes requests through deterministic/scikit-learn/regex fallbacks rather than crashing the service.
   - Set `AI_ALLOW_DEGRADED_STARTUP=false` in strict production deployments to fail fast if any model fails to load.
