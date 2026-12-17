FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    AI_DEVICE=cpu \
    AI_TORCH_NUM_THREADS=4 \
    AI_MODEL_CACHE_DIR=/app/model_cache \
    HF_HOME=/app/model_cache \
    TOKENIZERS_PARALLELISM=false

WORKDIR /app

# Runtime shared libraries required by PaddlePaddle / OpenCV / PyTorch CPU
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    libglib2.0-0 \
    libsm6 \
    libxext6 \
    libxrender1 \
    libgl1 \
    curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./

# Install CPU-only PyTorch wheel first, then remaining dependencies
RUN pip install --upgrade pip \
    && pip install --index-url https://download.pytorch.org/whl/cpu "torch>=2.4.0,<2.7.0" \
    && pip install -r requirements.txt \
    && python -m spacy download en_core_web_sm

# Create non-root runtime user and writable cache directory
RUN useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /app/model_cache /home/appuser/.paddleocr \
    && chown -R appuser:appuser /app /home/appuser/.paddleocr

COPY --chown=appuser:appuser app ./app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 \
    CMD curl -fsS http://localhost:8000/health || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
