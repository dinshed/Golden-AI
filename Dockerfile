FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HOME=/app/hf_cache \
    TOKENIZERS_PARALLELISM=false

WORKDIR /app

# CPU-only torch first (much smaller than the default build), then everything else
COPY requirements.txt .
RUN pip install torch --index-url https://download.pytorch.org/whl/cpu \
 && pip install -r requirements.txt

# Bake the classifier into the image so cold starts don't download it.
# If you change CLASSIFIER_MODELS later, change this ARG too and redeploy.
ARG CLASSIFIER_MODEL=protectai/deberta-v3-base-prompt-injection-v2
RUN python -c "from transformers import pipeline; pipeline('text-classification', model='${CLASSIFIER_MODEL}')"

COPY app ./app
# Optional: COPY system_prompt.txt ./system_prompt.txt   (then set SYSTEM_PROMPT_PATH=/app/system_prompt.txt)

# Run as a non-root user and never call the Hugging Face Hub at runtime
RUN useradd --create-home appuser && chown -R appuser /app
USER appuser
ENV HF_HUB_OFFLINE=1

# Cloud Run provides $PORT (8080). One worker: each worker would load its own copy of the model.
CMD exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --workers 1
