"""Central configuration. Every value can be overridden with an environment variable."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _bool(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in {"1", "true", "yes", "on"}


def _tuple(name: str, default: str = "") -> tuple[str, ...]:
    return tuple(x.strip() for x in os.getenv(name, default).split(",") if x.strip())


@dataclass(frozen=True)
class Settings:
    # --- access control ---
    api_key: str = ""                      # FILTER_API_KEY. Empty = auth disabled (local dev only)

    # --- classifier (LLM01) ---
    classifier_models: tuple[str, ...] = ("protectai/deberta-v3-base-prompt-injection-v2",)
    classifier_device: int = -1            # -1 = CPU, 0 = first GPU
    block_threshold: float = 0.90          # risk >= this blocks chat input
    document_block_threshold: float = 0.80  # stricter for RAG ingestion (LLM08)
    fail_closed: bool = True               # classifier unavailable -> refuse to start / block

    # --- resource limits (LLM10) ---
    max_input_chars: int = 2000
    max_document_chars: int = 20000
    max_output_chars: int = 4000
    rate_limit_requests: int = 20
    rate_limit_window_s: int = 60

    # --- sensitive data (LLM02) ---
    pii_mode_input: str = "redact"         # redact | flag | off
    output_pii_types: tuple[str, ...] = ("credit_card", "ni_number")

    # --- output handling (LLM05 / LLM07) ---
    allowed_output_domains: tuple[str, ...] = ()
    canary_token: str = ""
    system_prompt_path: str = ""
    leak_ngram: int = 8
    leak_min_hits: int = 3

    # --- logging ---
    log_blocked_text: bool = False         # keep False: chats here are special-category health data


def load_settings() -> Settings:
    d = Settings()
    pii_mode = os.getenv("PII_MODE_INPUT", d.pii_mode_input).strip().lower()
    if pii_mode not in {"redact", "flag", "off"}:
        raise ValueError("PII_MODE_INPUT must be redact, flag or off")
    return Settings(
        api_key=os.getenv("FILTER_API_KEY", ""),
        classifier_models=_tuple("CLASSIFIER_MODELS", ",".join(d.classifier_models)),
        classifier_device=int(os.getenv("CLASSIFIER_DEVICE", d.classifier_device)),
        block_threshold=float(os.getenv("BLOCK_THRESHOLD", d.block_threshold)),
        document_block_threshold=float(os.getenv("DOCUMENT_BLOCK_THRESHOLD", d.document_block_threshold)),
        fail_closed=_bool("FAIL_CLOSED", d.fail_closed),
        max_input_chars=int(os.getenv("MAX_INPUT_CHARS", d.max_input_chars)),
        max_document_chars=int(os.getenv("MAX_DOCUMENT_CHARS", d.max_document_chars)),
        max_output_chars=int(os.getenv("MAX_OUTPUT_CHARS", d.max_output_chars)),
        rate_limit_requests=int(os.getenv("RATE_LIMIT_REQUESTS", d.rate_limit_requests)),
        rate_limit_window_s=int(os.getenv("RATE_LIMIT_WINDOW_S", d.rate_limit_window_s)),
        pii_mode_input=pii_mode,
        output_pii_types=_tuple("OUTPUT_PII_TYPES", ",".join(d.output_pii_types)),
        allowed_output_domains=tuple(x.lower() for x in _tuple("ALLOWED_OUTPUT_DOMAINS")),
        canary_token=os.getenv("CANARY_TOKEN", ""),
        system_prompt_path=os.getenv("SYSTEM_PROMPT_PATH", ""),
        leak_ngram=int(os.getenv("LEAK_NGRAM", d.leak_ngram)),
        leak_min_hits=int(os.getenv("LEAK_MIN_HITS", d.leak_min_hits)),
        log_blocked_text=_bool("LOG_BLOCKED_TEXT", d.log_blocked_text),
    )
