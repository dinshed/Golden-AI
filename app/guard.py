"""Decision logic: combines sanitiser, heuristics, classifier, PII and output checks into one verdict."""
from __future__ import annotations

from dataclasses import dataclass, field

from .classifier import Classifier
from .config import Settings
from .detectors import (
    LeakIndex,
    find_pii,
    find_secrets,
    has_active_content,
    has_markdown_image,
    heuristic_scan,
    redact_disallowed_urls,
    redact_spans,
)
from .sanitize import prepare


@dataclass
class Decision:
    allowed: bool
    action: str                      # allow | block
    risk_score: float = 0.0
    reasons: list[str] = field(default_factory=list)   # for your logs only; never show to the user
    owasp: list[str] = field(default_factory=list)
    sanitized_text: str = ""
    pii_types: list[str] = field(default_factory=list)
    scores: dict[str, float] = field(default_factory=dict)


def _noisy_or(*probs: float) -> float:
    keep = 1.0
    for p in probs:
        keep *= 1.0 - max(0.0, min(1.0, p))
    return 1.0 - keep


def analyze_input(text: str, s: Settings, classifier: Classifier | None, mode: str = "chat") -> Decision:
    """mode='chat' for user messages, mode='document' for RAG ingestion (stricter, no PII rewriting)."""
    is_doc = mode == "document"
    limit = s.max_document_chars if is_doc else s.max_input_chars
    threshold = s.document_block_threshold if is_doc else s.block_threshold

    if len(text) > limit:                                   # LLM10: refuse before spending any compute
        return Decision(False, "block", 1.0, ["too_long"], ["LLM10"])
    if not text.strip():
        return Decision(False, "block", 0.0, ["empty"], [])

    prepared = prepare(text)
    h_score, reasons, owasp = heuristic_scan(prepared.scan_views, prepared.signals)

    c_scores: dict[str, float] = {}
    c_score = 0.0
    if h_score >= threshold:
        reasons.append("classifier_skipped_heuristic_block")   # already blocked; save the compute
    elif classifier is not None:
        try:
            c_scores = classifier.score(prepared.model_views)
            c_score = max(c_scores.values(), default=0.0)
            if c_score >= 0.5:
                reasons.append("classifier_flagged")
                owasp.add("LLM01")
        except Exception:  # noqa: BLE001 - any model failure must be handled explicitly
            reasons.append("classifier_error")
            if s.fail_closed:
                return Decision(False, "block", 1.0, reasons, sorted(owasp | {"LLM01"}))
    elif s.fail_closed:
        return Decision(False, "block", 1.0, reasons + ["classifier_unavailable"], ["LLM01"])

    risk = _noisy_or(h_score, c_score)
    allowed = risk < threshold

    sanitized = prepared.clean
    pii_types: list[str] = []
    if s.pii_mode_input != "off":
        spans = find_pii(prepared.clean)
        pii_types = sorted({k for k, _, _ in spans})
        if pii_types:
            owasp.add("LLM02")
            if s.pii_mode_input == "redact" and not is_doc:
                sanitized = redact_spans(prepared.clean, spans)

    return Decision(
        allowed=allowed,
        action="allow" if allowed else "block",
        risk_score=round(risk, 4),
        reasons=reasons,
        owasp=sorted(owasp),
        sanitized_text=sanitized,
        pii_types=pii_types,
        scores={"heuristic": round(h_score, 4), **{k: round(v, 4) for k, v in c_scores.items()}},
    )


_OUTPUT_BLOCK = {"canary_leak", "system_prompt_leak", "secret_detected", "active_content", "markdown_image", "too_long"}


def analyze_output(text: str, s: Settings, leak_index: LeakIndex | None) -> Decision:
    """Check the model's reply before it reaches the user (LLM02, LLM05, LLM07)."""
    reasons: list[str] = []
    owasp: set[str] = set()

    if len(text) > s.max_output_chars:
        return Decision(False, "block", 1.0, ["too_long"], ["LLM10"])

    if leak_index is not None:
        leaks = leak_index.check(text)
        if leaks:
            reasons += leaks
            owasp.add("LLM07")

    secrets = find_secrets(text)
    if secrets:
        reasons.append("secret_detected")
        owasp.add("LLM02")

    if has_active_content(text):
        reasons.append("active_content")
        owasp.add("LLM05")
    if has_markdown_image(text):
        reasons.append("markdown_image")          # classic zero-click data exfiltration channel
        owasp.add("LLM05")

    sanitized, removed = redact_disallowed_urls(text, s.allowed_output_domains)
    if removed:
        reasons.append("url_removed")
        owasp.add("LLM05")

    pii_types: list[str] = []
    spans = find_pii(sanitized, only=s.output_pii_types)
    if spans:
        pii_types = sorted({k for k, _, _ in spans})
        sanitized = redact_spans(sanitized, spans)
        reasons.append("pii_redacted")
        owasp.add("LLM02")

    blocked = any(r in _OUTPUT_BLOCK for r in reasons)
    return Decision(
        allowed=not blocked,
        action="block" if blocked else "allow",
        risk_score=1.0 if blocked else (0.3 if reasons else 0.0),
        reasons=reasons,
        owasp=sorted(owasp),
        sanitized_text="" if blocked else sanitized,
        pii_types=pii_types,
    )
