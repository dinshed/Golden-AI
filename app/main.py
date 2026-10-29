"""FastAPI service. Run with:  uvicorn app.main:app --host 127.0.0.1 --port 8000"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

from .classifier import Classifier
from .config import Settings, load_settings
from .detectors import LeakIndex
from .guard import Decision, analyze_input, analyze_output
from .ratelimit import SlidingWindowLimiter

log = logging.getLogger("security_filter")


class InputRequest(BaseModel):
    text: str = Field(..., max_length=60_000)      # hard cap so a huge body can't exhaust memory
    session_id: str = Field("anonymous", max_length=256)
    channel: str = Field("web", max_length=32)


class DocumentRequest(BaseModel):
    text: str = Field(..., max_length=60_000)
    source: str = Field("", max_length=512)


class OutputRequest(BaseModel):
    text: str = Field(..., max_length=60_000)
    session_id: str = Field("anonymous", max_length=256)


class Verdict(BaseModel):
    request_id: str
    allowed: bool
    action: str                    # allow | block | rate_limited
    risk_score: float
    reasons: list[str]             # log these; never show them to the end user
    owasp: list[str]
    sanitized_text: str            # use this downstream instead of the raw text
    pii_types: list[str]
    scores: dict[str, float] = {}


def _h(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "ignore")).hexdigest()[:16]


def _audit(event: str, **fields) -> None:
    """Structured audit log. Raw user text is never logged unless LOG_BLOCKED_TEXT=true."""
    log.info(json.dumps({"event": event, "ts": round(time.time(), 3), **fields}))


def _load_leak_index(s: Settings) -> LeakIndex | None:
    prompt = ""
    if s.system_prompt_path:
        prompt = Path(s.system_prompt_path).read_text(encoding="utf-8")
    if not prompt and not s.canary_token:
        return None
    return LeakIndex(prompt, s.canary_token, s.leak_ngram, s.leak_min_hits)


def create_app(settings: Settings | None = None, classifier: Classifier | None = None) -> FastAPI:
    s = settings or load_settings()
    state: dict = {"classifier": classifier, "leak": _load_leak_index(s)}
    limiter = SlidingWindowLimiter(s.rate_limit_requests, s.rate_limit_window_s)

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        logging.basicConfig(level=logging.INFO, format="%(message)s")
        if state["classifier"] is None:
            try:
                from .classifier import TransformersClassifier
                state["classifier"] = TransformersClassifier(s.classifier_models, s.classifier_device)
            except Exception:
                if s.fail_closed:
                    raise     # refuse to start without the classifier rather than run unprotected
                log.exception("classifier failed to load; running degraded (FAIL_CLOSED=false)")
        if not s.api_key:
            log.warning("FILTER_API_KEY is not set: authentication is DISABLED (local development only)")
        yield

    app = FastAPI(title="LLM security filter", version="1.0.0", lifespan=lifespan)

    def require_key(x_api_key: str = Header(default="")) -> None:
        if s.api_key and not hmac.compare_digest(x_api_key.encode(), s.api_key.encode()):
            raise HTTPException(status_code=401, detail="unauthorized")

    def _verdict(rid: str, d: Decision, action: str | None = None) -> Verdict:
        return Verdict(request_id=rid, allowed=d.allowed, action=action or d.action, risk_score=d.risk_score,
                       reasons=d.reasons, owasp=d.owasp, sanitized_text=d.sanitized_text if d.allowed else "",
                       pii_types=d.pii_types, scores=d.scores)

    def _log(event: str, rid: str, session: str, text: str, d: Decision, t0: float, action: str) -> None:
        fields = dict(request_id=rid, session=_h(session), text_sha=_h(text), chars=len(text), action=action,
                      risk=d.risk_score, reasons=d.reasons, owasp=d.owasp, scores=d.scores,
                      ms=round((time.perf_counter() - t0) * 1000, 1))
        if s.log_blocked_text and not d.allowed:
            fields["text"] = text
        _audit(event, **fields)

    # Endpoints are plain `def` so FastAPI runs them in a thread pool and model inference doesn't block the loop.
    @app.post("/v1/check-input", response_model=Verdict, dependencies=[Depends(require_key)])
    def check_input(req: InputRequest) -> Verdict:
        t0, rid = time.perf_counter(), uuid.uuid4().hex[:12]
        if not limiter.allow(_h(req.session_id)):
            d = Decision(False, "block", 0.0, ["rate_limited"], ["LLM10"])
            _log("input", rid, req.session_id, req.text, d, t0, "rate_limited")
            return _verdict(rid, d, "rate_limited")
        d = analyze_input(req.text, s, state["classifier"], "chat")
        _log("input", rid, req.session_id, req.text, d, t0, d.action)
        return _verdict(rid, d)

    @app.post("/v1/check-document", response_model=Verdict, dependencies=[Depends(require_key)])
    def check_document(req: DocumentRequest) -> Verdict:
        t0, rid = time.perf_counter(), uuid.uuid4().hex[:12]
        d = analyze_input(req.text, s, state["classifier"], "document")
        _log("document", rid, req.source or "n/a", req.text, d, t0, d.action)
        return _verdict(rid, d)

    @app.post("/v1/check-output", response_model=Verdict, dependencies=[Depends(require_key)])
    def check_output(req: OutputRequest) -> Verdict:
        t0, rid = time.perf_counter(), uuid.uuid4().hex[:12]
        d = analyze_output(req.text, s, state["leak"])
        _log("output", rid, req.session_id, req.text, d, t0, d.action)
        return _verdict(rid, d)

    @app.get("/health")
    def health() -> dict:
        return {"ok": True, "classifier_loaded": state["classifier"] is not None,
                "auth_enabled": bool(s.api_key), "output_leak_check": state["leak"] is not None}

    return app


app = create_app()
