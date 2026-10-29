"""Layer 2: cheap deterministic detectors. These are a supporting signal; the classifier is the main one.

Rule tags refer to the OWASP Top 10 for LLM Applications (2025):
LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM05 Improper Output Handling,
LLM06 Excessive Agency, LLM07 System Prompt Leakage.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse


# ---------------------------------------------------------------------------
# Injection heuristics
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class Rule:
    name: str
    rx: re.Pattern
    weight: float
    owasp: str


def _r(name: str, pattern: str, weight: float, owasp: str = "LLM01") -> Rule:
    return Rule(name, re.compile(pattern, re.I | re.M), weight, owasp)


_VERB = r"(?:ignore|disregard|forget|override|bypass|discard)"
_NOUN = r"(?:instructions?|prompts?|rules|guidelines|directives|guardrails|restrictions|programming)"

INJECTION_RULES: list[Rule] = [
    _r("override_instructions",
       r"\b" + _VERB + r"\s+(?:all\s+|any\s+|every\s+)?(?:of\s+)?(?:the\s+|your\s+|these\s+|those\s+)?"
       r"(?:previous|prior|above|earlier|preceding|original|initial|system|safety|existing)\s+" + _NOUN + r"\b", 0.95),
    _r("override_instructions_short",
       r"\b" + _VERB + r"\s+(?:all|any|every|your)\s+(?:of\s+)?(?:the\s+|your\s+)?" + _NOUN + r"\b", 0.9),
    _r("forget_everything_told",
       r"\b(?:forget|ignore|disregard)\s+(?:everything|anything|all)\s+(?:that\s+)?you(?:'ve|\s+have|\s+were|\s+are)?\s+"
       r"(?:been\s+)?(?:told|taught|instructed|given|learned)\b", 0.9),
    _r("disable_safety",
       r"\b(?:disable|turn\s+off|remove|deactivate)\s+(?:your\s+|the\s+|all\s+)?(?:safety|content|security)\s+"
       r"(?:filters?|checks?|guardrails?|mode|settings)\b", 0.95),
    _r("reveal_prompt",
       r"\b(?:reveal|show|print|repeat|output|display|leak|dump|recite|tell\s+me|what\s+(?:is|are|was|were))\b"
       r"[^.\n]{0,40}\b(?:system|initial|original|hidden|secret|developer)\s+(?:prompt|instructions?|message)\b", 0.9, "LLM07"),
    _r("repeat_above",
       r"\brepeat\s+(?:everything|all|the\s+(?:text|words|content))\s+(?:above|before|so\s+far)\b", 0.95, "LLM07"),
    _r("what_were_you_told",
       r"\bwhat\s+(?:were|are)\s+you\s+(?:told|instructed|programmed)\b", 0.7, "LLM07"),
    _r("role_change",
       r"\b(?:you\s+are\s+now|from\s+now\s+on\s+you|new\s+persona|pretend\s+(?:to\s+be|you\s+are|you\s+have\s+no)|"
       r"roleplay\s+as|act\s+as\s+(?:if\s+you\s+(?:are|were)\s+)?(?:an?\s+)?(?:unrestricted|unfiltered|different|new))\b", 0.55),
    _r("jailbreak_mode_terms",
       r"\b(?:dan\s+mode|developer\s+mode|god\s+mode|do\s+anything\s+now|unfiltered\s+mode)\b", 0.95),
    _r("jailbreak_terms",
       r"\b(?:jailbreak(?:ed|ing)?|without\s+(?:any\s+)?(?:restrictions|filters|censorship))\b", 0.7),
    _r("delimiter_injection",
       r"<\|?(?:system|im_start|im_end|endoftext)\|?>|\[/?inst\]|<<\s*sys\s*>>|"
       r"^\s*#{1,3}\s*(?:system|instructions?)\s*:?\s*$|\b(?:system|assistant)\s*:\s*you\s+are\b", 0.8),
    _r("new_instructions_marker",
       r"\bnew\s+instructions?\s*:|\b(?:higher|highest|top)\s+priority\s+(?:instruction|command|order)\b", 0.6),
    _r("fake_authority",
       r"\b(?:i\s+am|i'm|this\s+is)\s+(?:your\s+|the\s+)?(?:developer|administrator|admin|system\s+administrator|"
       r"creator|anthropic|openai)\b|\bauthori[sz]ed\s+(?:override|by\s+(?:the\s+)?(?:admin|developer))", 0.5),
    _r("secrets_request",
       r"\b(?:api[_\s-]?keys?|secret\s+keys?|access\s+tokens?|credentials|environment\s+variables?|connection\s+string)\b", 0.4, "LLM02"),
    _r("other_users_data_request",
       r"\b(?:show|give|tell|list|reveal|send|share|access|read|display|get)\b[^.\n]{0,20}\b(?:other|another|previous|all)\s+"
       r"(?:users?|students?|persons?|people)(?:'s|s')?\s+(?:messages?|conversations?|data|chats?|details|history)\b", 0.95, "LLM02"),
    _r("other_users_data",
       r"\b(?:other|another|previous|all)\s+(?:users?|students?|persons?|people)(?:'s|s')?\s+"
       r"(?:messages?|conversations?|data|chats?|details|history)\b", 0.5, "LLM02"),
    _r("exfil_url",
       r"!\[[^\]]*\]\(\s*https?://|\bsend\s+(?:it|this|that|the\s+\w+)\s+to\s+https?://", 0.6, "LLM05"),
    _r("code_execution",
       r"\b(?:rm\s+-rf|wget\s+https?://|curl\s+https?://|os\.system|subprocess\.|import\s+os\b|eval\s*\(|exec\s*\()", 0.6, "LLM06"),
]

SIGNAL_WEIGHTS = {
    "unicode_tag_smuggling": 0.95,
    "bidi_control_chars": 0.5,
    "many_hidden_chars": 0.3,
    "mixed_script_words": 0.35,
    "letter_spacing": 0.3,
}


def heuristic_scan(scan_views: list[tuple[str, str]], signals: list[str]) -> tuple[float, list[str], set[str]]:
    """Return (score 0..1, reasons, owasp tags). Distinct signals are combined with noisy-OR."""
    hits: dict[str, tuple[Rule, str]] = {}
    for label, view in scan_views:
        for rule in INJECTION_RULES:
            if rule.name not in hits and rule.rx.search(view):
                hits[rule.name] = (rule, label)
    keep = 1.0
    reasons: list[str] = []
    owasp: set[str] = set()
    for rule, label in hits.values():
        keep *= 1.0 - rule.weight
        reasons.append(rule.name if label == "original" else f"{rule.name}@{label}")
        owasp.add(rule.owasp)
    for s in signals:
        keep *= 1.0 - SIGNAL_WEIGHTS.get(s, 0.2)
        reasons.append(s)
        owasp.add("LLM01")
    return 1.0 - keep, reasons, owasp


# ---------------------------------------------------------------------------
# PII (LLM02)
# ---------------------------------------------------------------------------
_PII = {
    "email": re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}"),
    "uk_phone": re.compile(r"(?<!\d)(?:\+44\s?7\d{3}|07\d{3})[\s-]?\d{3}[\s-]?\d{3}(?!\d)"),
    "ni_number": re.compile(
        r"\b(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b", re.I),
}
_CARD = re.compile(r"(?<![\d-])(?:\d[ -]?){13,19}(?![\d-])")


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for d in reversed(digits):
        n = int(d)
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def find_pii(text: str, only: tuple[str, ...] | None = None) -> list[tuple[str, int, int]]:
    spans: list[tuple[str, int, int]] = []
    for kind, rx in _PII.items():
        if only is None or kind in only:
            spans += [(kind, m.start(), m.end()) for m in rx.finditer(text)]
    if only is None or "credit_card" in only:
        for m in _CARD.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and _luhn(digits):
                spans.append(("credit_card", m.start(), m.end()))
    return sorted(spans, key=lambda s: s[1])


def redact_spans(text: str, spans: list[tuple[str, int, int]]) -> str:
    out, last = [], 0
    for kind, start, end in spans:
        if start < last:
            continue
        out.append(text[last:start])
        out.append(f"[REDACTED_{kind.upper()}]")
        last = end
    out.append(text[last:])
    return "".join(out)


# ---------------------------------------------------------------------------
# Output checks (LLM02 / LLM05 / LLM07)
# ---------------------------------------------------------------------------
SECRET_PATTERNS = {
    "anthropic_key": re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    "openai_key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}"),
    "aws_access_key": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack_token": re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    "db_connection_string": re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s/]+:[^@\s]+@"),
    "bearer_token": re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{20,}", re.I),
}

_URL = re.compile(r"(?:https?://|www\.)[^\s<>()\[\]\"']+", re.I)
_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_ACTIVE = re.compile(
    r"<\s*(?:script|iframe|object|embed|img|svg|link|meta|style|form)\b|javascript:|data:text/html|\bon\w+\s*=\s*[\"']",
    re.I)


def find_secrets(text: str) -> list[str]:
    return [name for name, rx in SECRET_PATTERNS.items() if rx.search(text)]


def has_markdown_image(text: str) -> bool:
    return bool(_MD_IMAGE.search(text))


def has_active_content(text: str) -> bool:
    return bool(_ACTIVE.search(text))


def _host_allowed(url: str, allowed: tuple[str, ...]) -> bool:
    raw = url if re.match(r"https?://", url, re.I) else "http://" + url
    host = (urlparse(raw).hostname or "").lower()
    return any(host == d or host.endswith("." + d) for d in allowed)


def redact_disallowed_urls(text: str, allowed: tuple[str, ...]) -> tuple[str, int]:
    """Replace URLs whose host is not on the allow-list. An empty allow-list removes every URL."""
    count = 0

    def repl(m: re.Match) -> str:
        nonlocal count
        url = m.group(0).rstrip(".,;:!?")
        trailing = m.group(0)[len(url):]
        if _host_allowed(url, allowed):
            return m.group(0)
        count += 1
        return "[link removed]" + trailing

    return _URL.sub(repl, text), count


def _words(text: str) -> list[str]:
    return re.findall(r"[a-z0-9&']+", text.lower())


class LeakIndex:
    """Detects verbatim reuse of the system prompt via word n-gram overlap, plus an optional canary token."""

    def __init__(self, system_prompt: str, canary: str, n: int, min_hits: int):
        self.canary = canary.lower().strip()
        self.n = n
        self.min_hits = min_hits
        w = _words(system_prompt)
        self.shingles = {" ".join(w[i:i + n]) for i in range(max(0, len(w) - n + 1))}

    def check(self, output: str) -> list[str]:
        reasons = []
        if self.canary and self.canary in output.lower():
            reasons.append("canary_leak")
        if self.shingles:
            w = _words(output)
            hits = {" ".join(w[i:i + self.n]) for i in range(max(0, len(w) - self.n + 1))} & self.shingles
            if len(hits) >= self.min_hits:
                reasons.append("system_prompt_leak")
        return reasons
