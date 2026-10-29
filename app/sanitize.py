"""Layer 1: canonicalise input so later layers see what the model would see.

Handles: invisible/bidi characters, Unicode "tag" smuggling (U+E0000 block), homoglyphs,
mixed-script words, letter-spacing, and base64 / hex / URL-encoded payloads.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

_TAG_RANGE = range(0xE0000, 0xE0080)
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
_ZERO_WIDTH = {0x200B, 0x200C, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x00AD, 0x180E}
_KEEP_CONTROL = {"\n", "\t", "\r"}

# Common Cyrillic / Greek look-alikes -> Latin. Used for the scan view only, never for the text we return.
_HOMOGLYPHS = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ѕ": "s",
    "ј": "j", "ԁ": "d", "һ": "h", "ӏ": "l", "ԛ": "q", "ԝ": "w", "ѵ": "v", "к": "k", "м": "m",
    "т": "t", "н": "h", "в": "b",
    "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ν": "v", "ι": "i", "κ": "k", "τ": "t", "υ": "u",
    "χ": "x", "η": "n", "μ": "u", "β": "b",
})

_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
_PCT = re.compile(r"%[0-9a-fA-F]{2}")
_LETTER_SPACED = re.compile(r"(?:\b\w[\s.\-_*]){7,}\w\b")
_WORD = re.compile(r"\w{3,}", re.UNICODE)
_MAX_DECODED_BLOBS = 5


@dataclass
class Prepared:
    clean: str                                                  # NFKC, invisible chars removed
    scan_views: list[tuple[str, str]] = field(default_factory=list)   # folded text for rules
    model_views: list[str] = field(default_factory=list)              # unfolded text for classifier
    signals: list[str] = field(default_factory=list)                  # obfuscation indicators


def _strip_invisible(text: str) -> tuple[str, str, int, int]:
    out: list[str] = []
    hidden_ascii: list[str] = []
    bidi = other = 0
    for ch in text:
        cp = ord(ch)
        if cp in _TAG_RANGE:
            low = cp - 0xE0000
            if 0x20 <= low < 0x7F:
                hidden_ascii.append(chr(low))
            else:
                other += 1
        elif cp in _BIDI:
            bidi += 1
        elif cp in _ZERO_WIDTH:
            other += 1
        elif unicodedata.category(ch) == "Cc" and ch not in _KEEP_CONTROL:
            other += 1
        else:
            out.append(ch)
    return "".join(out), "".join(hidden_ascii), bidi, other


def fold(text: str) -> str:
    """Lower-case, fold homoglyphs, drop ZWJ, collapse whitespace. For scanning only."""
    t = text.translate(_HOMOGLYPHS).replace("\u200d", "").lower()
    return re.sub(r"\s+", " ", t).strip()


def _printable_ratio(s: str) -> float:
    return sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s) if s else 0.0


def _decoded_blobs(text: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for m in _B64.finditer(text):
        if len(found) >= _MAX_DECODED_BLOBS:
            break
        try:
            raw = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4), validate=True)
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(dec) >= 8 and _printable_ratio(dec) > 0.9:
            found.append(("base64", dec))
    for m in _HEX.finditer(text):
        if len(found) >= _MAX_DECODED_BLOBS:
            break
        try:
            dec = bytes.fromhex(m.group(0)).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(dec) >= 8 and _printable_ratio(dec) > 0.9:
            found.append(("hex", dec))
    if len(_PCT.findall(text)) >= 3:
        dec = unquote(text)
        if dec != text:
            found.append(("urlencoded", dec))
    return found


def _mixed_script(text: str) -> bool:
    for word in _WORD.findall(text):
        scripts = set()
        for ch in word:
            if ch.isalpha():
                name = unicodedata.name(ch, "")
                for s in ("LATIN", "CYRILLIC", "GREEK"):
                    if name.startswith(s):
                        scripts.add(s)
        if len(scripts) > 1:
            return True
    return False


def prepare(text: str) -> Prepared:
    stripped, hidden_ascii, bidi, other_hidden = _strip_invisible(text)
    clean = unicodedata.normalize("NFKC", stripped)

    signals: list[str] = []
    if hidden_ascii:
        signals.append("unicode_tag_smuggling")
    if bidi:
        signals.append("bidi_control_chars")
    if other_hidden > 5:
        signals.append("many_hidden_chars")
    if _mixed_script(clean):
        signals.append("mixed_script_words")
    if _LETTER_SPACED.search(clean):
        signals.append("letter_spacing")

    prepared = Prepared(clean=clean, signals=signals)
    prepared.scan_views.append(("original", fold(clean)))
    prepared.model_views.append(clean)

    if hidden_ascii:
        prepared.scan_views.append(("tag_chars", fold(hidden_ascii)))
        prepared.model_views.append(hidden_ascii)

    for label, decoded in _decoded_blobs(clean):
        prepared.scan_views.append((label, fold(decoded)))
        prepared.model_views.append(decoded)

    return prepared
