"""Layer 3: ML prompt-injection classifier(s).

Default model: protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0, ungated, labels SAFE / INJECTION).
You can list several models in CLASSIFIER_MODELS (comma separated); the highest score wins.
Gated models such as Meta's Llama Prompt Guard 2 need you to accept the licence on Hugging Face and set HF_TOKEN.
"""
from __future__ import annotations

import logging
from typing import Protocol

log = logging.getLogger("security_filter")

# Any label in this set counts as "malicious"; everything else counts as benign.
_MALICIOUS_LABELS = {"injection", "jailbreak", "malicious", "unsafe", "label_1", "1"}
_WINDOW_CHARS = 1200      # roughly 300 tokens, safely under the 512-token model limit
_WINDOW_OVERLAP = 200
_MAX_WINDOWS = 40


class Classifier(Protocol):
    def score(self, texts: list[str]) -> dict[str, float]:
        """Return {model_name: malicious probability 0..1} taking the max over all texts and windows."""


def windows(text: str) -> list[str]:
    if len(text) <= _WINDOW_CHARS:
        return [text]
    step = _WINDOW_CHARS - _WINDOW_OVERLAP
    return [text[i:i + _WINDOW_CHARS] for i in range(0, len(text), step)][:_MAX_WINDOWS]


def malicious_probability(label_scores: list[dict]) -> float:
    return sum(float(d["score"]) for d in label_scores if str(d["label"]).lower() in _MALICIOUS_LABELS)


class TransformersClassifier:
    def __init__(self, models: tuple[str, ...], device: int = -1, batch_size: int = 8):
        from transformers import pipeline  # imported lazily so tests run without torch

        self.batch_size = batch_size
        self._pipes = {}
        for name in models:
            log.info("loading classifier %s", name)
            self._pipes[name] = pipeline("text-classification", model=name, device=device)
        self.score(["warm-up"])  # first call is slow; do it at startup instead of on a user request

    @property
    def model_names(self) -> list[str]:
        return list(self._pipes)

    def score(self, texts: list[str]) -> dict[str, float]:
        chunks = [w for t in texts if t.strip() for w in windows(t)]
        if not chunks:
            return {name: 0.0 for name in self._pipes}
        result: dict[str, float] = {}
        for name, pipe in self._pipes.items():
            outputs = pipe(chunks, batch_size=self.batch_size, truncation=True, max_length=512, top_k=None)
            if outputs and isinstance(outputs[0], dict):   # single-input shape
                outputs = [outputs]
            result[name] = max(malicious_probability(o) for o in outputs)
        return result
