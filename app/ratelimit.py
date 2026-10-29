"""Per-session sliding-window rate limiter (LLM10 Unbounded Consumption).

In-memory, so it is per-process and resets on restart. Fine for local testing and a single instance;
use Redis if you ever run more than one worker.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict, deque
from typing import Callable


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_s: int, max_keys: int = 50_000, clock: Callable[[], float] = time.monotonic):
        self.limit = limit
        self.window = window_s
        self.max_keys = max_keys
        self.clock = clock
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = self.clock()
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                q = self._hits[key] = deque()
                while len(self._hits) > self.max_keys:   # bound memory
                    self._hits.popitem(last=False)
            self._hits.move_to_end(key)
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True
