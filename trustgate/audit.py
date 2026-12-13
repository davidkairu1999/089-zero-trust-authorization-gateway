"""Volatile bounded educational decision ring; never retain tokens or headers."""

import threading
from collections import deque


class Audit:
    def __init__(self):
        self._lock = threading.Lock()
        self._events = deque(maxlen=64)
        self.allowed = 0
        self.denied = 0

    def record(self, correlation_id, service, resource, allowed, reason, claims=None):
        with self._lock:
            if allowed:
                self.allowed = min(1_000_000, self.allowed + 1)
            else:
                self.denied = min(1_000_000, self.denied + 1)
            self._events.append(
                {
                    "correlation_id": correlation_id,
                    "action": service + ":read",
                    "resource": resource,
                    "allowed": allowed,
                    "reason": reason,
                    "subject": claims["sub"] if claims else None,
                    "tenant": claims["tenant"] if claims else None,
                }
            )

    def snapshot(self):
        with self._lock:
            return {
                "allowed": self.allowed,
                "denied": self.denied,
                "retained_decisions": len(self._events),
                "recent_decisions": [dict(event) for event in list(self._events)[-8:]],
            }
