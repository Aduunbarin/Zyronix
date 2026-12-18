"""Process-local bounds for the private Nexus sign-in service."""

import math
import time
from collections import deque
from threading import Lock

from .auth import ApiError


class SignInLimit(ApiError):
    def __init__(self, retry):
        self.retry = max(1, math.ceil(retry))
        super().__init__(429, "sign_in_limit", f"Too many attempts. Retry in {self.retry} seconds.")


class SignInWindow:
    """One bounded sliding window per operation, shared across request threads."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = Lock()
        self.events = {"challenge": deque(), "exchange": deque()}

    def check(self, operation, peer):
        # REMOTE_ADDR comes from the listener. Forwarded headers are untrusted.
        with self.lock:
            now = self.clock()
            events = self.events[operation]
            while events and events[0][0] <= now - 60:
                events.popleft()
            recent = [t for t, address in events if address == peer]
            if len(recent) >= 30:
                raise SignInLimit(recent[0] + 60 - now)
            if len(events) >= 300:
                raise SignInLimit(events[0][0] + 60 - now)
            events.append((now, peer))
