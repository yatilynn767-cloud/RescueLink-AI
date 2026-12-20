from collections import OrderedDict, deque
from threading import Lock
from time import monotonic

from fastapi import Request

from app.core.errors import APIError


class RateLimiter:

    def __init__(
        self,
        limit: int,
        window_seconds: int,
        max_keys: int = 10000,
    ):
        if min(limit, window_seconds, max_keys) <= 0:
            raise ValueError("Rate limiter settings must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self.max_keys = max_keys

        self._attempts = OrderedDict()
        self._lock = Lock()

    def check(self, key: str) -> None:

        with self._lock:
            now = monotonic()
            cutoff = now - self.window_seconds

            while self._attempts:
                oldest = next(iter(self._attempts))
                attempts = self._attempts[oldest]

                if attempts and attempts[-1] > cutoff:
                    break

                self._attempts.popitem(last=False)

            if key not in self._attempts:

                if len(self._attempts) >= self.max_keys:
                    raise APIError(
                        "RATE_LIMITED",
                        "Too many requests",
                        429,
                    )

                self._attempts[key] = deque()

            attempts = self._attempts[key]

            while attempts and attempts[0] <= cutoff:
                attempts.popleft()

            if len(attempts) >= self.limit:
                raise APIError(
                    "RATE_LIMITED",
                    "Too many requests. Try again later.",
                    429,
                )

            attempts.append(now)
            self._attempts.move_to_end(key)


login_limiter = RateLimiter(
    limit=10,
    window_seconds=60,
)

refresh_limiter = RateLimiter(
    limit=30,
    window_seconds=60,
)


def client_key(request: Request) -> str:

    if request.client is None:
        return "unknown"

    return request.client.host


def limit_login(request: Request) -> None:

    login_limiter.check(client_key(request))


def limit_refresh(request: Request) -> None:

    refresh_limiter.check(client_key(request))
