import math
import time
from collections import deque
from collections.abc import Callable

from fastapi import HTTPException, Request

from app import settings




class SlidingWindowLimiter:
    '''
    Allows at most `limit` hits per key within any `window_seconds` period.
    Kept in memory: fine for one server process (like a Render web service).
    '''

    def __init__(self, limit: int, window_seconds: float, clock: Callable[[], float] = time.monotonic):
        self.limit = limit
        self.window = window_seconds
        self._clock = clock
        self._hits: dict[str, deque[float]] = {}

    def hit(self, key: str) -> float | None:
        '''
        Records a hit. Returns None if it's allowed, or the number of seconds
        to wait if this key is over the limit.
        '''
        now = self._clock()
        hits = self._hits.setdefault(key, deque())
        while hits and hits[0] <= now - self.window:
            hits.popleft()  # forget hits that are older than the window

        if len(hits) >= self.limit:
            return hits[0] + self.window - now

        hits.append(now)
        if len(self._hits) > 10_000:
            self._forget_idle_keys(now)
        return None

    def _forget_idle_keys(self, now: float) -> None:
        '''
        Keeps memory bounded: drops visitors with no recent hits.
        '''
        for key in [k for k, hits in self._hits.items() if not hits or hits[-1] <= now - self.window]:
            del self._hits[key]

    def reset(self) -> None:
        self._hits.clear()



# Every scan makes this server look up the domain on public WHOIS servers, so
# scanning is the expensive, abusable part of the API.
SCANS_PER_VISITOR_PER_MINUTE = 10
SCANS_PER_MINUTE_TOTAL = 60  # all visitors together: caps our load and WHOIS traffic

visitor_limiter = SlidingWindowLimiter(SCANS_PER_VISITOR_PER_MINUTE, 60)
total_limiter = SlidingWindowLimiter(SCANS_PER_MINUTE_TOTAL, 60)


def client_ip(request: Request) -> str:
    '''
    The visitor's IP: from the trusted proxy header if configured, else the connection.
    '''
    if settings.CLIENT_IP_HEADER:
        value = request.headers.get(settings.CLIENT_IP_HEADER)
        if value:
            return value
    return request.client.host if request.client else 'unknown'


def limit_scans(request: Request) -> None:
    '''
    FastAPI dependency: rejects the request with 429 when a limit is reached.
    '''
    checks = (
        (visitor_limiter, client_ip(request), 'You are scanning too quickly. Please wait a minute and try again.'),
        (total_limiter, 'all-visitors', 'The scanner is busy right now. Please try again in a minute.'),
    )
    for limiter, key, message in checks:
        retry_after = limiter.hit(key)
        if retry_after is not None:
            raise HTTPException(
                status_code=429,
                detail=message,
                headers={'Retry-After': str(math.ceil(retry_after))},
            )