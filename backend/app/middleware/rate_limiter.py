import time
from collections import defaultdict
from typing import Dict, List, Tuple
from fastapi import Request, Response, HTTPException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

class InMemoryRateLimiter:
    """
    Sliding-window in-memory rate limiter with per-endpoint and per-IP tracking.
    Protects sensitive authentication and API endpoints against denial-of-service
    and automated brute-force attacks.
    """

    def __init__(self):
        # Format: { (client_ip, endpoint_prefix): [timestamp1, timestamp2, ...] }
        self.request_history: Dict[Tuple[str, str], List[float]] = defaultdict(list)
        
        # Rule definitions: (path_prefix, max_requests, window_seconds)
        self.rules = [
            ("/api/auth/login", 10, 60),            # 10 login attempts per min per IP
            ("/api/honeypots/collector", 300, 60),  # 300 log batches per min
            ("/api/events", 150, 60),               # 150 event requests per min
        ]

    def is_rate_limited(self, ip: str, path: str) -> Tuple[bool, int]:
        now = time.time()
        for prefix, max_reqs, window in self.rules:
            if path.startswith(prefix):
                key = (ip, prefix)
                timestamps = self.request_history[key]
                # Prune old timestamps
                valid_timestamps = [t for t in timestamps if now - t < window]
                self.request_history[key] = valid_timestamps

                if len(valid_timestamps) >= max_reqs:
                    retry_after = int(window - (now - valid_timestamps[0]))
                    return True, max(1, retry_after)
                
                valid_timestamps.append(now)
                return False, 0

        return False, 0

    def reset(self):
        self.request_history.clear()

limiter = InMemoryRateLimiter()

TRUSTED_PROXIES = {"127.0.0.1", "::1", "localhost"}

def get_client_ip(request: Request) -> str:
    """
    Extracts the client IP address securely.
    Only inspects X-Forwarded-For if the direct request origin is a trusted local reverse proxy.
    """
    direct_ip = request.client.host if request.client else "127.0.0.1"
    if direct_ip in TRUSTED_PROXIES:
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            client_ip = xff.split(",")[0].strip()
            if client_ip:
                return client_ip
    return direct_ip

class RateLimitMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        client_ip = get_client_ip(request)
        path = request.url.path

        is_limited, retry_after = limiter.is_rate_limited(client_ip, path)
        if is_limited:
            return JSONResponse(
                status_code=429,
                content={
                    "detail": "Rate limit exceeded. Too many requests.",
                    "retry_after_seconds": retry_after
                },
                headers={"Retry-After": str(retry_after)}
            )

        return await call_next(request)
