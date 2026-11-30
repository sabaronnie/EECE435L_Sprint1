"""Fixed-window rate limiting, counted in Redis when configured and otherwise in memory."""

from functools import wraps
import threading
import time

from flask import current_app, g, request
from redis.exceptions import RedisError

from errors import ApiError
from redis_client import get_redis


class LocalCounter:
    def __init__(self):
        self._counts = {}
        self._lock = threading.Lock()

    def increment(self, key, expires_at):
        with self._lock:
            now = time.time()
            if key not in self._counts:
                # Forget finished windows so the dictionary cannot grow forever.
                self._counts = {name: entry for name, entry in self._counts.items() if entry[1] > now}
            count = self._counts.get(key, (0, expires_at))[0] + 1
            self._counts[key] = (count, expires_at)
            return count


def _increment(key, seconds, expires_at):
    redis = get_redis()
    if redis is not None:
        try:
            with redis.pipeline(transaction=True) as pipeline:
                pipeline.incr(key)
                pipeline.expire(key, seconds)
                return pipeline.execute()[0]
        except RedisError:
            # Keep limiting per process rather than removing the protection.
            current_app.logger.warning("Redis unavailable; rate limiting with local counters")
    counter = current_app.extensions.setdefault("rate_counter", LocalCounter())
    return counter.increment(key, expires_at)


def _client():
    actor = getattr(g, "actor", None)
    if actor is not None:
        return f"user:{actor['user_id']}"
    # Forwarding headers are ignored because a client could forge them.
    return f"ip:{request.remote_addr}"


def check_limit(name):
    if not current_app.config["RATE_LIMIT_ENABLED"]:
        return
    limit, seconds = current_app.config["RATE_LIMITS"][name]
    now = time.time()
    window = int(now // seconds)
    expires_at = (window + 1) * seconds
    reset = max(1, int(expires_at - now + 0.999))
    count = _increment(f"rate:{name}:{_client()}:{window}", seconds, expires_at)
    g.rate_limit_headers = {
        "X-RateLimit-Limit": str(limit),
        "X-RateLimit-Remaining": str(max(0, limit - count)),
        "X-RateLimit-Reset": str(reset),
    }
    if count > limit:
        # Rejections are logged but not audited: a database write each time would help an attacker.
        current_app.logger.warning("Rate limit %s exceeded by %s", name, _client())
        raise ApiError("Too many requests; try again later", 429,
                       details={"limit": limit, "window_seconds": seconds, "retry_after_seconds": reset},
                       headers={"Retry-After": str(reset)})


def rate_limited(name):
    """Limit by user when placed below a role wrapper, otherwise by client address."""
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            check_limit(name)
            return view(*args, **kwargs)
        return wrapped
    return decorator
