"""Optional Redis connection shared by the cache and the rate limiter."""

from flask import current_app
from redis import Redis
from redis.backoff import NoBackoff
from redis.retry import Retry


def get_redis():
    """Return a client when REDIS_URL is configured, otherwise None."""
    url = current_app.config["REDIS_URL"]
    if not url:
        return None
    clients = current_app.extensions.setdefault("redis_clients", {})
    if url not in clients:
        # Fail quickly without retries: callers fall back when Redis is down.
        clients[url] = Redis.from_url(
            url, decode_responses=True, socket_timeout=0.5, socket_connect_timeout=0.5,
            retry=Retry(NoBackoff(), 0),
        )
    return clients[url]
