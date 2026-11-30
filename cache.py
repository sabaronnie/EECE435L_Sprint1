"""Read-through cache: Redis when configured, otherwise memory local to this process.

Every key contains its namespace's version token. Invalidation replaces the
token, so all older entries become unreachable at once and then expire. The
token is read before the database, so a slow reader racing with an update can
only store its old value under the old token.
"""

from collections import OrderedDict
from hashlib import sha256
import json
import threading
import time
import uuid

from flask import current_app, g
from redis.exceptions import RedisError

from redis_client import get_redis

MAX_LOCAL_ENTRIES = 512


class LocalStore:
    """The few Redis commands used here, with expiry and a size limit."""

    def __init__(self):
        self._entries = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            value, expires_at = self._entries.get(key, (None, None))
            if expires_at is not None and expires_at <= time.monotonic():
                del self._entries[key]
                return None
            return value

    def set(self, key, value, ex=None, nx=False):
        with self._lock:
            if nx and key in self._entries:
                return
            self._entries[key] = (value, time.monotonic() + ex if ex else None)
            self._entries.move_to_end(key)
            while len(self._entries) > MAX_LOCAL_ENTRIES:
                self._entries.popitem(last=False)


def _store():
    redis = get_redis()
    if redis is not None:
        return redis
    return current_app.extensions.setdefault("local_cache", LocalStore())


def _version(store, namespace):
    key = f"cache:{namespace}:version"
    version = store.get(key)
    if version is None:
        # A new random token is safe even if the old one was evicted.
        store.set(key, uuid.uuid4().hex, nx=True)
        version = store.get(key)
    return version


def cached(namespace, key, ttl, load):
    """Return the cached JSON value for key, or load and store it."""
    if ttl <= 0:
        g.cache_status = "BYPASS"
        return load()
    store = _store()
    digest = sha256(json.dumps(key, sort_keys=True).encode("utf-8")).hexdigest()
    try:
        entry = f"cache:{namespace}:{_version(store, namespace)}:{digest}"
        stored = store.get(entry)
    except RedisError:
        current_app.logger.warning("Cache unavailable; reading %s from the database", namespace)
        g.cache_status = "BYPASS"
        return load()
    if stored is not None:
        g.cache_status = "HIT"
        return json.loads(stored)
    value = load()
    g.cache_status = "MISS"
    try:
        store.set(entry, json.dumps(value), ex=ttl)
    except RedisError:
        current_app.logger.warning("Cache unavailable; %s result was not stored", namespace)
    return value


def invalidate(namespace):
    """Discard a namespace. Call this after the database change is committed."""
    try:
        _store().set(f"cache:{namespace}:version", uuid.uuid4().hex)
    except RedisError:
        # If Redis returns with its old data, entries stay stale only until their TTL expires.
        current_app.logger.warning("Cache unavailable; %s was not invalidated", namespace)
