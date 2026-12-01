"""Deployment behavior shared by all services: scoping, request IDs, health, and controlled faults."""

import sqlite3
import uuid

from flask import current_app, g, jsonify, request
from redis.exceptions import RedisError

from database import get_db
from errors import ApiError
from redis_client import get_redis
from service_registry import SERVICES, owns_path

HEALTH_PATHS = ("/health/live", "/health/ready")


def prepare_request():
    # The ID is generated here, never taken from the client, so it is safe to log.
    g.request_id = uuid.uuid4().hex
    service = current_app.config["SERVICE_NAME"]
    if request.path in HEALTH_PATHS:
        return
    if service and not owns_path(service, request.path):
        raise ApiError(f"This route is not provided by the {SERVICES[service][0]} service", 404)
    if current_app.config["ENABLE_FAULT_INJECTION"]:
        inject_fault(request.headers.get("X-Fault-Injection"))


def inject_fault(fault):
    """Demonstrate failures on request. Off by default and refused in production."""
    if fault == "error":
        # The text stands in for sensitive detail that must reach the log but never the client.
        raise RuntimeError("Injected failure: internal detail at /data/security.db")
    if fault == "unavailable":
        raise ApiError("The service is temporarily unavailable", 503, headers={"Retry-After": "5"})


def health_live():
    return jsonify(status="alive", service=current_app.config["SERVICE_NAME"] or "all")


def health_ready():
    checks = {"database": "ok"}
    ready = True
    try:
        # Querying a real table also detects a database file without a schema.
        get_db().execute("SELECT 1 FROM users LIMIT 1").fetchone()
    except (sqlite3.Error, OSError):
        current_app.logger.exception("Readiness check: database failed")
        checks["database"] = "unavailable"
        ready = False
    redis = get_redis()
    if redis is not None:
        # Caching and rate limiting work without Redis, so losing it does not make the service unready.
        try:
            redis.ping()
            checks["redis"] = "ok"
        except RedisError:
            checks["redis"] = "degraded"
    body = {
        "status": "ready" if ready else "not ready",
        "service": current_app.config["SERVICE_NAME"] or "all", "checks": checks,
    }
    return jsonify(body), 200 if ready else 503


def init_app(app):
    service = app.config["SERVICE_NAME"]
    if service and service not in SERVICES:
        raise RuntimeError(f"SERVICE_NAME must be one of: {', '.join(SERVICES)}")
    app.before_request(prepare_request)
    app.add_url_rule("/health/live", view_func=health_live)
    app.add_url_rule("/health/ready", view_func=health_ready)
