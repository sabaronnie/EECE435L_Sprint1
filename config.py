"""Environment-based settings. Secrets are only ever read from the environment."""

import os
from pathlib import Path

TRUE_VALUES = ("1", "true", "yes", "on")
FALSE_VALUES = ("", "0", "false", "no", "off")


def _text(name, default=""):
    return os.environ.get(name, default).strip()


def _flag(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    value = value.strip().lower()
    if value not in TRUE_VALUES + FALSE_VALUES:
        raise RuntimeError(f"{name} must be true or false")
    return value in TRUE_VALUES


def _number(name, default, minimum, kind=int):
    raw = _text(name)
    if not raw:
        return default
    try:
        value = kind(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be a number") from None
    if not minimum <= value < float("inf"):
        raise RuntimeError(f"{name} must be at least {minimum}")
    return value


def rate_limit(value, name="rate limit"):
    """Parse "<requests>/<seconds>", for example "5/60"."""
    try:
        requests, seconds = (int(part) for part in value.split("/"))
    except ValueError:
        raise RuntimeError(f"{name} must use the format <requests>/<seconds>") from None
    if requests < 1 or seconds < 1:
        raise RuntimeError(f"{name} values must be positive")
    return requests, seconds


def load_settings():
    environment = _text("APP_ENV", "development").lower()
    fault_injection = _flag("ENABLE_FAULT_INJECTION")
    if fault_injection and environment == "production":
        raise RuntimeError("ENABLE_FAULT_INJECTION cannot be used when APP_ENV is production")
    return {
        "APP_ENV": environment,
        "SERVICE_NAME": _text("SERVICE_NAME").lower(),
        "ENABLE_FAULT_INJECTION": fault_injection,
        "DATABASE": _text("DATABASE_PATH") or str(Path(__file__).parent / "instance" / "database.db"),
        "DATABASE_TIMEOUT_SECONDS": _number("DATABASE_TIMEOUT_SECONDS", 10.0, 0, float),
        "REDIS_URL": _text("REDIS_URL"),
        # Asset caching
        "ASSET_CACHE_TTL_SECONDS": _number("ASSET_CACHE_TTL_SECONDS", 60, 0),
        # Rate limiting
        "RATE_LIMIT_ENABLED": _flag("RATE_LIMIT_ENABLED", True),
        "RATE_LIMITS": {
            name: rate_limit(_text(f"RATE_LIMIT_{name.upper()}") or default, f"RATE_LIMIT_{name.upper()}")
            for name, default in (("login", "20/60"), ("mfa", "5/60"), ("incident_create", "30/60"))
        },
        # Multi-factor authentication
        "MFA_ENCRYPTION_KEYS": _text("MFA_ENCRYPTION_KEYS"),
        "MFA_ENFORCED": _flag("MFA_ENFORCED"),
        "MFA_STEP_UP_SECONDS": _number("MFA_STEP_UP_SECONDS", 300, 1),
        # External threat-intelligence feed
        "THREAT_FEED_URL": _text("THREAT_FEED_URL"),
        "THREAT_FEED_API_KEY": _text("THREAT_FEED_API_KEY"),
        "THREAT_FEED_NAME": _text("THREAT_FEED_NAME") or "External feed",
        "THREAT_FEED_TIMEOUT_SECONDS": _number("THREAT_FEED_TIMEOUT_SECONDS", 3.0, 0.1, float),
        # Third-party notification provider
        "NOTIFICATION_PROVIDER_ENABLED": _flag("NOTIFICATION_PROVIDER_ENABLED"),
        "NOTIFICATION_PROVIDER_URL": _text("NOTIFICATION_PROVIDER_URL"),
        "NOTIFICATION_PROVIDER_TOKEN": _text("NOTIFICATION_PROVIDER_TOKEN"),
        "NOTIFICATION_PROVIDER_TIMEOUT_SECONDS": _number(
            "NOTIFICATION_PROVIDER_TIMEOUT_SECONDS", 3.0, 0.1, float),
        "NOTIFICATION_MAX_ATTEMPTS": _number("NOTIFICATION_MAX_ATTEMPTS", 4, 1),
        "NOTIFICATION_RETRY_SECONDS": _number("NOTIFICATION_RETRY_SECONDS", 30, 0),
        # Incomplete-workflow alerts
        "WORKFLOW_ACTION_THRESHOLD_MINUTES": _number("WORKFLOW_ACTION_THRESHOLD_MINUTES", 24 * 60, 0),
        "WORKFLOW_ALERT_THRESHOLD_MINUTES": _number("WORKFLOW_ALERT_THRESHOLD_MINUTES", 60, 0),
    }
