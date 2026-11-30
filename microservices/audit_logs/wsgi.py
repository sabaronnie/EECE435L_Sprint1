"""Entry point for the Security Audit Logging service."""

import os

# Set before the import, because the application reads its settings as it loads.
os.environ["SERVICE_NAME"] = "audit_logs"

from app import app  # noqa: E402,F401
