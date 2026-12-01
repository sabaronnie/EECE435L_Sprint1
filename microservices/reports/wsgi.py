"""Entry point for the Security Reports service."""

import os

# Set before the import, because the application reads its settings as it loads.
os.environ["SERVICE_NAME"] = "reports"

from app import app  # noqa: E402,F401
