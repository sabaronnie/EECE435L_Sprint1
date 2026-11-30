"""Entry point for the Users and Identity Management service."""

import os

# Set before the import, because the application reads its settings as it loads.
os.environ["SERVICE_NAME"] = "users"

from app import app  # noqa: E402,F401
