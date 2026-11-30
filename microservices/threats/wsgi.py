"""Entry point for the Threat Intelligence service."""

import os

# Set before the import, because the application reads its settings as it loads.
os.environ["SERVICE_NAME"] = "threats"

from app import app  # noqa: E402,F401
