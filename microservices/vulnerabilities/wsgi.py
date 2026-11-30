"""Entry point for the Vulnerability Management service."""

import os

# Set before the import, because the application reads its settings as it loads.
os.environ["SERVICE_NAME"] = "vulnerabilities"

from app import app  # noqa: E402,F401
