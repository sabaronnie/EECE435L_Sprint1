"""Entry point for the Security Playbook and Response Automation service."""

import os

# Set before the import, because the application reads its settings as it loads.
os.environ["SERVICE_NAME"] = "playbooks"

from app import app  # noqa: E402,F401
