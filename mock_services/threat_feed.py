"""Mock external threat-intelligence feed, for local demonstrations and tests only.

Addresses and domains are reserved for documentation and cannot belong to anyone.
PUT /control with {"mode": "..."} changes how the feed behaves.
"""

import hmac
import os
import time

from flask import Flask, jsonify, redirect, request

MODES = ("ok", "error", "timeout", "malformed", "oversized", "redirect")

INDICATORS = [
    {"id": "feed-001", "type": "ipv4", "value": "203.0.113.66", "confidence": 95,
     "description": "Command-and-control server"},
    {"id": "feed-002", "type": "hostname", "value": "Login-Update.EXAMPLE.com.", "confidence": 75,
     "description": "Phishing page"},
    {"id": "feed-003", "type": "sha256", "value": "A" * 64, "confidence": 50,
     "description": "Suspicious installer"},
    {"id": "feed-004", "type": "ipv6", "value": "2001:0db8:0000::0bad", "confidence": 20,
     "description": "Scanning activity"},
    # The remaining entries are deliberately invalid and must be rejected.
    {"id": "feed-005", "type": "ipv4", "value": "999.999.1.1", "confidence": 90, "description": "Bad address"},
    {"id": "feed-006", "type": "registry-key", "value": "HKLM\\Run", "confidence": 60,
     "description": "Unsupported type"},
    {"id": "feed-007", "type": "domain", "value": "<script>alert(1)</script>", "confidence": 80,
     "description": "Unsafe value"},
    {"id": "feed-008", "type": "domain", "value": "valid.example.net", "confidence": 250,
     "description": "Impossible confidence"},
]


def create_app(api_key=None):
    api_key = api_key or os.environ["THREAT_FEED_API_KEY"]
    app = Flask(__name__)
    app.config.update(MODE="ok", DELAY_SECONDS=15)

    @app.before_request
    def check_key():
        supplied = request.headers.get("X-API-Key", "")
        if request.path != "/health" and not hmac.compare_digest(supplied.encode(), api_key.encode()):
            return jsonify(error="invalid API key"), 401

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    @app.put("/control")
    def control():
        data = request.get_json(silent=True)
        mode = data.get("mode") if isinstance(data, dict) else None
        if mode not in MODES:
            return jsonify(error="unknown mode", modes=MODES), 400
        app.config["MODE"] = mode
        return jsonify(mode=mode)

    @app.get("/v1/indicators")
    def indicators():
        mode = app.config["MODE"]
        if mode == "error":
            return jsonify(error="internal feed error"), 500
        if mode == "timeout":
            time.sleep(app.config["DELAY_SECONDS"])
        if mode == "malformed":
            return "this is not JSON", 200
        if mode == "oversized":
            return "x" * (2 * 1024 * 1024), 200
        if mode == "redirect":
            return redirect("/health")
        return jsonify(indicators=INDICATORS)

    return app
