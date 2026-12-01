"""Mock chat provider that receives critical alerts, for local demonstrations and tests only.

GET /v1/messages shows what was delivered. PUT /control with {"mode": "..."}
changes how the provider behaves.
"""

import hmac
import os
import time
import uuid

from flask import Flask, jsonify, request

MODES = ("ok", "error", "timeout")


def create_app(token=None):
    token = token or os.environ["NOTIFICATION_PROVIDER_TOKEN"]
    app = Flask(__name__)
    app.config.update(MODE="ok", DELAY_SECONDS=15)
    messages = {}
    app.extensions["messages"] = messages

    @app.before_request
    def check_token():
        supplied = request.headers.get("Authorization", "")
        if request.path != "/health" and not hmac.compare_digest(supplied.encode(), f"Bearer {token}".encode()):
            return jsonify(error="invalid token"), 401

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

    @app.get("/v1/messages")
    def list_messages():
        return jsonify(messages=list(messages.values()))

    @app.post("/v1/messages")
    def receive():
        if app.config["MODE"] == "error":
            return jsonify(error="provider outage"), 500
        if app.config["MODE"] == "timeout":
            time.sleep(app.config["DELAY_SECONDS"])
        key = request.headers.get("Idempotency-Key")
        if not key:
            return jsonify(error="Idempotency-Key is required"), 400
        # Repeating a request returns the original message instead of sending it twice.
        repeated = key in messages
        if not repeated:
            messages[key] = {"message_id": f"msg-{uuid.uuid4().hex[:12]}", **request.get_json()}
        return jsonify(message_id=messages[key]["message_id"], repeated=repeated), 200 if repeated else 201

    return app
