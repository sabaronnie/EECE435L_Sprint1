"""Fixtures shared by every service's tests.

Each test gets its own temporary database. Settings from the developer's shell
are removed before the application is imported, so tests cannot reach the
demonstration database or any real Redis, feed, or notification provider.
"""

import os
from pathlib import Path
import tempfile

SETTINGS = ("APP_ENV", "SERVICE_NAME", "ENABLE_FAULT_INJECTION", "REDIS_URL", "CORS_ORIGINS")
SETTING_PREFIXES = ("DATABASE_", "ASSET_CACHE_", "RATE_LIMIT_", "MFA_", "THREAT_FEED_", "NOTIFICATION_", "WORKFLOW_")
for name in list(os.environ):
    if name in SETTINGS or name.startswith(SETTING_PREFIXES):
        del os.environ[name]
_import_directory = tempfile.TemporaryDirectory(prefix="sprint2-tests-", ignore_cleanup_errors=True)
# Importing the application creates its tables, so this must be set first.
os.environ["DATABASE_PATH"] = str(Path(_import_directory.name) / "import.db")

from datetime import datetime, timedelta, timezone  # noqa: E402
import secrets  # noqa: E402
import sqlite3  # noqa: E402
import threading  # noqa: E402

import pytest  # noqa: E402
from werkzeug.security import generate_password_hash  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from app import app as flask_app  # noqa: E402
from auth import ADMIN, ANALYST, AUDITOR, REGULAR, token_hash  # noqa: E402
from database import create_db_tables, get_db  # noqa: E402
from database.connection import utc_now  # noqa: E402
from database.users import UserRepository  # noqa: E402
import service_registry as urls  # noqa: E402

PASSWORD = "Valid-Pass-1!"
# One cheap hash iteration keeps the fixtures fast; registration tests still use the real settings.
FAST_HASH = generate_password_hash(PASSWORD, method="pbkdf2:sha256:1")


class Caller:
    """A test client that sends one user's token."""

    def __init__(self, client, user, token):
        self.client, self.user, self.token = client, user, token
        self.id = user["user_id"]

    def _send(self, method, path, **kwargs):
        headers = {"Authorization": f"Bearer {self.token}", **kwargs.pop("headers", {})}
        return getattr(self.client, method)(path, headers=headers, **kwargs)

    def get(self, path, **kwargs):
        return self._send("get", path, **kwargs)

    def post(self, path, **kwargs):
        return self._send("post", path, **kwargs)

    def put(self, path, **kwargs):
        return self._send("put", path, **kwargs)

    def delete(self, path, **kwargs):
        return self._send("delete", path, **kwargs)


@pytest.fixture
def app(tmp_path):
    original = dict(flask_app.config)
    flask_app.config.update(DATABASE=str(tmp_path / "test.db"), DATABASE_TIMEOUT_SECONDS=0.1)
    for extension in ("local_cache", "rate_counter", "redis_clients"):
        flask_app.extensions.pop(extension, None)
    with flask_app.app_context():
        create_db_tables()
    yield flask_app
    flask_app.config.clear()
    flask_app.config.update(original)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def ctx(app):
    """An application context for calling service functions directly."""
    with app.app_context():
        yield


@pytest.fixture
def run_sql(app):
    """Change the test database directly, for example to make a record look older."""
    def run(statement, values=()):
        with app.app_context(), get_db() as db:
            return [dict(row) for row in db.execute(statement, values).fetchall()]
    return run


@pytest.fixture
def make_caller(app, client):
    def make(role, username, status="Active"):
        token = secrets.token_urlsafe(16)
        expires = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(timespec="microseconds")
        with app.app_context(), get_db() as db:
            user = dict(UserRepository().insert({
                "full_name": f"Test {username}", "username": username,
                "email": f"{username}@example.com", "department": "Security", "role": role,
            }, FAST_HASH))
            db.execute("UPDATE users SET account_status = ? WHERE user_id = ?", (status, user["user_id"]))
            db.execute(
                "INSERT INTO auth_sessions (user_id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)",
                (user["user_id"], token_hash(token), utc_now(), expires),
            )
        return Caller(client, user, token)
    return make


@pytest.fixture
def admin(make_caller):
    return make_caller(ADMIN, "admin")


@pytest.fixture
def analyst(make_caller):
    return make_caller(ANALYST, "analyst")


@pytest.fixture
def auditor(make_caller):
    return make_caller(AUDITOR, "auditor")


@pytest.fixture
def regular(make_caller):
    return make_caller(REGULAR, "regular")


def create(caller, path, key, defaults, changes):
    response = caller.post(path, json={**defaults, **changes})
    assert response.status_code == 201, response.get_json()
    return response.get_json()[key]


@pytest.fixture
def make_asset(admin):
    def make(**changes):
        return create(admin, urls.ASSETS_URL, "asset", {
            "asset_name": "Payroll Server", "asset_type": "Server", "ip_address": "192.0.2.10",
            "department": "Finance", "owner_id": admin.id, "criticality_level": "High",
        }, changes)
    return make


@pytest.fixture
def make_incident(admin, make_asset):
    def make(**changes):
        changes.setdefault("asset_id", None)
        if changes["asset_id"] is None:
            changes["asset_id"] = make_asset()["asset_id"]
        return create(admin, urls.INCIDENTS_URL, "incident", {
            "title": "Suspicious login", "description": "Repeated failures", "category": "Malware",
            "severity": "Medium", "reporter_id": admin.id,
        }, changes)
    return make


@pytest.fixture
def make_vulnerability(admin, make_asset):
    def make(**changes):
        changes.setdefault("affected_asset_id", None)
        if changes["affected_asset_id"] is None:
            changes["affected_asset_id"] = make_asset()["asset_id"]
        return create(admin, urls.VULNERABILITIES_URL, "vulnerability", {
            "title": "Outdated library", "description": "Needs an update",
            "cve_identifier": "CVE-2024-1234", "cvss_score": 5.0, "severity": "Medium",
            "discovery_source": "Scanner",
        }, changes)
    return make


@pytest.fixture
def make_playbook(admin):
    def make(**changes):
        return create(admin, urls.PLAYBOOKS_URL, "playbook", {
            "playbook_name": "Malware response", "description": "Contain and clean",
            "incident_category": "Malware", "severity": "High",
        }, changes)
    return make


@pytest.fixture
def serve():
    """Run a mock provider on a real local port, so timeouts and refusals are genuine."""
    servers = []

    def start(application):
        server = make_server("127.0.0.1", 0, application, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        servers.append((server, thread))
        return f"http://127.0.0.1:{server.server_port}"

    yield start
    for server, thread in servers:
        server.shutdown()
        thread.join()
        server.server_close()


@pytest.fixture
def locked_database(app):
    """Hold an exclusive lock from another connection, as a stuck process would."""
    connection = sqlite3.connect(app.config["DATABASE"])
    connection.execute("BEGIN EXCLUSIVE")
    yield
    connection.rollback()
    connection.close()


@pytest.fixture
def assert_error():
    """Check the status code and the error body shared by every service."""
    def check(response, code, message=None):
        body = response.get_json()
        assert response.status_code == code, body
        assert body["status"] == "error" and body["code"] == code
        assert body["error"] and body["message"]
        assert body["request_id"] == response.headers["X-Request-ID"]
        if message is not None:
            assert message in body["message"]
        return body
    return check


@pytest.fixture
def check_failures(app, client, admin, run_sql, assert_error):
    """Cause real 401, 503, and 500 responses and check that they hide internal details."""
    def check(path, table):
        assert_error(client.get(path), 401, "Authentication is required")

        lock = sqlite3.connect(app.config["DATABASE"])
        lock.execute("BEGIN EXCLUSIVE")
        response = admin.get(path)
        lock.rollback()
        lock.close()
        assert_error(response, 503, "temporarily unavailable")
        assert response.headers["Retry-After"] == "5"
        assert "locked" not in response.get_data(as_text=True)
        # The service recovers as soon as the lock is released.
        assert admin.get(path).status_code == 200

        # A missing table is a server fault, not a temporary outage.
        run_sql(f"ALTER TABLE {table} RENAME TO hidden_table")
        response = admin.get(path)
        assert_error(response, 500, "An unexpected server error occurred")
        text = response.get_data(as_text=True).lower()
        assert not any(word in text for word in ("no such table", "traceback", "sqlite", "select"))
    return check
