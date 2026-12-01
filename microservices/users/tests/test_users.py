"""Users and Identity Management: accounts, sessions, MFA, rate limiting, and status codes."""

import time

from cryptography.fernet import Fernet
import pyotp
import pytest

from auth import ADMIN, ANALYST, REGULAR
from config import load_settings, rate_limit as parse_rate_limit
from conftest import PASSWORD
from database.users import PUBLIC_FIELDS
from errors import ApiError
import rate_limit
from service_registry import ASSETS_URL, USERS_URL
from services import mfa_management, users_management
import validation


def registration(**changes):
    return {
        "full_name": "Sample User", "username": "sample", "email": "sample@example.com",
        "password": PASSWORD, "department": "IT", "role": REGULAR, **changes,
    }


# Validation

@pytest.mark.parametrize("password", [
    "Short1!", "alllower-1", "ALLUPPER-1", "NoDigits-here", "NoSymbol123", 12345678,
])
def test_weak_passwords_are_rejected(password):
    with pytest.raises(ApiError) as error:
        validation.password({"password": password})
    assert error.value.code == 400


@pytest.mark.parametrize("length, valid", [(7, False), (8, True), (128, True), (129, False)])
def test_password_length_boundaries(length, valid):
    value = "Aa1!" + "x" * (length - 4)
    if valid:
        assert validation.password({"password": value}) == value
    else:
        with pytest.raises(ApiError, match="8 to 128"):
            validation.password({"password": value})


@pytest.mark.parametrize("email", [
    "missing-at", "a@b", ".dot@example.com", "a..b@example.com", "a@-bad.com",
])
def test_invalid_emails_are_rejected(email):
    with pytest.raises(ApiError, match="Email format is invalid"):
        validation.email({"email": email})


# Accounts and sessions

def test_public_registration_hides_the_password_hash(client):
    response = client.post(f"{USERS_URL}/register", json=registration())
    assert response.status_code == 201
    assert response.get_json()["user"]["role"] == REGULAR
    assert "password" not in response.get_data(as_text=True)


def test_privileged_registration_requires_an_administrator(client, admin, regular, assert_error):
    data = registration(role=ANALYST)
    assert_error(client.post(f"{USERS_URL}/register", json=data), 401)
    assert_error(regular.post(f"{USERS_URL}/register", json=data), 403)
    assert admin.post(f"{USERS_URL}/register", json=data).status_code == 201


def test_duplicate_username_is_a_conflict(client, assert_error):
    assert client.post(f"{USERS_URL}/register", json=registration()).status_code == 201
    response = client.post(f"{USERS_URL}/register", json=registration(email="other@example.com"))
    assert_error(response, 409, "already exists")


def test_login_and_logout(client, regular, assert_error):
    response = client.post(f"{USERS_URL}/login", json={"identifier": "regular", "password": PASSWORD})
    assert response.status_code == 200
    headers = {"Authorization": f"Bearer {response.get_json()['token']}"}
    assert client.get(f"{USERS_URL}/regular", headers=headers).status_code == 200
    assert client.post(f"{USERS_URL}/logout", headers=headers).status_code == 200
    assert_error(client.get(f"{USERS_URL}/regular", headers=headers), 401)


def test_login_failures_do_not_reveal_whether_an_account_exists(client, regular):
    wrong = client.post(f"{USERS_URL}/login", json={"identifier": "regular", "password": "wrong"})
    unknown = client.post(f"{USERS_URL}/login", json={"identifier": "nobody", "password": "wrong"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.get_json()["message"] == unknown.get_json()["message"]


def test_inactive_accounts_and_expired_sessions_are_refused(admin, make_caller, run_sql, assert_error):
    assert_error(make_caller(REGULAR, "inactive", "Suspended").get(f"{USERS_URL}/inactive"), 401)
    run_sql("UPDATE auth_sessions SET expires_at = '2000-01-01' WHERE user_id = ?", (admin.id,))
    assert_error(admin.get(USERS_URL), 401, "Invalid or expired")


def test_list_contains_only_public_fields(admin, regular):
    users = admin.get(USERS_URL).get_json()["users"]
    assert [user["username"] for user in users] == ["admin", "regular"]
    assert set(users[0]) == set(PUBLIC_FIELDS)
    # The optimized list and the single-user lookup must describe a user identically.
    assert users[1] == admin.get(f"{USERS_URL}/regular").get_json()["user"]


def test_last_administrator_is_protected(ctx, admin):
    with pytest.raises(ApiError, match="last active administrator") as error:
        users_management.delete_user(admin.id, admin.user)
    assert error.value.code == 409


def test_missing_user_raises_not_found(ctx):
    with pytest.raises(ApiError) as error:
        users_management.get_user("nobody")
    assert error.value.code == 404


# Multi-factor authentication

class Clock:
    """A clock the test controls, so codes never change halfway through a test."""

    def __init__(self):
        self.now = int(time.time())

    def time(self):
        return self.now

    def next_code(self, totp):
        self.now += mfa_management.STEP_SECONDS
        return totp.at(self.now)


@pytest.fixture
def clock(app, monkeypatch):
    app.config.update(MFA_ENCRYPTION_KEYS=Fernet.generate_key().decode(),
                      RATE_LIMITS={**app.config["RATE_LIMITS"], "mfa": (100, 60)})
    fake = Clock()
    monkeypatch.setattr(mfa_management, "time", fake)
    return fake


def enroll(caller, clock):
    response = caller.post(f"{USERS_URL}/mfa/enroll", json={"password": PASSWORD})
    assert response.status_code == 201, response.get_json()
    totp = pyotp.TOTP(response.get_json()["enrollment"]["secret"])
    response = caller.post(f"{USERS_URL}/mfa/confirm", json={"code": clock.next_code(totp)})
    assert response.status_code == 200, response.get_json()
    return totp


def test_mfa_secret_is_encrypted_at_rest(admin, clock, run_sql):
    secret = enroll(admin, clock).secret
    stored = run_sql("SELECT secret_encrypted FROM mfa_factors")[0]["secret_encrypted"]
    assert secret not in stored
    assert admin.get(f"{USERS_URL}/mfa").get_json()["mfa"]["state"] == "Enabled"


def test_mfa_enrollment_checks_the_password_and_role(admin, regular, clock, assert_error):
    assert_error(admin.post(f"{USERS_URL}/mfa/enroll", json={"password": "wrong"}), 401, "Invalid password")
    assert_error(regular.post(f"{USERS_URL}/mfa/enroll", json={"password": PASSWORD}), 403)


def test_sensitive_actions_need_a_recent_verification(admin, regular, clock, run_sql, assert_error):
    totp = enroll(admin, clock)
    path, data = f"{USERS_URL}/{regular.id}/role", {"role": ANALYST}
    assert admin.put(path, json={"role": REGULAR}).status_code == 200  # Confirming also verifies.
    run_sql("UPDATE auth_sessions SET mfa_verified_at = '2000-01-01T00:00:00'")
    assert_error(admin.put(path, json=data), 403, "recent multi-factor verification")
    assert_error(admin.put(f"{USERS_URL}/{regular.id}/status", json={"account_status": "Inactive"}), 403)
    assert_error(admin.delete(f"{USERS_URL}/{regular.id}"), 403)
    assert_error(admin.post(f"{USERS_URL}/register", json=registration(role=ADMIN)), 403)

    response = admin.post(f"{USERS_URL}/mfa/verify", json={"code": clock.next_code(totp)})
    assert response.get_json()["valid_for_seconds"] == 300
    assert admin.put(path, json=data).status_code == 200


def test_mfa_codes_are_checked_and_work_only_once(admin, clock, assert_error):
    totp = enroll(admin, clock)
    path = f"{USERS_URL}/mfa/verify"
    assert_error(admin.post(path, json={"code": totp.at(clock.now)}), 401, "already used")
    valid = clock.next_code(totp)
    nearby = {totp.at(clock.now + offset) for offset in (-30, 0, 30)}
    wrong = next(code for code in (f"{number:06d}" for number in range(10)) if code not in nearby)
    assert_error(admin.post(path, json={"code": wrong}), 401)
    for malformed in (123456, "12345", "abcdef", "１２３４５６"):
        assert_error(admin.post(path, json={"code": malformed}), 400)
    assert admin.post(path, json={"code": valid}).status_code == 200


def test_mfa_encryption_key_can_be_rotated(app, admin, clock, assert_error):
    totp = enroll(admin, clock)
    old_key, new_key = app.config["MFA_ENCRYPTION_KEYS"], Fernet.generate_key().decode()
    path, code = f"{USERS_URL}/mfa/verify", {"code": clock.next_code(totp)}
    app.config["MFA_ENCRYPTION_KEYS"] = new_key
    response = admin.post(path, json=code)
    assert_error(response, 503, "not available")
    assert new_key not in response.get_data(as_text=True)
    app.config["MFA_ENCRYPTION_KEYS"] = f"{new_key},{old_key}"
    assert admin.post(path, json=code).status_code == 200


def test_mfa_can_be_disabled_and_reset(app, admin, clock, assert_error):
    totp = enroll(admin, clock)
    assert_error(admin.post(f"{USERS_URL}/mfa/enroll", json={"password": PASSWORD}), 409)
    response = admin.post(f"{USERS_URL}/mfa/disable", json={"code": clock.next_code(totp)})
    assert response.status_code == 200
    enroll(admin, clock)
    result = app.test_cli_runner().invoke(args=["reset-mfa", "--username", "admin"])
    assert result.exit_code == 0, result.output
    assert admin.get(f"{USERS_URL}/mfa").get_json()["mfa"]["state"] == "Not enrolled"


def test_enforcement_requires_enrollment(app, admin, regular, assert_error):
    app.config["MFA_ENFORCED"] = True
    assert_error(admin.delete(f"{USERS_URL}/{regular.id}"), 403, "Enroll")
    app.config["MFA_ENFORCED"] = False
    assert admin.delete(f"{USERS_URL}/{regular.id}").status_code == 200


@pytest.mark.parametrize("keys", ["", "not-a-valid-key"])
def test_mfa_without_a_usable_key_is_unavailable(app, admin, assert_error, keys):
    app.config["MFA_ENCRYPTION_KEYS"] = keys
    assert_error(admin.post(f"{USERS_URL}/mfa/enroll", json={"password": PASSWORD}), 503)


# Rate limiting

def test_login_rate_limit_is_configurable(app, client, monkeypatch, assert_error):
    clock = Clock()
    clock.now = 1200.0
    monkeypatch.setattr(rate_limit, "time", clock)
    app.config["RATE_LIMITS"] = {**app.config["RATE_LIMITS"], "login": (2, 60)}
    data = {"identifier": "nobody", "password": "wrong"}
    for remaining in ("1", "0"):
        response = client.post(f"{USERS_URL}/login", json=data)
        assert response.status_code == 401
        assert response.headers["X-RateLimit-Remaining"] == remaining
    # A forged address must not give an attacker a new allowance.
    response = client.post(f"{USERS_URL}/login", json=data, headers={"X-Forwarded-For": "203.0.113.5"})
    assert_error(response, 429, "Too many requests")
    assert response.headers["Retry-After"] == "60"
    clock.now += 60
    assert client.post(f"{USERS_URL}/login", json=data).status_code == 401


def test_rate_limit_falls_back_when_redis_is_down(app, client, assert_error):
    app.config.update(REDIS_URL="redis://127.0.0.1:1/0",
                      RATE_LIMITS={**app.config["RATE_LIMITS"], "login": (1, 86400)})
    data = {"identifier": "nobody", "password": "wrong"}
    assert_error(client.post(f"{USERS_URL}/login", json=data), 401)
    assert_error(client.post(f"{USERS_URL}/login", json=data), 429)


@pytest.mark.parametrize("value", ["", "5", "5/0", "0/60", "five/60", "1/2/3"])
def test_invalid_rate_limit_settings_are_rejected(value):
    with pytest.raises(RuntimeError):
        parse_rate_limit(value)


# Configuration, service scope, health, and status codes

def test_tests_do_not_use_the_demonstration_database(app, tmp_path):
    assert app.config["DATABASE"].startswith(str(tmp_path))


def test_fault_injection_is_refused_in_production(monkeypatch):
    monkeypatch.setenv("ENABLE_FAULT_INJECTION", "true")
    assert load_settings()["ENABLE_FAULT_INJECTION"] is True
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(RuntimeError, match="production"):
        load_settings()


@pytest.mark.parametrize("name, value", [
    ("MFA_ENFORCED", "maybe"), ("ASSET_CACHE_TTL_SECONDS", "soon"), ("NOTIFICATION_MAX_ATTEMPTS", "0"),
])
def test_invalid_settings_stop_startup(monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(RuntimeError, match=name):
        load_settings()


def test_fault_injection_is_off_by_default_and_hides_details(app, admin, caplog, assert_error):
    headers = {"X-Fault-Injection": "error"}
    assert admin.get(USERS_URL, headers=headers).status_code == 200
    app.config["ENABLE_FAULT_INJECTION"] = True
    response = admin.get(USERS_URL, headers=headers)
    body = assert_error(response, 500)
    assert "security.db" not in response.get_data(as_text=True)
    # The log has the full cause, found through the request ID the client received.
    assert "security.db" in caplog.text and body["request_id"] in caplog.text
    assert_error(admin.get(USERS_URL, headers={"X-Fault-Injection": "unavailable"}), 503)


def test_service_scope_hides_other_services(app, admin, assert_error):
    app.config["SERVICE_NAME"] = "users"
    assert admin.get(USERS_URL).status_code == 200
    assert_error(admin.get(ASSETS_URL), 404, "not provided by")
    assert_error(admin.get(USERS_URL + "-other"), 404)


def test_losing_redis_does_not_make_the_service_unready(app, client):
    app.config["REDIS_URL"] = "redis://127.0.0.1:1/0"
    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.get_json()["checks"] == {"database": "ok", "redis": "degraded"}


def test_readiness_fails_while_the_database_is_locked(client, locked_database):
    assert client.get("/health/live").status_code == 200
    ready = client.get("/health/ready")
    assert ready.status_code == 503
    assert ready.get_json()["checks"]["database"] == "unavailable"


def test_refused_request_keeps_its_status_when_it_cannot_be_audited(client, locked_database, assert_error):
    assert_error(client.get(USERS_URL), 401)


def test_unreachable_database_returns_503(app, admin, tmp_path, assert_error):
    app.config["DATABASE"] = str(tmp_path)  # A directory cannot be opened as a database.
    assert_error(admin.get(USERS_URL), 503, "temporarily unavailable")


def test_error_status_codes(admin, regular, client, check_failures, assert_error):
    assert_error(client.post(f"{USERS_URL}/login", data="{bad", content_type="application/json"), 400)
    assert_error(client.post(f"{USERS_URL}/login", json={}), 400, "Missing required fields")
    assert_error(regular.get(USERS_URL), 403)
    assert_error(admin.get(f"{USERS_URL}/nobody"), 404, "User not found")
    check_failures(USERS_URL, "departments")
