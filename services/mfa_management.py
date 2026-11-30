"""Time-based one-time passwords (RFC 6238) as a second factor for administrators."""

import hmac
import time

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from flask import current_app
import pyotp
from werkzeug.security import check_password_hash

from database import get_db
from database import mfa
from database.auth_sessions import clear_mfa_verification, mark_mfa_verified
from database.connection import utc_now
from database.logs import record_activity
from database.users import UserRepository
from errors import ApiError
import validation

ISSUER = "Security Incident Management"
STEP_SECONDS = 30


def secret_cipher():
    """Encrypt with the first configured key and decrypt with any of them, so keys can be rotated."""
    keys = [key.strip() for key in current_app.config["MFA_ENCRYPTION_KEYS"].split(",") if key.strip()]
    try:
        if not keys:
            raise ValueError("no keys configured")
        return MultiFernet([Fernet(key) for key in keys])
    except ValueError:
        # The key itself must not appear in the log.
        current_app.logger.error("MFA_ENCRYPTION_KEYS is missing or invalid")
        raise ApiError("Multi-factor authentication is not available", 503) from None


def use_code(factor, code):
    """Accept a code once, allowing one time step of clock difference either way."""
    try:
        secret = secret_cipher().decrypt(factor["secret_encrypted"].encode("ascii")).decode("ascii")
    except InvalidToken:
        current_app.logger.error("No configured key can decrypt the MFA secret of user %s", factor["user_id"])
        raise ApiError("Multi-factor authentication is not available", 503) from None
    totp = pyotp.TOTP(secret)
    current = int(time.time()) // STEP_SECONDS
    for step in (current - 1, current, current + 1):
        if step > factor["last_used_step"] and hmac.compare_digest(totp.generate_otp(step), code):
            mfa.record_used_step(factor["user_id"], step)
            return
    raise ApiError("Invalid or already used MFA code", 401)


def status(actor):
    factor = mfa.get_factor(actor["user_id"])
    if factor is None:
        return {"state": "Not enrolled", "confirmed_at": None}
    return {"state": "Enabled" if factor["enabled"] else "Awaiting confirmation",
            "confirmed_at": factor["confirmed_at"]}


def enroll(data, actor):
    """Ask for the password again, so a stolen token cannot attach an attacker's device."""
    supplied = validation.current_password(data)
    if not check_password_hash(actor["password_hash"], supplied):
        raise ApiError("Invalid password", 401)
    cipher = secret_cipher()
    secret = pyotp.random_base32()
    get_db().execute("BEGIN IMMEDIATE")
    if mfa.get_enabled_factor(actor["user_id"]):
        raise ApiError("Multi-factor authentication is already enabled", 409)
    mfa.save_pending_factor(actor["user_id"], cipher.encrypt(secret.encode("ascii")).decode("ascii"))
    record_activity(actor, "MFA_ENROLLMENT_STARTED", "Started MFA enrollment")
    return {
        "secret": secret,
        "otpauth_uri": pyotp.TOTP(secret).provisioning_uri(name=actor["username"], issuer_name=ISSUER),
    }


def confirm(data, actor, session_id):
    code = validation.mfa_code(data)
    get_db().execute("BEGIN IMMEDIATE")
    factor = mfa.get_factor(actor["user_id"])
    if factor is None:
        raise ApiError("Start MFA enrollment first", 409)
    if factor["enabled"]:
        raise ApiError("Multi-factor authentication is already enabled", 409)
    use_code(factor, code)
    mfa.enable_factor(actor["user_id"])
    mark_mfa_verified(session_id, utc_now())
    record_activity(actor, "MFA_ENABLED", "Enabled MFA")


def verify(data, actor, session_id):
    """Allow sensitive actions from this session for a short time."""
    code = validation.mfa_code(data)
    get_db().execute("BEGIN IMMEDIATE")
    factor = mfa.get_enabled_factor(actor["user_id"])
    if factor is None:
        raise ApiError("Multi-factor authentication is not enabled", 409)
    use_code(factor, code)
    mark_mfa_verified(session_id, utc_now())
    record_activity(actor, "MFA_VERIFIED", "Completed MFA verification")
    return current_app.config["MFA_STEP_UP_SECONDS"]


def disable(data, actor):
    code = validation.mfa_code(data)
    get_db().execute("BEGIN IMMEDIATE")
    factor = mfa.get_enabled_factor(actor["user_id"])
    if factor is None:
        raise ApiError("Multi-factor authentication is not enabled", 409)
    use_code(factor, code)
    mfa.delete_factor(actor["user_id"])
    clear_mfa_verification(actor["user_id"])
    record_activity(actor, "MFA_DISABLED", "Disabled MFA", "Warning")


def reset(username):
    """Remove a lost device. Used by the trusted local command, never by a public route."""
    user = UserRepository().by_username(username)
    if user is None:
        raise ApiError("User not found", 404)
    if not mfa.delete_factor(user["user_id"]):
        raise ApiError("This user has not enrolled in MFA")
    clear_mfa_verification(user["user_id"])
    record_activity(user, "MFA_RESET", "MFA was reset by a local operator", "Warning")
