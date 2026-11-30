"""Application errors and the single JSON format used for every error response."""

from http import HTTPStatus
import sqlite3

from flask import g, jsonify

# SQLite result codes meaning the database cannot serve requests right now, as
# opposed to a programming error such as a missing table.
UNAVAILABLE_CODES = (
    sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED, sqlite3.SQLITE_CANTOPEN,
    sqlite3.SQLITE_IOERR, sqlite3.SQLITE_FULL, sqlite3.SQLITE_READONLY,
)


class ApiError(Exception):
    def __init__(self, message, code=400, details=None, headers=None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.details = details
        self.headers = headers or {}


def database_unavailable(error):
    code = getattr(error, "sqlite_errorcode", None)
    # The low byte of an extended result code is its primary result code.
    return code is not None and code & 0xFF in UNAVAILABLE_CODES


def error_response(message, code, details=None, headers=None):
    body = {
        "status": "error", "code": code, "error": HTTPStatus(code).phrase,
        "message": message, "request_id": g.get("request_id"),
    }
    if details is not None:
        body["details"] = details
    response = jsonify(body)
    response.status_code = code
    response.headers.update(headers or {})
    return response
