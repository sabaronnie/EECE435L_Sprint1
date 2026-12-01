"""SQLite connections shared by the table modules."""

from datetime import datetime, timezone
from pathlib import Path
import sqlite3

from flask import current_app, g


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def get_db():
    if "db" not in g:
        path = Path(current_app.config["DATABASE"])
        path.parent.mkdir(parents=True, exist_ok=True)
        g.db = sqlite3.connect(path, timeout=current_app.config["DATABASE_TIMEOUT_SECONDS"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def rollback_db():
    """Undo an open transaction without opening a new connection.

    Error handlers use this, so it must work while the database is unavailable.
    """
    db = g.get("db")
    if db is not None:
        try:
            db.rollback()
        except sqlite3.Error:
            current_app.logger.exception("Rollback failed")


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def fetch_dicts(cursor):
    """Build dictionaries while reading the cursor.

    dict(sqlite3.Row) looks every column up by name, and fetchall() keeps a
    second copy of the result, so reading tuples directly is cheaper.
    """
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, row)) for row in cursor]


def prefix_range(prefix):
    """Bounds for "starts with prefix" that can use an index, unlike substr() or instr()."""
    return prefix, prefix + "\U0010ffff"
