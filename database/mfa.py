"""Second factors. Secrets are encrypted by the service layer before they reach this table."""

from database.connection import get_db, utc_now


def create_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS mfa_factors (
        user_id INTEGER PRIMARY KEY REFERENCES users(user_id) ON DELETE CASCADE,
        secret_encrypted TEXT NOT NULL,
        enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
        last_used_step INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        confirmed_at TEXT
    )""")


def get_factor(user_id):
    row = get_db().execute("SELECT * FROM mfa_factors WHERE user_id = ?", (user_id,)).fetchone()
    return dict(row) if row is not None else None


def get_enabled_factor(user_id):
    factor = get_factor(user_id)
    return factor if factor is not None and factor["enabled"] else None


def save_pending_factor(user_id, secret_encrypted):
    """Start enrollment, replacing an earlier one that was never confirmed."""
    get_db().execute(
        """INSERT INTO mfa_factors (user_id, secret_encrypted, created_at) VALUES (?, ?, ?)
           ON CONFLICT (user_id) DO UPDATE SET secret_encrypted = excluded.secret_encrypted,
               created_at = excluded.created_at, last_used_step = 0""",
        (user_id, secret_encrypted, utc_now()),
    )


def enable_factor(user_id):
    get_db().execute(
        "UPDATE mfa_factors SET enabled = 1, confirmed_at = ? WHERE user_id = ?", (utc_now(), user_id),
    )


def record_used_step(user_id, step):
    get_db().execute("UPDATE mfa_factors SET last_used_step = ? WHERE user_id = ?", (step, user_id))


def delete_factor(user_id):
    return get_db().execute("DELETE FROM mfa_factors WHERE user_id = ?", (user_id,)).rowcount
