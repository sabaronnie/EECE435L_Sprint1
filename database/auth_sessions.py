from database.connection import get_db


def create_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS auth_sessions (
        session_id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        token_hash TEXT NOT NULL UNIQUE,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL
    )""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_user ON auth_sessions(user_id)")
    columns = {row[1] for row in conn.execute("PRAGMA table_info(auth_sessions)").fetchall()}
    if "mfa_verified_at" not in columns:
        conn.execute("ALTER TABLE auth_sessions ADD COLUMN mfa_verified_at TEXT")


def mark_mfa_verified(session_id, verified_at):
    get_db().execute(
        "UPDATE auth_sessions SET mfa_verified_at = ? WHERE session_id = ?", (verified_at, session_id),
    )


def clear_mfa_verification(user_id):
    get_db().execute("UPDATE auth_sessions SET mfa_verified_at = NULL WHERE user_id = ?", (user_id,))
