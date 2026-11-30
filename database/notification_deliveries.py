"""Outbox of alerts to send through the external notification provider."""

from database.connection import fetch_dicts, get_db, utc_now


DELIVERY_SELECT = """SELECT d.*, n.title, n.notification_type, n.severity_level, u.username AS recipient
                     FROM notification_deliveries d
                     JOIN notifications n USING (notification_id)
                     JOIN users u ON n.user_id = u.user_id"""


def create_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS notification_deliveries (
        delivery_id INTEGER PRIMARY KEY,
        notification_id INTEGER NOT NULL UNIQUE
            REFERENCES notifications(notification_id) ON DELETE CASCADE,
        idempotency_key TEXT NOT NULL UNIQUE,
        status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Sending', 'Sent', 'Failed')),
        attempts INTEGER NOT NULL DEFAULT 0,
        next_attempt_at TEXT NOT NULL,
        last_error TEXT,
        provider_message_id TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )""")
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_deliveries_due
        ON notification_deliveries(status, next_attempt_at)""")


def queue_delivery(notification_id, idempotency_key):
    now = utc_now()
    get_db().execute(
        """INSERT INTO notification_deliveries
           (notification_id, idempotency_key, next_attempt_at, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?)""",
        (notification_id, idempotency_key, now, now, now),
    )


def get_delivery(delivery_id):
    row = get_db().execute(DELIVERY_SELECT + " WHERE d.delivery_id = ?", (delivery_id,)).fetchone()
    return dict(row) if row is not None else None


def get_deliveries(status=None):
    query, values = DELIVERY_SELECT, ()
    if status is not None:
        query, values = query + " WHERE d.status = ?", (status,)
    return fetch_dicts(get_db().execute(query + " ORDER BY d.delivery_id", values))


def next_due_id(now):
    # A delivery still "Sending" after its lease ended belongs to a worker that stopped.
    row = get_db().execute(
        """SELECT delivery_id FROM notification_deliveries
           WHERE status IN ('Pending', 'Sending') AND next_attempt_at <= ?
           ORDER BY next_attempt_at, delivery_id LIMIT 1""", (now,),
    ).fetchone()
    return row[0] if row is not None else None


def start_attempt(delivery_id, lease_until):
    get_db().execute(
        """UPDATE notification_deliveries SET status = 'Sending', attempts = attempts + 1,
           next_attempt_at = ?, updated_at = ? WHERE delivery_id = ?""",
        (lease_until, utc_now(), delivery_id),
    )


def finish_attempt(delivery, status, next_attempt_at, last_error=None, provider_message_id=None):
    """Record a result, unless another worker took the delivery over in the meantime."""
    get_db().execute(
        """UPDATE notification_deliveries SET status = ?, next_attempt_at = ?, last_error = ?,
           provider_message_id = ?, updated_at = ?
           WHERE delivery_id = ? AND status = 'Sending' AND attempts = ?""",
        (status, next_attempt_at, last_error, provider_message_id, utc_now(),
         delivery["delivery_id"], delivery["attempts"]),
    )


def reset_failed(delivery_id):
    now = utc_now()
    return get_db().execute(
        """UPDATE notification_deliveries SET status = 'Pending', attempts = 0, next_attempt_at = ?,
           updated_at = ? WHERE delivery_id = ? AND status = 'Failed'""",
        (now, now, delivery_id),
    ).rowcount
