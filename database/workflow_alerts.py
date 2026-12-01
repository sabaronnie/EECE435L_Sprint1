"""Alerts already raised for stalled work, used to find it and to prevent duplicates."""

from database.connection import fetch_dicts, get_db, utc_now


def create_table(conn):
    conn.execute("""CREATE TABLE IF NOT EXISTS workflow_alerts (
        alert_id INTEGER PRIMARY KEY,
        subject_type TEXT NOT NULL CHECK (subject_type IN ('Response Action', 'Notification')),
        subject_id INTEGER NOT NULL,
        stalled_since TEXT NOT NULL,
        recipient_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
        notification_id INTEGER REFERENCES notifications(notification_id) ON DELETE SET NULL,
        created_at TEXT NOT NULL,
        UNIQUE (subject_type, subject_id, stalled_since, recipient_id)
    )""")
    conn.execute("""CREATE INDEX IF NOT EXISTS idx_workflow_alerts_notification
        ON workflow_alerts(notification_id)""")


def get_alerts():
    return fetch_dicts(get_db().execute(
        """SELECT w.*, u.username AS recipient_username FROM workflow_alerts w
           JOIN users u ON w.recipient_id = u.user_id ORDER BY w.alert_id"""
    ))


def stalled_actions(changed_before):
    """Unfinished actions that are not waiting for an earlier step."""
    return fetch_dicts(get_db().execute(
        """SELECT ra.action_id, ra.step_number, ra.status, ra.assigned_user_id, ra.status_changed_at,
                  p.playbook_id, p.playbook_name, p.severity_level, p.created_by
           FROM response_actions ra JOIN playbooks p USING (playbook_id)
           WHERE ra.status != 'Completed' AND ra.status_changed_at <= ?
             AND NOT EXISTS (SELECT 1 FROM response_actions earlier
                             WHERE earlier.playbook_id = ra.playbook_id
                               AND earlier.step_number < ra.step_number
                               AND earlier.status != 'Completed')
           ORDER BY ra.action_id""", (changed_before,),
    ))


def unacknowledged_notifications(created_before):
    """Unread high-severity notifications, leaving out reminders so they never cause more reminders."""
    return fetch_dicts(get_db().execute(
        """SELECT n.* FROM notifications n JOIN users u USING (user_id)
           WHERE n.status = 'Unread' AND n.severity_level IN ('High', 'Critical')
             AND n.creation_date <= ? AND u.account_status = 'Active'
             AND NOT EXISTS (SELECT 1 FROM workflow_alerts w WHERE w.notification_id = n.notification_id)
           ORDER BY n.notification_id""", (created_before,),
    ))


def claim_alert(subject_type, subject_id, stalled_since, recipient_id):
    """Return a new alert ID, or None when this exact situation was already reported."""
    cursor = get_db().execute(
        """INSERT INTO workflow_alerts (subject_type, subject_id, stalled_since, recipient_id, created_at)
           VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING""",
        (subject_type, subject_id, stalled_since, recipient_id, utc_now()),
    )
    return cursor.lastrowid if cursor.rowcount else None


def link_notification(alert_id, notification_id):
    get_db().execute(
        "UPDATE workflow_alerts SET notification_id = ? WHERE alert_id = ?", (notification_id, alert_id),
    )
