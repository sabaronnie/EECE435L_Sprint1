"""Alerts about response actions that stall and urgent notifications nobody reads."""

from datetime import datetime, timedelta, timezone

from flask import current_app

from auth import ADMIN
from database import get_db, workflow_alerts
from database.logs import record_activity
from database.users import UserRepository
from services.notifications_management import notify

SERVICE = "Notification and Alert Management"


def cutoff(minutes):
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes)).isoformat(timespec="microseconds")


def responsible_users(action):
    """Choose the assignee, then the playbook's creator, then all active administrators."""
    for user_id in (action["assigned_user_id"], action["created_by"]):
        user = UserRepository().by_id(user_id) if user_id is not None else None
        if user is not None and user["account_status"] == "Active":
            return [user_id]
    return [user["user_id"] for user in UserRepository().active_by_role(ADMIN)]


def raise_alert(subject_type, subject_id, stalled_since, recipient_id, title, message, severity):
    """Notify once for each subject, stage, and recipient. Return whether an alert was sent."""
    alert_id = workflow_alerts.claim_alert(subject_type, subject_id, stalled_since, recipient_id)
    if alert_id is None:
        return False
    notification = notify(recipient_id, title, message, "System Notification", severity)
    workflow_alerts.link_notification(alert_id, notification["notification_id"])
    return True


def scan(actor=None):
    """Find stalled work. The write lock stops two scans from alerting about the same thing."""
    get_db().execute("BEGIN IMMEDIATE")
    actions = workflow_alerts.stalled_actions(cutoff(current_app.config["WORKFLOW_ACTION_THRESHOLD_MINUTES"]))
    unread = workflow_alerts.unacknowledged_notifications(
        cutoff(current_app.config["WORKFLOW_ALERT_THRESHOLD_MINUTES"]))
    created, duplicates = 0, 0
    for action in actions:
        for user_id in responsible_users(action):
            sent = raise_alert(
                "Response Action", action["action_id"], action["status_changed_at"], user_id,
                "Response action needs attention",
                f"Step {action['step_number']} of playbook {action['playbook_name']} has been "
                f"{action['status']} since {action['status_changed_at']}",
                action["severity_level"],
            )
            created, duplicates = created + sent, duplicates + (not sent)
    for notification in unread:
        sent = raise_alert(
            "Notification", notification["notification_id"], notification["creation_date"],
            notification["user_id"], "Unacknowledged alert",
            f"Notification {notification['notification_id']} ({notification['title']}) "
            f"has been unread since {notification['creation_date']}",
            notification["severity_level"],
        )
        created, duplicates = created + sent, duplicates + (not sent)
    if created:
        record_activity(actor, "WORKFLOW_ALERTS_CREATED", f"Created {created} incomplete-workflow alerts",
                        "Warning", SERVICE)
    else:
        # Nothing changed; this only releases the write lock.
        get_db().rollback()
    return {
        "stalled_actions": len(actions), "unacknowledged_alerts": len(unread),
        "alerts_created": created, "duplicates_skipped": duplicates,
    }


def list_alerts():
    return workflow_alerts.get_alerts()
