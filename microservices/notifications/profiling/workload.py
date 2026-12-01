"""Profiling workload: alert every analyst."""

import seed as data
from auth import ANALYST
from database import get_db, notifications
from database.users import UserRepository
from services import notifications_management
from services.notifications_management import notify

SERVICE = "Notification and Alert Management"
WORKLOAD = "Send 10 alerts to 200 analysts (2,000 notifications), then roll back so every run starts the same"
OPTIMIZATION = (
    "Create all the notifications for a role with one INSERT ... SELECT and read them back with one query. "
    "Sprint I ran one INSERT and one SELECT for each recipient."
)


def seed(db):
    data.add_users(db, 200, ANALYST, "analyst")


def sprint1_notify_role(role, title, message, notification_type, severity):
    return [notify(user["user_id"], title, message, notification_type, severity)
            for user in UserRepository().active_by_role(role)]


def restore_baseline(_db):
    notifications_management.notify_role = sprint1_notify_role


def run():
    created = []
    for number in range(10):
        created += notifications_management.notify_role(
            ANALYST, f"Alert {number}", "Profiling message", "Threat Alert", "High")
    get_db().rollback()
    # The creation time is different in every run, so it is not compared.
    return [{key: value for key, value in row.items() if key != "creation_date"} for row in created]


def profiled_functions():
    if notifications_management.notify_role is sprint1_notify_role:
        return [sprint1_notify_role, notify, notifications.insert_notification]
    return [notifications_management.notify_role, notifications.insert_for_role]
