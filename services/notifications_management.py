"""Notification and alert logic. HTTP routes are defined in app.py."""

import uuid

from flask import current_app

from auth import ANALYST, check_notification_owner
from database import notification_deliveries, notifications
from database.logs import record_activity
from database.users import UserRepository
from errors import ApiError
import validation


EXTERNAL_TYPES = ("Security Alert", "Vulnerability Alert")


def queue_external_delivery(notification):
    """Queue critical incident and vulnerability alerts for the provider in the same transaction."""
    if (current_app.config["NOTIFICATION_PROVIDER_ENABLED"] and notification["severity_level"] == "Critical"
            and notification["notification_type"] in EXTERNAL_TYPES):
        notification_deliveries.queue_delivery(notification["notification_id"], uuid.uuid4().hex)


def notify(user_id, title, message, notification_type, severity):
    """Queue a notification inside the caller's transaction; the caller's activity record commits it."""
    notification = notifications.insert_notification({
        "user_id": user_id, "title": title, "message": message,
        "notification_type": notification_type, "severity_level": severity,
    })
    queue_external_delivery(notification)
    return notification


def notify_role(role, title, message, notification_type, severity):
    created = notifications.insert_for_role(role, {
        "title": title, "message": message,
        "notification_type": notification_type, "severity_level": severity,
    })
    for notification in created:
        queue_external_delivery(notification)
    return created


def find_notification(notification_id):
    notification = notifications.get_notification_by_id(notification_id)
    if notification is None:
        raise ApiError("Notification not found", 404)
    return notification


def create_notification(data, actor):
    data = validation.notification_creation(data)
    if UserRepository().by_id(data["user_id"]) is None:
        raise ApiError("Notification recipient does not exist")
    notification = notifications.insert_notification(data)
    queue_external_delivery(notification)
    record_activity(actor, "NOTIFICATION_CREATED",
                    f"Sent {notification['notification_type']} notification {notification['notification_id']} "
                    f"to user {notification['user_id']}",
                    related_service="Notification and Alert Management")
    return notification


def user_notifications(user_id):
    if UserRepository().by_id(user_id) is None:
        raise ApiError("User not found", 404)
    return notifications.get_notifications_by_user(user_id)


def get_notification(notification_id):
    return find_notification(notification_id)


def search_notifications(filters, actor):
    filters = validation.notification_search(filters)
    if actor["role"] == ANALYST:
        check_notification_owner(filters.get("user_id", actor["user_id"]), actor)
        filters["user_id"] = actor["user_id"]
    return notifications.search_notifications(filters)


def mark_read(notification_id, actor):
    notification = find_notification(notification_id)
    if notification["status"] == "Read":
        return notification
    notification = notifications.mark_read(notification_id)
    record_activity(actor, "NOTIFICATION_READ", f"Marked notification {notification_id} as read",
                    related_service="Notification and Alert Management")
    return notification


def delete_notification(notification_id, actor):
    find_notification(notification_id)
    if not notifications.delete_notification(notification_id):
        raise ApiError("Notification not found", 404)
    record_activity(actor, "NOTIFICATION_DELETED", f"Deleted notification {notification_id}",
                    "Warning", "Notification and Alert Management")
