"""Deliver critical alerts through an external chat-style provider.

Alerts are queued in the same transaction that creates the notification (an
outbox), so a provider failure can never lose an alert or fail the request that
raised it. A dispatcher sends the queue later and retries failures with
increasing delays. Delivery is at least once: the idempotency key lets the
provider ignore a repeated message.
"""

from datetime import datetime, timedelta, timezone

from flask import current_app
import requests

from database import get_db, notification_deliveries
from database.connection import utc_now
from database.logs import record_activity
from errors import ApiError
import validation

SERVICE = "Notification and Alert Management"
MAX_RETRY_SECONDS = 60 * 60
MAX_BATCH = 50


def after(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(timespec="microseconds")


def provider_settings():
    config = current_app.config
    url, token = config["NOTIFICATION_PROVIDER_URL"], config["NOTIFICATION_PROVIDER_TOKEN"]
    if not (config["NOTIFICATION_PROVIDER_ENABLED"] and token and url.startswith(("http://", "https://"))):
        current_app.logger.error("The notification provider is disabled or not fully configured")
        raise ApiError("The notification provider is not available", 503)
    return url, token


def claim_next():
    """Reserve one delivery in a short transaction, so no lock is held while sending."""
    get_db().execute("BEGIN IMMEDIATE")
    delivery_id = notification_deliveries.next_due_id(utc_now())
    if delivery_id is None:
        get_db().rollback()
        return None
    # The lease comfortably outlasts one attempt; afterwards another worker may take over.
    lease = 30 + 4 * current_app.config["NOTIFICATION_PROVIDER_TIMEOUT_SECONDS"]
    notification_deliveries.start_attempt(delivery_id, after(lease))
    get_db().commit()
    return notification_deliveries.get_delivery(delivery_id)


def send(delivery, url, token):
    """Return (message ID, error). Errors are short categories that cannot contain secrets."""
    # The message body stays internal; the provider gets only what is needed to alert someone.
    payload = {
        "recipient": delivery["recipient"], "title": delivery["title"],
        "type": delivery["notification_type"], "severity": delivery["severity_level"],
        "notification_id": delivery["notification_id"],
    }
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": delivery["idempotency_key"]}
    try:
        response = requests.post(url, json=payload, headers=headers, allow_redirects=False,
                                 timeout=current_app.config["NOTIFICATION_PROVIDER_TIMEOUT_SECONDS"])
    except requests.ConnectionError:
        # This comes first because a connection timeout counts as both error types.
        return None, "Provider could not be reached"
    except requests.Timeout:
        return None, "Provider timed out"
    except requests.RequestException:
        return None, "Provider request failed"
    if response.status_code not in (200, 201, 202):
        return None, f"Provider returned HTTP {response.status_code}"
    try:
        message_id = response.json().get("message_id")
    except (ValueError, AttributeError):
        message_id = None
    # The provider accepted the message even if it did not return a usable ID.
    return message_id[:100] if isinstance(message_id, str) else "not provided", None


def dispatch(actor=None):
    url, token = provider_settings()
    summary = {"sent": 0, "will_retry": 0, "failed": 0}
    for _ in range(MAX_BATCH):
        delivery = claim_next()
        if delivery is None:
            break
        message_id, error = send(delivery, url, token)
        if error is None:
            notification_deliveries.finish_attempt(delivery, "Sent", utc_now(), None, message_id)
            summary["sent"] += 1
        elif delivery["attempts"] >= current_app.config["NOTIFICATION_MAX_ATTEMPTS"]:
            notification_deliveries.finish_attempt(delivery, "Failed", utc_now(), error)
            summary["failed"] += 1
        else:
            delay = current_app.config["NOTIFICATION_RETRY_SECONDS"] * 2 ** (delivery["attempts"] - 1)
            retry_at = after(min(MAX_RETRY_SECONDS, delay))
            notification_deliveries.finish_attempt(delivery, "Pending", retry_at, error)
            summary["will_retry"] += 1
        get_db().commit()
        if error is not None and delivery["attempts"] < current_app.config["NOTIFICATION_MAX_ATTEMPTS"]:
            # Stop at the first retryable failure instead of sending the rest to a failing provider.
            break
    if any(summary.values()):
        record_activity(actor, "ALERT_DELIVERIES_DISPATCHED",
                        f"{summary['sent']} sent, {summary['will_retry']} to retry, {summary['failed']} failed",
                        "Warning" if summary["failed"] else "Information", SERVICE)
    return summary


def list_deliveries(query):
    return notification_deliveries.get_deliveries(validation.delivery_search(query))


def retry(delivery_id, actor):
    if notification_deliveries.get_delivery(delivery_id) is None:
        raise ApiError("Delivery not found", 404)
    if not notification_deliveries.reset_failed(delivery_id):
        raise ApiError("Only failed deliveries can be retried", 409)
    record_activity(actor, "ALERT_DELIVERY_RETRIED", f"Queued delivery {delivery_id} again",
                    related_service=SERVICE)
    return notification_deliveries.get_delivery(delivery_id)
