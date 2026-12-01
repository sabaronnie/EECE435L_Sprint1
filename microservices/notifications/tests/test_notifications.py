"""Notifications: ownership, external delivery, workflow reminders, and status codes."""

import pytest

from auth import ANALYST, REGULAR
from errors import ApiError
from mock_services.notification_provider import create_app
from service_registry import NOTIFICATIONS_URL
from services import notification_provider, notifications_management
import validation

TOKEN = "test-provider-token"
DELIVERIES_URL = f"{NOTIFICATIONS_URL}/deliveries"
OLD = "2020-01-01T00:00:00.000000+00:00"


def notification_data(user_id, /, **changes):
    return {
        "user_id": user_id, "title": "Malware found", "message": "Internal detail",
        "notification_type": "Security Alert", "severity": "Critical", **changes,
    }


# Managing notifications

@pytest.mark.parametrize("changes", [
    {"user_id": 0}, {"title": ""}, {"notification_type": "Email"}, {"severity": "Severe"}, {"extra": True},
])
def test_invalid_notifications_are_rejected(changes):
    with pytest.raises(ApiError) as error:
        validation.notification_creation(notification_data(1, **changes))
    assert error.value.code == 400


def test_unknown_recipient_is_rejected(ctx, admin):
    with pytest.raises(ApiError, match="recipient does not exist"):
        notifications_management.create_notification(notification_data(999), admin.user)


def test_users_see_and_read_only_their_own_notifications(admin, analyst, regular, assert_error):
    response = admin.post(NOTIFICATIONS_URL, json=notification_data(regular.id))
    path = f"{NOTIFICATIONS_URL}/{response.get_json()['notification']['notification_id']}"
    assert_error(analyst.get(path), 403, "your own notifications")
    assert_error(analyst.get(f"{NOTIFICATIONS_URL}/user/{regular.id}"), 403)
    assert_error(analyst.get(f"{NOTIFICATIONS_URL}/search?user_id={regular.id}"), 403)
    first = regular.put(f"{path}/read").get_json()["notification"]
    assert first["status"] == "Read" and first["read_date"]
    # Reading it again keeps the original date.
    assert regular.put(f"{path}/read").get_json()["notification"] == first


def test_list_search_and_delete(admin, analyst, assert_error):
    response = admin.post(NOTIFICATIONS_URL, json=notification_data(analyst.id))
    notification = response.get_json()["notification"]
    for path in (f"user/{analyst.id}", "search?severity=Critical"):
        found = analyst.get(f"{NOTIFICATIONS_URL}/{path}").get_json()["notifications"]
        assert found == [notification]
    path = f"{NOTIFICATIONS_URL}/{notification['notification_id']}"
    assert analyst.get(path).get_json()["notification"] == notification
    assert_error(analyst.delete(path), 403)
    assert admin.delete(path).status_code == 200
    assert_error(admin.get(path), 404)
    assert_error(admin.get(f"{NOTIFICATIONS_URL}/user/999"), 404, "User not found")


def test_role_alerts_reach_every_active_member_once(app, make_caller):
    """The bulk insert must create and return what one insert per user did."""
    first = make_caller(ANALYST, "first")
    make_caller(ANALYST, "inactive", "Suspended")
    make_caller(REGULAR, "other")
    second = make_caller(ANALYST, "second")
    with app.app_context():
        created = notifications_management.notify_role(ANALYST, "Title", "Message", "Threat Alert", "High")
        single = notifications_management.notify(first.id, "Title", "Message", "Threat Alert", "High")
        assert [row["user_id"] for row in created] == [first.id, second.id]
        ignored = ("notification_id", "creation_date")
        assert ({key: value for key, value in created[0].items() if key not in ignored}
                == {key: value for key, value in single.items() if key not in ignored})


def test_role_alert_without_members_creates_nothing(ctx):
    assert notifications_management.notify_role(ANALYST, "Title", "Message", "Threat Alert", "High") == []


# Third-party notification provider

@pytest.fixture
def provider(app, serve):
    server = create_app(TOKEN)
    server.config["DELAY_SECONDS"] = 1
    app.config.update(
        NOTIFICATION_PROVIDER_ENABLED=True, NOTIFICATION_PROVIDER_TOKEN=TOKEN,
        NOTIFICATION_PROVIDER_URL=serve(server) + "/v1/messages",
        NOTIFICATION_PROVIDER_TIMEOUT_SECONDS=0.3, NOTIFICATION_MAX_ATTEMPTS=2, NOTIFICATION_RETRY_SECONDS=0,
    )
    return server


def dispatch(caller):
    response = caller.post(f"{DELIVERIES_URL}/dispatch")
    assert response.status_code == 200, response.get_json()
    return response.get_json()["result"]


def deliveries(caller, query=""):
    return caller.get(DELIVERIES_URL + query).get_json()["deliveries"]


@pytest.mark.parametrize("changes, queued", [
    ({}, 1), ({"notification_type": "Vulnerability Alert"}, 1),
    ({"severity": "High"}, 0), ({"notification_type": "System Notification"}, 0),
])
def test_only_critical_security_alerts_are_queued(admin, provider, changes, queued):
    admin.post(NOTIFICATIONS_URL, json=notification_data(admin.id, **changes))
    assert len(deliveries(admin)) == queued


def test_nothing_is_queued_while_the_provider_is_disabled(admin, assert_error):
    admin.post(NOTIFICATIONS_URL, json=notification_data(admin.id))
    assert deliveries(admin) == []
    assert_error(admin.post(f"{DELIVERIES_URL}/dispatch"), 503, "provider is not available")


def test_successful_delivery_sends_only_what_is_needed(admin, provider):
    admin.post(NOTIFICATIONS_URL, json=notification_data(admin.id))
    assert dispatch(admin) == {"sent": 1, "will_retry": 0, "failed": 0}
    delivery = deliveries(admin, "?status=Sent")[0]
    assert delivery["attempts"] == 1 and delivery["last_error"] is None
    messages = list(provider.extensions["messages"].values())
    assert messages[0]["message_id"] == delivery["provider_message_id"]
    assert messages[0]["recipient"] == "admin" and messages[0]["severity"] == "Critical"
    assert "Internal detail" not in str(messages)
    assert dispatch(admin) == {"sent": 0, "will_retry": 0, "failed": 0}
    assert len(messages) == 1


def test_critical_vulnerabilities_reach_the_provider(admin, analyst, provider, make_vulnerability):
    make_vulnerability(cvss_score=9.8, severity="Critical")
    assert dispatch(admin)["sent"] == 2
    assert {m["recipient"] for m in provider.extensions["messages"].values()} == {"admin", "analyst"}


@pytest.mark.parametrize("mode, reason", [("error", "HTTP 500"), ("timeout", "timed out")])
def test_failures_are_retried_until_the_limit_and_then_requeued(
        admin, provider, assert_error, mode, reason):
    admin.post(NOTIFICATIONS_URL, json=notification_data(admin.id))
    provider.config["MODE"] = mode
    assert dispatch(admin)["will_retry"] == 1
    delivery = deliveries(admin, "?status=Pending")[0]
    assert reason in delivery["last_error"] and TOKEN not in str(delivery)
    retry_path = f"{DELIVERIES_URL}/{delivery['delivery_id']}/retry"
    assert_error(admin.post(retry_path), 409, "Only failed")
    assert dispatch(admin)["failed"] == 1
    assert deliveries(admin)[0]["status"] == "Failed"
    assert dispatch(admin) == {"sent": 0, "will_retry": 0, "failed": 0}

    provider.config["MODE"] = "ok"
    response = admin.post(retry_path)
    assert response.get_json()["delivery"]["status"] == "Pending"
    assert dispatch(admin)["sent"] == 1


def test_unreachable_provider_never_blocks_the_original_request(app, admin, provider):
    app.config["NOTIFICATION_PROVIDER_URL"] = "http://127.0.0.1:1/"
    assert admin.post(NOTIFICATIONS_URL, json=notification_data(admin.id)).status_code == 201
    assert dispatch(admin)["will_retry"] == 1
    assert deliveries(admin)[0]["last_error"] == "Provider could not be reached"


def test_wrong_token_is_reported_without_revealing_it(app, admin, provider):
    app.config["NOTIFICATION_PROVIDER_TOKEN"] = "rejected-secret"
    admin.post(NOTIFICATIONS_URL, json=notification_data(admin.id))
    dispatch(admin)
    assert deliveries(admin)[0]["last_error"] == "Provider returned HTTP 401"
    assert "rejected-secret" not in str(deliveries(admin))


def test_retry_waits_before_the_next_attempt(app, admin, provider):
    app.config["NOTIFICATION_RETRY_SECONDS"] = 60
    admin.post(NOTIFICATIONS_URL, json=notification_data(admin.id))
    provider.config["MODE"] = "error"
    assert dispatch(admin)["will_retry"] == 1
    assert dispatch(admin) == {"sent": 0, "will_retry": 0, "failed": 0}


def test_interrupted_delivery_is_recovered_without_a_duplicate_message(app, admin, provider, run_sql):
    admin.post(NOTIFICATIONS_URL, json=notification_data(admin.id))
    with app.app_context():
        # This worker delivers the message but stops before recording the result.
        delivery = notification_provider.claim_next()
        notification_provider.send(delivery, *notification_provider.provider_settings())
        assert notification_provider.claim_next() is None  # Still leased, so no other worker sends it.
    run_sql("UPDATE notification_deliveries SET next_attempt_at = ?", (OLD,))
    assert dispatch(admin)["sent"] == 1
    assert len(provider.extensions["messages"]) == 1


# Unacknowledged alerts

def scan(caller):
    return caller.post(f"{NOTIFICATIONS_URL}/workflow-alerts/scan").get_json()["result"]


def test_unread_urgent_alert_causes_one_reminder(admin, regular, run_sql):
    for severity in ("High", "Low"):
        admin.post(NOTIFICATIONS_URL, json=notification_data(regular.id, severity=severity))
    assert scan(admin)["alerts_created"] == 0  # Not past the threshold yet.
    run_sql("UPDATE notifications SET creation_date = ?", (OLD,))
    assert scan(admin) == {"stalled_actions": 0, "unacknowledged_alerts": 1,
                           "alerts_created": 1, "duplicates_skipped": 0}
    # Reminders that become old themselves must not cause more reminders.
    run_sql("UPDATE notifications SET creation_date = ? WHERE title = 'Unacknowledged alert'", (OLD,))
    assert scan(admin) == {"stalled_actions": 0, "unacknowledged_alerts": 1,
                           "alerts_created": 0, "duplicates_skipped": 1}
    alerts = admin.get(f"{NOTIFICATIONS_URL}/workflow-alerts").get_json()["alerts"]
    assert [(row["subject_type"], row["recipient_id"]) for row in alerts] == [("Notification", regular.id)]


def test_reading_an_alert_stops_reminders(admin, regular, run_sql):
    response = admin.post(NOTIFICATIONS_URL, json=notification_data(regular.id))
    run_sql("UPDATE notifications SET creation_date = ?", (OLD,))
    regular.put(f"{NOTIFICATIONS_URL}/{response.get_json()['notification']['notification_id']}/read")
    assert scan(admin)["unacknowledged_alerts"] == 0


def test_worker_runs_both_jobs(app, admin, regular, provider, run_sql):
    admin.post(NOTIFICATIONS_URL, json=notification_data(regular.id))
    run_sql("UPDATE notifications SET creation_date = ?", (OLD,))
    result = app.test_cli_runner().invoke(args=["run-worker", "--once"])
    assert result.exit_code == 0, result.output
    assert "'alerts_created': 1" in result.output and "'sent': 1" in result.output


def test_error_status_codes(admin, analyst, regular, check_failures, assert_error):
    assert_error(admin.post(NOTIFICATIONS_URL, json={}), 400, "Missing required fields")
    assert_error(admin.get(f"{DELIVERIES_URL}?status=Lost"), 400, "Invalid status")
    assert_error(regular.get(f"{NOTIFICATIONS_URL}/search?status=Read"), 403)
    assert_error(analyst.get(DELIVERIES_URL), 403)
    assert_error(analyst.post(f"{NOTIFICATIONS_URL}/workflow-alerts/scan"), 403)
    assert_error(admin.get(f"{NOTIFICATIONS_URL}/999"), 404, "Notification not found")
    assert_error(admin.post(f"{DELIVERIES_URL}/999/retry"), 404, "Delivery not found")
    check_failures(f"{NOTIFICATIONS_URL}/search?status=Unread", "notifications")
