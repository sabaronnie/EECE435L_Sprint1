"""Security Audit Logging: records, indexed searches, and status codes."""

import sqlite3

import pytest

from database.connection import prefix_range
from errors import ApiError
from service_registry import LOGS_URL, USERS_URL
from services import audit_logging
import validation


def log_data(user_id, /, **changes):
    return {
        "user_id": user_id, "action": "FIREWALL_CHANGED", "description": "Opened a port",
        "severity": "Warning", "related_service": "Network", **changes,
    }


@pytest.fixture
def add_log(run_sql):
    def add(timestamp, **changes):
        row = {"user_id": None, "actor_user_id": None, "action_performed": "TEST",
               "description": "Test record", "severity_level": "Information",
               "related_service": "Tests", **changes, "timestamp": timestamp}
        run_sql(f"INSERT INTO logs ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})",
                tuple(row.values()))
    return add


@pytest.mark.parametrize("query", [
    {}, {"user_id": "0"}, {"user_id": "abc"}, {"user_id": "9" * 19}, {"date": "2026-02-30"},
    {"date": "01/02/2026"}, {"severity": "Low"}, {"unknown": "x"},
])
def test_invalid_searches_are_rejected(query):
    with pytest.raises(ApiError) as error:
        validation.audit_log_search(query)
    assert error.value.code == 400


def test_largest_user_id_is_accepted():
    largest = 2 ** 63 - 1
    assert validation.audit_log_search({"user_id": str(largest)}) == {"user_id": largest}


def test_create_and_read(admin):
    response = admin.post(LOGS_URL, json=log_data(admin.id))
    assert response.status_code == 201
    log = response.get_json()["log"]
    assert admin.get(f"{LOGS_URL}/{log['log_id']}").get_json()["log"] == log
    # The optimized list and the single lookup must return the same record.
    assert admin.get(LOGS_URL).get_json()["logs"] == [log]


def test_create_rejects_an_unknown_user(ctx):
    with pytest.raises(ApiError, match="User not found") as error:
        audit_logging.create_log(log_data(999))
    assert error.value.code == 404


def test_refused_requests_are_recorded(client, regular, run_sql):
    client.get(LOGS_URL)
    regular.get(LOGS_URL)
    rows = run_sql("SELECT action_performed, user_id, related_service FROM logs ORDER BY log_id")
    assert rows == [
        {"action_performed": "AUTHENTICATION_FAILED", "user_id": None,
         "related_service": "Security Audit Logging"},
        {"action_performed": "PERMISSION_DENIED", "user_id": regular.id,
         "related_service": "Security Audit Logging"},
    ]


def test_records_cannot_be_edited(admin, run_sql):
    admin.post(LOGS_URL, json=log_data(admin.id))
    with pytest.raises(sqlite3.IntegrityError, match="cannot be changed"):
        run_sql("UPDATE logs SET description = 'Altered'")


def test_history_survives_account_deletion(admin, regular):
    admin.post(LOGS_URL, json=log_data(regular.id))
    assert admin.delete(f"{USERS_URL}/{regular.id}").status_code == 200
    logs = admin.get(f"{LOGS_URL}/user/{regular.id}").get_json()["logs"]
    assert [(log["action_performed"], log["user_id"]) for log in logs] == [("FIREWALL_CHANGED", regular.id)]
    assert admin.get(f"{LOGS_URL}/search?user_id={regular.id}").get_json()["logs"] == logs


def test_deleting_a_record_is_itself_recorded(admin, assert_error):
    log_id = admin.post(LOGS_URL, json=log_data(admin.id)).get_json()["log"]["log_id"]
    admin.post(LOGS_URL, json=log_data(admin.id))
    assert admin.delete(f"{LOGS_URL}/{log_id}").status_code == 200
    assert_error(admin.get(f"{LOGS_URL}/{log_id}"), 404)
    found = admin.get(f"{LOGS_URL}/search?action=audit_log_deleted").get_json()["logs"]
    assert [log["description"] for log in found] == [f"Deleted audit log {log_id}"]


# Database indexing

def test_date_search_includes_exactly_one_day(admin, add_log):
    for timestamp in ("2026-03-09T23:59:59.999999+00:00", "2026-03-10T00:00:00.000000+00:00",
                      "2026-03-10T23:59:59.999999+00:00", "2026-03-11T00:00:00.000000+00:00"):
        add_log(timestamp)
    logs = admin.get(f"{LOGS_URL}/search?date=2026-03-10").get_json()["logs"]
    assert [log["timestamp"][:10] for log in logs] == ["2026-03-10", "2026-03-10"]
    assert admin.get(f"{LOGS_URL}/search?date=9999-12-31").get_json()["logs"] == []


def test_date_can_be_combined_with_other_filters(admin, add_log):
    add_log("2026-03-10T10:00:00", severity_level="Error")
    add_log("2026-03-10T11:00:00")
    for query in ("severity=Error&date=2026-03-10", "date=2026-03-10&severity=Error"):
        logs = admin.get(f"{LOGS_URL}/search?{query}").get_json()["logs"]
        assert [log["severity_level"] for log in logs] == ["Error"]


@pytest.mark.parametrize("condition, values, index", [
    ("timestamp >= ? AND timestamp < ?", prefix_range("2026-03-10"), "idx_logs_timestamp"),
    ("COALESCE(user_id, actor_user_id) = ?", (1,), "idx_logs_effective_user"),
    ("severity_level = ? AND timestamp >= ? AND timestamp < ?",
     ("Error", *prefix_range("2026-03-10")), "idx_logs_severity_time"),
])
def test_searches_use_their_indexes(run_sql, condition, values, index):
    plan = run_sql(f"EXPLAIN QUERY PLAN SELECT * FROM logs WHERE {condition}", values)
    assert index in plan[0]["detail"]


def test_error_status_codes(admin, regular, analyst, check_failures, assert_error):
    assert_error(admin.post(LOGS_URL, json=log_data(admin.id, severity="Low")), 400)
    assert_error(admin.get(f"{LOGS_URL}/search"), 400, "at least one")
    assert_error(regular.get(LOGS_URL), 403)
    assert_error(analyst.get(LOGS_URL), 403)
    assert_error(admin.get(f"{LOGS_URL}/999"), 404, "Audit log not found")
    check_failures(LOGS_URL, "logs")
