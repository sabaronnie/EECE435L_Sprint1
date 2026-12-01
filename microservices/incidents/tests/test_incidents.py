"""Incident Management: reporting, assignment, workflow, rate limiting, and status codes."""

import pytest

from auth import ANALYST
from errors import ApiError
from service_registry import INCIDENTS_URL
from services import incidents_management
import validation

WORKFLOW = ("Under Investigation", "Mitigated", "Resolved", "Closed")


def incident_data(reporter_id, asset_id, /, **changes):
    return {
        "title": "Phishing email", "description": "Reported by staff", "category": "Phishing",
        "severity": "Low", "reporter_id": reporter_id, "asset_id": asset_id, **changes,
    }


@pytest.mark.parametrize("length, valid", [(1, True), (200, True), (201, False)])
def test_title_length_boundaries(length, valid):
    data = incident_data(1, 1, title="x" * length)
    if valid:
        assert len(validation.incident_creation(data)["title"]) == length
    else:
        with pytest.raises(ApiError, match="1 to 200"):
            validation.incident_creation(data)


@pytest.mark.parametrize("changes", [
    {"severity": "Severe"}, {"title": "   "}, {"title": "bad\nline"}, {"reporter_id": "1"}, {"extra": 1},
])
def test_invalid_incidents_are_rejected(changes):
    with pytest.raises(ApiError) as error:
        validation.incident_creation(incident_data(1, 1, **changes))
    assert error.value.code == 400


def test_users_report_incidents_only_as_themselves(regular, admin, make_asset, assert_error):
    asset_id = make_asset()["asset_id"]
    assert regular.post(INCIDENTS_URL, json=incident_data(regular.id, asset_id)).status_code == 201
    response = regular.post(INCIDENTS_URL, json=incident_data(admin.id, asset_id))
    assert_error(response, 403, "as yourself")


@pytest.mark.parametrize("changes, message", [
    ({"reporter_id": 999}, "reporter does not exist"), ({"asset_id": 999}, "asset does not exist"),
])
def test_references_must_exist(admin, make_asset, assert_error, changes, message):
    data = incident_data(admin.id, make_asset()["asset_id"], **changes)
    assert_error(admin.post(INCIDENTS_URL, json=data), 400, message)


@pytest.mark.parametrize("severity, alerts", [("Medium", 0), ("High", 1), ("Critical", 1)])
def test_serious_incidents_alert_administrators(make_incident, run_sql, severity, alerts):
    make_incident(severity=severity)
    sent = run_sql("SELECT * FROM notifications WHERE notification_type = 'Security Alert'")
    assert len(sent) == alerts


def test_only_active_analysts_can_be_assigned(admin, regular, make_caller, make_incident, assert_error):
    path = f"{INCIDENTS_URL}/{make_incident()['incident_id']}/assign"
    inactive = make_caller(ANALYST, "inactive", "Inactive")
    assert_error(admin.put(path, json={"analyst_id": 999}), 400, "does not exist")
    assert_error(admin.put(path, json={"analyst_id": regular.id}), 400, "Security Analyst role")
    assert_error(admin.put(path, json={"analyst_id": inactive.id}), 400, "active account")


def test_assignment_notifies_the_analyst(admin, analyst, make_incident, run_sql):
    path = f"{INCIDENTS_URL}/{make_incident()['incident_id']}/assign"
    assert admin.put(path, json={"analyst_id": analyst.id}).status_code == 200
    sent = run_sql("SELECT user_id FROM notifications WHERE notification_type = 'Incident Assignment'")
    assert sent == [{"user_id": analyst.id}]


def test_access_is_limited_to_the_reporter_and_assigned_analyst(
        admin, analyst, auditor, regular, make_incident, assert_error):
    path = f"{INCIDENTS_URL}/{make_incident()['incident_id']}"
    assert_error(regular.get(path), 403, "you reported")
    assert_error(analyst.get(path), 403, "assigned to you")
    assert auditor.get(path).status_code == 200
    admin.put(f"{path}/assign", json={"analyst_id": analyst.id})
    assert analyst.get(path).status_code == 200


def test_workflow_must_follow_its_order(admin, make_incident, assert_error):
    path = f"{INCIDENTS_URL}/{make_incident()['incident_id']}/status"
    assert_error(admin.put(path, json={"status": "Closed"}), 409, "must move from Open")
    for status in WORKFLOW:
        response = admin.put(path, json={"status": status})
        assert response.status_code == 200
        resolved = response.get_json()["incident"]["resolution_date"] is not None
        assert resolved == (status in ("Resolved", "Closed"))
    assert_error(admin.put(path, json={"status": "Open"}), 409, "Closed incidents")


def test_notes_are_returned_with_the_incident(admin, make_incident):
    path = f"{INCIDENTS_URL}/{make_incident()['incident_id']}"
    assert admin.post(f"{path}/notes", json={"note_content": "Checked logs"}).status_code == 201
    notes = admin.get(path).get_json()["incident"]["investigation_notes"]
    assert [note["note_content"] for note in notes] == ["Checked logs"]


def test_list_matches_single_lookups(admin, make_incident):
    """The optimized list must return the same fields and values as the single lookup."""
    make_incident()
    listed = admin.get(INCIDENTS_URL).get_json()["incidents"][0]
    single = admin.get(f"{INCIDENTS_URL}/{listed['incident_id']}").get_json()["incident"]
    del single["investigation_notes"]
    assert listed == single


def test_missing_incident_raises_not_found(ctx):
    with pytest.raises(ApiError) as error:
        incidents_management.get_incident(999)
    assert error.value.code == 404


# Rate limiting

def test_creation_is_limited_separately_for_each_user(app, admin, regular, make_asset, assert_error):
    asset_id = make_asset()["asset_id"]
    app.config["RATE_LIMITS"] = {**app.config["RATE_LIMITS"], "incident_create": (1, 86400)}
    assert admin.post(INCIDENTS_URL, json=incident_data(admin.id, asset_id)).status_code == 201
    response = admin.post(INCIDENTS_URL, json=incident_data(admin.id, asset_id))
    assert assert_error(response, 429)["details"]["limit"] == 1
    assert 1 <= int(response.headers["Retry-After"]) <= 86400
    # Other users and other endpoints are not affected.
    assert regular.post(INCIDENTS_URL, json=incident_data(regular.id, asset_id)).status_code == 201
    assert admin.get(INCIDENTS_URL).status_code == 200


def test_rate_limiting_can_be_turned_off(app, make_incident):
    app.config.update(RATE_LIMIT_ENABLED=False, RATE_LIMITS={"incident_create": (1, 86400)})
    assert make_incident() and make_incident()


def test_error_status_codes(admin, auditor, check_failures, assert_error):
    assert_error(admin.post(INCIDENTS_URL, json=[]), 400, "JSON object")
    assert_error(auditor.post(INCIDENTS_URL, json={}), 403)
    assert_error(admin.get(f"{INCIDENTS_URL}/999"), 404, "Incident not found")
    check_failures(INCIDENTS_URL, "incidents")
