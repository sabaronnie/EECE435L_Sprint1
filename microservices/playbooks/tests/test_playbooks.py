"""Playbooks: ordered response steps, recommendations, stalled work, and status codes."""

import pytest

from auth import ANALYST
from errors import ApiError
from service_registry import ACTIONS_URL, INCIDENTS_URL, NOTIFICATIONS_URL, PLAYBOOKS_URL, THREATS_URL
from services import playbooks_management, recommendations
import validation

OLD = "2020-01-01T00:00:00.000000+00:00"


@pytest.fixture
def add_action(admin):
    def add(playbook, step, user=None):
        response = admin.post(f"{PLAYBOOKS_URL}/{playbook['playbook_id']}/actions", json={
            "action_description": f"Step {step}", "step_number": step,
            "assigned_user_id": user.id if user else None})
        assert response.status_code == 201, response.get_json()
        return response.get_json()["action"]
    return add


def set_status(caller, action, status):
    return caller.put(f"{ACTIONS_URL}/{action['action_id']}/status", json={"status": status})


# Managing playbooks and their steps

@pytest.mark.parametrize("step", [0, -1, 1.5, True, "1", None])
def test_step_number_must_be_a_positive_integer(step):
    with pytest.raises(ApiError, match="positive integer"):
        validation.response_action_creation({"action_description": "Test", "step_number": step})


@pytest.mark.parametrize("length, valid", [(150, True), (151, False)])
def test_name_length_boundaries(length, valid):
    data = {"playbook_name": "x" * length, "description": "Test", "incident_category": "Malware",
            "severity": "Low"}
    if valid:
        assert validation.playbook_creation(data)["playbook_name"] == "x" * length
    else:
        with pytest.raises(ApiError, match="1 to 150"):
            validation.playbook_creation(data)


def test_missing_records_raise_not_found(ctx, admin):
    with pytest.raises(ApiError) as error:
        playbooks_management.get_playbook(999)
    assert error.value.code == 404
    with pytest.raises(ApiError, match="Response action not found"):
        playbooks_management.find_action(999)


def test_steps_must_be_completed_in_order(admin, make_playbook, add_action, assert_error):
    playbook = make_playbook()
    first, second = add_action(playbook, 1), add_action(playbook, 2)
    body = assert_error(set_status(admin, second, "In Progress"), 409, "Earlier response steps")
    assert body["details"] == {"unfinished_steps": [1]}
    assert_error(set_status(admin, first, "Completed"), 409, "must move from Pending")
    assert set_status(admin, first, "In Progress").status_code == 200
    completed = set_status(admin, first, "Completed").get_json()["action"]
    assert completed["completion_date"] and completed["assigned_user_id"] == admin.id
    assert set_status(admin, second, "In Progress").status_code == 200
    assert_error(set_status(admin, first, "Pending"), 409, "Completed response actions")


def test_duplicate_steps_and_invalid_assignees_are_rejected(
        admin, regular, make_caller, make_playbook, add_action, assert_error):
    playbook = make_playbook()
    add_action(playbook, 1)
    path = f"{PLAYBOOKS_URL}/{playbook['playbook_id']}/actions"
    data = {"action_description": "Test", "step_number": 1}
    assert_error(admin.post(path, json=data), 409, "step 1")
    inactive = make_caller(ANALYST, "inactive", "Inactive")
    for user_id, message in ((999, "does not exist"), (regular.id, "administrators or analysts"),
                             (inactive.id, "active account")):
        response = admin.post(path, json={**data, "step_number": 2, "assigned_user_id": user_id})
        assert_error(response, 400, message)


def test_playbook_in_progress_cannot_be_deleted(admin, make_playbook, add_action, assert_error):
    playbook = make_playbook()
    action = add_action(playbook, 1)
    path = f"{PLAYBOOKS_URL}/{playbook['playbook_id']}"
    set_status(admin, action, "In Progress")
    assert_error(admin.delete(path), 409, "in progress")
    set_status(admin, action, "Completed")
    assert admin.delete(path).status_code == 200


def test_list_matches_single_lookups(admin, make_playbook, add_action):
    """The optimized list must count actions exactly as the single lookup does."""
    playbook = make_playbook()
    make_playbook(playbook_name="Without steps")
    action = add_action(playbook, 1)
    add_action(playbook, 2)
    set_status(admin, action, "In Progress")
    set_status(admin, action, "Completed")
    listed = admin.get(PLAYBOOKS_URL).get_json()["playbooks"]
    assert [(row["action_count"], row["completed_actions"]) for row in listed] == [(2, 1), (0, 0)]
    for row in listed:
        single = admin.get(f"{PLAYBOOKS_URL}/{row['playbook_id']}").get_json()["playbook"]
        del single["response_actions"]
        assert row == single


# Playbook recommendations

def recommend(caller, incident):
    return caller.get(f"{PLAYBOOKS_URL}/recommendations?incident_id={incident['incident_id']}")


@pytest.mark.parametrize("category, level, actions, score", [
    ("Malware", "High", 2, 100), ("malware ", "High", 0, 90), ("Malware", "Critical", 0, 75),
    ("Malware", "Medium", 0, 70), ("Malware", "Low", 0, 60), ("Malware Outbreak", "High", 0, 52),
    ("Phishing", "High", 5, 0), ("Security Incident", "High", 5, 0),
])
def test_playbook_scoring(category, level, actions, score):
    playbook = {"incident_category": category, "severity_level": level, "action_count": actions}
    result, reasons = recommendations.score_playbook(playbook, "Malware", "High")
    assert result == score and bool(reasons) == bool(score)


def test_common_words_do_not_make_categories_similar():
    playbook = {"incident_category": "Security Attack", "severity_level": "High", "action_count": 1}
    assert recommendations.score_playbook(playbook, "Phishing Attack", "High") == (0, [])


def test_best_matching_playbook_is_first(analyst, admin, make_playbook, make_incident, add_action):
    make_playbook(playbook_name="Other", incident_category="Phishing")
    similar = make_playbook(playbook_name="Similar", incident_category="Malware Outbreak", severity="Low")
    best = make_playbook(playbook_name="Best", severity="Medium")
    add_action(best, 1)
    result = recommend(admin, make_incident()).get_json()["recommendation"]
    assert [row["playbook_id"] for row in result["recommended_playbooks"]] == [
        best["playbook_id"], similar["playbook_id"]]
    assert result["effective_severity"] == result["reported_severity"] == "Medium"


def test_critical_assets_and_known_threats_raise_the_severity(admin, make_asset, make_incident):
    critical = make_asset(criticality_level="Critical")["asset_id"]
    result = recommend(admin, make_incident(asset_id=critical)).get_json()["recommendation"]
    assert result["effective_severity"] == "High"

    admin.post(THREATS_URL, json={
        "threat_type": "IP Address", "threat_value": "203.0.113.9", "description": "Known bad",
        "severity": "Critical", "source": "Analyst"})
    incident = make_incident(asset_id=critical, description="Traffic to (203.0.113.9), then stopped")
    result = recommend(admin, incident).get_json()["recommendation"]
    assert result["effective_severity"] == "Critical"
    assert [threat["threat_value"] for threat in result["related_threats"]] == ["203.0.113.9"]
    # A longer address that only starts the same way is a different indicator.
    incident = make_incident(description="Traffic to 203.0.113.99")
    assert recommend(admin, incident).get_json()["recommendation"]["related_threats"] == []


def test_recommendations_respect_incident_access(admin, analyst, regular, make_incident, assert_error):
    incident = make_incident()
    assert_error(recommend(regular, incident), 403)
    assert_error(recommend(analyst, incident), 403, "assigned to you")
    admin.put(f"{INCIDENTS_URL}/{incident['incident_id']}/assign", json={"analyst_id": analyst.id})
    response = recommend(analyst, incident)
    assert response.status_code == 200
    assert response.get_json()["recommendation"]["recommended_playbooks"] == []


# Stalled response actions

def scan(caller):
    return caller.post(f"{NOTIFICATIONS_URL}/workflow-alerts/scan").get_json()["result"]


def recipients(caller):
    alerts = caller.get(f"{NOTIFICATIONS_URL}/workflow-alerts").get_json()["alerts"]
    return [alert["recipient_id"] for alert in alerts]


def test_only_the_step_that_can_proceed_causes_an_alert(
        admin, analyst, make_caller, make_playbook, add_action, run_sql):
    other = make_caller(ANALYST, "other")
    playbook = make_playbook(severity="Low")
    first = add_action(playbook, 1, analyst)
    add_action(playbook, 2, other)
    assert scan(admin)["stalled_actions"] == 0  # Not past the threshold yet.
    run_sql("UPDATE response_actions SET status_changed_at = ?", (OLD,))
    assert scan(admin)["alerts_created"] == 1
    assert scan(admin) == {"stalled_actions": 1, "unacknowledged_alerts": 0,
                           "alerts_created": 0, "duplicates_skipped": 1}
    assert recipients(admin) == [analyst.id]

    # Progress starts a new waiting period, and a second stall is reported again.
    set_status(analyst, first, "In Progress")
    assert scan(admin)["stalled_actions"] == 0
    run_sql("UPDATE response_actions SET status_changed_at = '2021-01-01' WHERE step_number = 1")
    assert scan(admin)["alerts_created"] == 1
    # Completing step 1 unblocks step 2, whose assignee becomes responsible.
    set_status(analyst, first, "Completed")
    assert scan(admin)["alerts_created"] == 1
    assert recipients(admin) == [analyst.id, analyst.id, other.id]


def test_alert_falls_back_to_the_creator_when_the_assignee_is_inactive(
        admin, analyst, make_playbook, add_action, run_sql):
    add_action(make_playbook(), 1, analyst)
    run_sql("UPDATE response_actions SET status_changed_at = ?", (OLD,))
    run_sql("UPDATE users SET account_status = 'Inactive' WHERE user_id = ?", (analyst.id,))
    scan(admin)
    assert recipients(admin) == [admin.id]


def test_error_status_codes(admin, analyst, regular, check_failures, assert_error):
    assert_error(admin.post(PLAYBOOKS_URL, json={}), 400, "Missing required fields")
    assert_error(admin.get(f"{PLAYBOOKS_URL}/recommendations"), 400, "Missing required fields")
    assert_error(admin.get(f"{PLAYBOOKS_URL}/recommendations?incident_id=x"), 400)
    assert_error(analyst.post(PLAYBOOKS_URL, json={}), 403)
    assert_error(regular.get(PLAYBOOKS_URL), 403)
    assert_error(admin.get(f"{PLAYBOOKS_URL}/999"), 404, "Playbook not found")
    assert_error(admin.get(f"{PLAYBOOKS_URL}/recommendations?incident_id=999"), 404, "Incident not found")
    assert_error(admin.put(f"{ACTIONS_URL}/999/status", json={"status": "In Progress"}), 404)
    check_failures(PLAYBOOKS_URL, "playbooks")
