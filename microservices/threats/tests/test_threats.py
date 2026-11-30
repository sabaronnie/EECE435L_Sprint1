"""Threat Intelligence: indicators, the external feed, and status codes."""

import pytest

from errors import ApiError
from mock_services.threat_feed import create_app
from service_registry import THREATS_URL
from services import threat_feed, threats_management
import validation

API_KEY = "test-feed-key"


def threat_data(**changes):
    return {
        "threat_type": "Domain", "threat_value": "bad.example.com", "description": "Phishing site",
        "severity": "Medium", "source": "Analyst", **changes,
    }


# Validation

@pytest.mark.parametrize("threat_type, value", [
    ("IP Address", "300.1.1.1"), ("IP Address", "fe80::1%eth0"), ("Domain", "localhost"),
    ("Domain", "-bad.example.com"), ("Domain", "<script>.com"), ("File Hash", "a" * 31),
    ("File Hash", "g" * 32),
])
def test_invalid_indicator_values_are_rejected(threat_type, value):
    with pytest.raises(ApiError) as error:
        validation.threat_indicator(threat_data(threat_type=threat_type, threat_value=value))
    assert error.value.code == 400


@pytest.mark.parametrize("threat_type, value, expected", [
    ("Domain", "BAD.Example.COM.", "bad.example.com"), ("File Hash", "A" * 64, "a" * 64),
    ("IP Address", "2001:0DB8::0001", "2001:db8::1"),
])
def test_indicator_values_are_normalized(threat_type, value, expected):
    data = validation.threat_indicator(threat_data(threat_type=threat_type, threat_value=value))
    assert data["threat_value"] == expected


# Managing indicators

def test_create_update_and_delete(admin, assert_error):
    response = admin.post(THREATS_URL, json=threat_data())
    assert response.status_code == 201
    path = f"{THREATS_URL}/{response.get_json()['threat']['threat_id']}"
    response = admin.put(path, json={"severity": "High"})
    assert response.get_json()["threat"]["severity_level"] == "High"
    assert_error(admin.put(path, json={}), 400, "at least one")
    assert admin.delete(path).status_code == 200
    assert_error(admin.get(path), 404)


def test_duplicate_indicator_is_a_conflict(admin, assert_error):
    assert admin.post(THREATS_URL, json=threat_data()).status_code == 201
    response = admin.post(THREATS_URL, json=threat_data(threat_value="BAD.example.com"))
    assert_error(response, 409, "already exists")


def test_serious_indicators_alert_every_analyst(admin, analyst, run_sql):
    admin.post(THREATS_URL, json=threat_data(severity="Critical"))
    sent = run_sql("SELECT user_id FROM notifications WHERE notification_type = 'Threat Alert'")
    assert sent == [{"user_id": analyst.id}]


@pytest.mark.parametrize("term, matches", [
    ("50%_OFF\\x", True), ("50%", True), ("%_", True), ("off\\", True), ("50_", False), ("5%x", False),
])
def test_search_treats_wildcards_as_ordinary_text(admin, term, matches):
    """The LIKE search must match the same records that instr(lower(...)) matched."""
    admin.post(THREATS_URL, json=threat_data(threat_type="Other Indicators", threat_value="50%_off\\X"))
    response = admin.get(f"{THREATS_URL}/search", query_string={"threat_value": term})
    assert bool(response.get_json()["threats"]) == matches


def test_missing_threat_raises_not_found(ctx):
    with pytest.raises(ApiError) as error:
        threats_management.get_threat(999)
    assert error.value.code == 404


# External feed

@pytest.fixture
def feed(app, serve):
    server = create_app(API_KEY)
    server.config["DELAY_SECONDS"] = 1
    app.config.update(THREAT_FEED_URL=serve(server) + "/v1/indicators", THREAT_FEED_API_KEY=API_KEY,
                      THREAT_FEED_NAME="Mock Feed", THREAT_FEED_TIMEOUT_SECONDS=0.5)
    return server


def test_feed_import_normalizes_and_attributes_indicators(admin, analyst, feed, run_sql):
    response = admin.post(f"{THREATS_URL}/feed/import")
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert (result["received"], result["imported"], result["rejected"]) == (8, 4, 4)
    assert [item["position"] for item in result["rejection_reasons"]] == [4, 5, 6, 7]
    assert "<script>" not in response.get_data(as_text=True)

    found = {row["threat_value"]: row for row in admin.get(THREATS_URL).get_json()["threats"]}
    assert set(found) == {"203.0.113.66", "login-update.example.com", "a" * 64, "2001:db8::bad"}
    assert {row["source"] for row in found.values()} == {"Mock Feed"}
    assert found["203.0.113.66"]["severity_level"] == "Critical"
    # Several urgent indicators cause one summary, not one alert each.
    assert len(run_sql("SELECT * FROM notifications WHERE user_id = ?", (analyst.id,))) == 1


def test_feed_enriches_existing_records_without_changing_them(admin, feed):
    created = admin.post(THREATS_URL, json=threat_data(
        threat_type="IP Address", threat_value="203.0.113.66", severity="Low")).get_json()["threat"]
    result = admin.post(f"{THREATS_URL}/feed/import").get_json()["result"]
    assert (result["imported"], result["enriched"]) == (3, 1)
    path = f"{THREATS_URL}/{created['threat_id']}"
    assert admin.get(path).get_json()["threat"] == created
    enrichments = admin.get(f"{path}/enrichments").get_json()["threat"]["enrichments"]
    assert [(row["feed_name"], row["external_id"], row["confidence"]) for row in enrichments] == [
        ("Mock Feed", "feed-001", 95)]


def test_feed_import_can_be_repeated_safely(admin, feed, run_sql):
    admin.post(f"{THREATS_URL}/feed/import")
    result = admin.post(f"{THREATS_URL}/feed/import").get_json()["result"]
    assert (result["imported"], result["enriched"]) == (0, 4)
    assert run_sql("SELECT COUNT(*) AS total FROM threat_enrichments") == [{"total": 4}]


@pytest.mark.parametrize("mode", ["error", "timeout", "malformed", "oversized", "redirect"])
def test_feed_failures_return_503_and_change_nothing(admin, feed, run_sql, assert_error, mode):
    feed.config["MODE"] = mode
    response = admin.post(f"{THREATS_URL}/feed/import")
    assert_error(response, 503, "feed is temporarily unavailable")
    assert response.headers["Retry-After"] == "30"
    assert API_KEY not in response.get_data(as_text=True)
    assert run_sql("SELECT * FROM threats") == []


@pytest.mark.parametrize("changes", [
    {"THREAT_FEED_API_KEY": "wrong"}, {"THREAT_FEED_API_KEY": ""}, {"THREAT_FEED_URL": ""},
    {"THREAT_FEED_URL": "file:///etc/passwd"}, {"THREAT_FEED_URL": "http://127.0.0.1:1/"},
])
def test_feed_configuration_problems_return_503(app, admin, feed, assert_error, changes):
    app.config.update(changes)
    assert_error(admin.post(f"{THREATS_URL}/feed/import"), 503)


@pytest.mark.parametrize("confidence, severity", [
    (0, "Low"), (39, "Low"), (40, "Medium"), (69, "Medium"),
    (70, "High"), (89, "High"), (90, "Critical"), (100, "Critical"),
])
def test_confidence_boundaries(confidence, severity):
    assert threat_feed.severity_for(confidence) == severity


@pytest.mark.parametrize("item", [
    None, "text", {}, {"type": ["ipv4"], "value": "192.0.2.1"},
    {"id": "1", "type": "ipv4", "value": "192.0.2.1", "confidence": True, "description": "x"},
    {"id": 5, "type": "ipv4", "value": "192.0.2.1", "confidence": 5, "description": "x"},
    {"id": "1", "type": "ipv4", "value": None, "confidence": 5, "description": "x"},
])
def test_malformed_feed_entries_are_rejected(item):
    with pytest.raises(ApiError):
        threat_feed.normalize(item, "Mock Feed")


def test_error_status_codes(admin, analyst, regular, check_failures, assert_error):
    assert_error(admin.post(THREATS_URL, json=threat_data(severity="Extreme")), 400, "Invalid severity")
    assert_error(regular.get(THREATS_URL), 403)
    assert_error(analyst.post(f"{THREATS_URL}/feed/import"), 403)
    assert_error(admin.get(f"{THREATS_URL}/999/enrichments"), 404)
    check_failures(THREATS_URL, "threats")
