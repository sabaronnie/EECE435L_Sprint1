"""Vulnerability Management: scoring, workflow, search, prioritization, and status codes."""

from datetime import datetime, timedelta, timezone

import pytest

from database import vulnerabilities as vulnerability_table
from database.connection import prefix_range
from errors import ApiError
from service_registry import VULNERABILITIES_URL
from services import remediation, vulnerabilities_management
import validation

NOW = datetime(2026, 6, 1, tzinfo=timezone.utc)


# Validation and scoring

@pytest.mark.parametrize("score, severity", [
    (0.0, "Low"), (3.9, "Low"), (4.0, "Medium"), (6.9, "Medium"),
    (7.0, "High"), (8.9, "High"), (9.0, "Critical"), (10.0, "Critical"),
])
def test_cvss_severity_boundaries(score, severity):
    assert vulnerabilities_management.cvss_severity(score) == severity


@pytest.mark.parametrize("score", [-0.1, 10.1, True, "5", None, float("nan"), float("inf")])
def test_invalid_cvss_scores_are_rejected(score):
    with pytest.raises(ApiError, match="0.0 to 10.0"):
        validation.cvss_score({"cvss_score": score})


@pytest.mark.parametrize("value", ["", "2024-1234", "CVE-24-1234", "CVE-2024-123", "CVE-2024-12a4"])
def test_invalid_cve_identifiers_are_rejected(value):
    with pytest.raises(ApiError):
        validation.cve_identifier({"cve_identifier": value})


def test_severity_must_match_the_score():
    with pytest.raises(ApiError, match="expected Critical") as error:
        vulnerabilities_management.check_severity(9.5, "Low")
    assert error.value.code == 400


# Managing vulnerabilities

def test_unknown_asset_is_rejected(admin, assert_error):
    response = admin.post(VULNERABILITIES_URL, json={
        "title": "Test", "description": "Test", "cve_identifier": "CVE-2024-1234", "cvss_score": 5.0,
        "severity": "Medium", "affected_asset_id": 999, "discovery_source": "Scanner"})
    assert_error(response, 400, "asset does not exist")


def test_serious_vulnerability_alerts_analysts_and_the_asset_owner(admin, analyst, make_vulnerability, run_sql):
    make_vulnerability(cvss_score=9.8, severity="Critical")
    sent = run_sql("SELECT user_id FROM notifications WHERE notification_type = 'Vulnerability Alert'")
    assert sorted(row["user_id"] for row in sent) == sorted([admin.id, analyst.id])


def test_workflow_must_follow_its_order(admin, make_vulnerability, assert_error):
    path = f"{VULNERABILITIES_URL}/{make_vulnerability()['vulnerability_id']}"
    assert_error(admin.put(path, json={"status": "Resolved"}), 409, "must move from Open")
    for status in ("Under Investigation", "In Progress", "Resolved", "Closed"):
        assert admin.put(path, json={"status": status}).status_code == 200
    assert admin.get(path).get_json()["vulnerability"]["resolution_date"]
    assert_error(admin.put(path, json={"description": "New"}), 409, "Closed vulnerabilities")


def test_resolution_date_rules(admin, make_vulnerability, assert_error):
    path = f"{VULNERABILITIES_URL}/{make_vulnerability()['vulnerability_id']}"
    assert_error(admin.put(path, json={"resolution_date": "2999-01-01"}), 409, "resolved or closed")
    for status in ("Under Investigation", "In Progress"):
        admin.put(path, json={"status": status})
    response = admin.put(path, json={"status": "Resolved", "resolution_date": "2000-01-01"})
    assert_error(response, 400, "before the creation date")


def test_missing_vulnerability_raises_not_found(ctx):
    with pytest.raises(ApiError) as error:
        vulnerabilities_management.get_vulnerability(999)
    assert error.value.code == 404


@pytest.mark.parametrize("term, expected", [
    ("cve-2024-1234", ["CVE-2024-1234", "CVE-2024-12345"]),
    ("CVE-2024", ["CVE-2024-1234", "CVE-2024-12345", "CVE-2024-9999"]),
    ("2024-9", ["CVE-2024-9999"]), ("cve", ["CVE-2024-1234", "CVE-2024-12345", "CVE-2024-9999", "CVE-2025-1234"]),
    ("CVE-1999", []), ("CVE-%", []),
])
def test_cve_search_still_matches_partial_values(admin, make_asset, make_vulnerability, term, expected):
    """The indexed prefix search must match the same records as the original substring search."""
    asset_id = make_asset()["asset_id"]
    for cve in ("CVE-2024-1234", "CVE-2024-12345", "CVE-2024-9999", "CVE-2025-1234"):
        make_vulnerability(affected_asset_id=asset_id, cve_identifier=cve)
    response = admin.get(f"{VULNERABILITIES_URL}/search", query_string={"cve_identifier": term})
    assert [row["cve_identifier"] for row in response.get_json()["vulnerabilities"]] == expected


def test_cve_search_uses_its_index(run_sql):
    plan = run_sql("EXPLAIN QUERY PLAN " + vulnerability_table.VULNERABILITY_SELECT
                   + " WHERE v.cve_identifier >= ? AND v.cve_identifier < ?", prefix_range("CVE-2024-1234"))
    assert any("idx_vulnerabilities_cve" in row["detail"] for row in plan)


# Remediation recommendations

def candidate(**changes):
    return {
        "vulnerability_id": 1, "title": "Test", "cve_identifier": "CVE-2024-1234", "cvss_score": 5.0,
        "severity_level": "Medium", "status": "Open", "affected_asset_id": 1, "asset_name": "Server",
        "criticality_level": "Low", "asset_status": "Active", "active_incidents": 0,
        "creation_date": NOW.isoformat(), **changes,
    }


@pytest.mark.parametrize("changes, score, priority", [
    ({}, 30.0, "P4"),
    ({"criticality_level": "Medium"}, 37.0, "P3"),
    ({"cvss_score": 10.0}, 60.0, "P2"),
    ({"cvss_score": 10.0, "criticality_level": "Critical"}, 80.0, "P1"),
    ({"cvss_score": 0.0}, 0.0, "P4"),
    ({"cvss_score": 10.0, "criticality_level": "Critical", "active_incidents": 3,
      "creation_date": (NOW - timedelta(days=900)).isoformat()}, 100.0, "P1"),
    ({"asset_status": "Inactive"}, 15.0, "P4"),
    ({"creation_date": (NOW + timedelta(days=3)).isoformat()}, 30.0, "P4"),
])
def test_priority_rules(changes, score, priority):
    result = remediation.prioritize(candidate(**changes), NOW)
    assert (result["score"], result["priority"]) == (score, priority)
    assert result["reasons"]


def test_recommendations_are_ranked_and_leave_out_resolved_records(
        admin, analyst, make_asset, make_incident, make_vulnerability):
    critical = make_asset(criticality_level="Critical")["asset_id"]
    low = make_asset(criticality_level="Low")["asset_id"]
    make_incident(asset_id=critical)
    resolved, second, first = (
        make_vulnerability(affected_asset_id=asset_id)["vulnerability_id"] for asset_id in (low, low, critical))
    for status in ("Under Investigation", "In Progress", "Resolved"):
        admin.put(f"{VULNERABILITIES_URL}/{resolved}", json={"status": status})

    body = analyst.get(f"{VULNERABILITIES_URL}/recommendations").get_json()
    assert [row["vulnerability_id"] for row in body["recommendations"]] == [first, second]
    assert any("active incidents" in reason for reason in body["recommendations"][0]["reasons"])
    body = analyst.get(f"{VULNERABILITIES_URL}/recommendations?limit=1").get_json()
    assert body["total_unresolved"] == 2 and len(body["recommendations"]) == 1


def test_delete(admin, make_vulnerability, assert_error):
    path = f"{VULNERABILITIES_URL}/{make_vulnerability()['vulnerability_id']}"
    assert admin.delete(path).status_code == 200
    assert_error(admin.delete(path), 404)


@pytest.mark.parametrize("limit", ["0", "101", "many"])
def test_recommendation_limit_is_checked(limit):
    with pytest.raises(ApiError):
        validation.remediation_limit({"limit": limit})


def test_error_status_codes(admin, analyst, regular, check_failures, assert_error):
    assert_error(admin.post(VULNERABILITIES_URL, json={}), 400, "Missing required fields")
    assert_error(admin.get(f"{VULNERABILITIES_URL}/recommendations?limit=0"), 400)
    assert_error(analyst.post(VULNERABILITIES_URL, json={}), 403)
    assert_error(regular.get(VULNERABILITIES_URL), 403)
    assert_error(admin.get(f"{VULNERABILITIES_URL}/999"), 404, "Vulnerability not found")
    check_failures(VULNERABILITIES_URL, "vulnerabilities")
