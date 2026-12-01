"""Security Reports: summary reports, analytics, and status codes."""

from datetime import datetime, timedelta, timezone

import pytest

from errors import ApiError
from service_registry import REPORTS_URL
from services import analytics, reports_management
import validation


def days_ago(days, hours=0):
    moment = datetime.now(timezone.utc) - timedelta(days=days) + timedelta(hours=hours)
    return moment.isoformat(timespec="microseconds")


# Reports

@pytest.mark.parametrize("name", ["summary", "incidents", "assets", "threats", "vulnerabilities", "activity"])
def test_every_report_works_without_data(auditor, name):
    response = auditor.get(f"{REPORTS_URL}/{name}")
    assert response.status_code == 200 and response.get_json()["report"]


def test_missing_categories_are_counted_as_zero():
    counts = reports_management.complete_counts({"High": 3}, reports_management.SEVERITIES)
    assert counts == {"Low": 0, "Medium": 0, "High": 3, "Critical": 0}


def test_totals_match_the_grouped_counts(auditor, make_asset, make_incident, make_vulnerability):
    """Totals are now derived from grouped counts, so they must still equal the number of records."""
    asset_id = make_asset()["asset_id"]
    make_incident(asset_id=asset_id, severity="High")
    make_incident(asset_id=asset_id, severity="Low")
    make_vulnerability(affected_asset_id=asset_id, cvss_score=9.8, severity="Critical")
    make_vulnerability(affected_asset_id=asset_id)

    incidents = auditor.get(f"{REPORTS_URL}/incidents").get_json()["report"]
    assert incidents["total_incidents"] == 2
    assert incidents["incidents_by_severity"] == {"Low": 1, "Medium": 0, "High": 1, "Critical": 0}
    assert incidents["incidents_by_status"]["Open"] == 2

    vulnerabilities = auditor.get(f"{REPORTS_URL}/vulnerabilities").get_json()["report"]
    assert vulnerabilities["total_vulnerabilities"] == 2
    assert vulnerabilities["critical_vulnerabilities"] == 1

    assets = auditor.get(f"{REPORTS_URL}/assets").get_json()["report"]
    assert assets == {"total_assets": 1, "critical_assets": 0, "assets_by_type": {"Server": 1}}


def test_activity_report_counts_failed_logins(client, auditor):
    from service_registry import USERS_URL
    client.post(f"{USERS_URL}/login", json={"identifier": "nobody", "password": "wrong"})
    report = auditor.get(f"{REPORTS_URL}/activity").get_json()["report"]
    assert (report["login_attempts"], report["failed_login_attempts"]) == (1, 1)


# Analytics

def test_analytics_without_data_has_no_division_errors(ctx):
    report = analytics.security_analytics({"days": "7"})
    assert len(report["incidents"]["trend"]) == 7
    assert report["incidents"]["total"] == 0 and report["incidents"]["daily_average"] == 0
    assert report["incidents"]["severity_distribution"]["High"] == {"count": 0, "percentage": 0.0}
    assert report["response_times"] == [] and report["most_affected_assets"] == []


def test_analytics_aggregates_only_the_selected_period(auditor, make_asset, make_incident, run_sql):
    asset_id = make_asset()["asset_id"]
    recent, older, outside = (make_incident(asset_id=asset_id, severity=severity)["incident_id"]
                              for severity in ("High", "Low", "Critical"))
    for incident_id, days in ((recent, 0), (older, 6), (outside, 7)):
        run_sql("UPDATE incidents SET creation_date = ? WHERE incident_id = ?", (days_ago(days), incident_id))

    report = auditor.get(f"{REPORTS_URL}/analytics?days=7").get_json()["report"]["incidents"]
    assert report["total"] == 2 and report["daily_average"] == 0.29
    assert [day["incidents"] for day in report["trend"]] == [1, 0, 0, 0, 0, 0, 1]
    assert report["trend"][0]["date"] == days_ago(6)[:10]
    assert report["severity_distribution"]["High"] == {"count": 1, "percentage": 50.0}
    assert report["severity_distribution"]["Critical"]["count"] == 0


def test_analytics_calculates_response_times(auditor, make_asset, make_incident, run_sql):
    asset_id = make_asset()["asset_id"]
    for hours in (2, 5):
        incident_id = make_incident(asset_id=asset_id, severity="High")["incident_id"]
        run_sql("UPDATE incidents SET creation_date = ?, resolution_date = ? WHERE incident_id = ?",
                (days_ago(1), days_ago(1, hours), incident_id))
    make_incident(asset_id=asset_id, severity="Low")  # Unresolved incidents are not included.

    report = auditor.get(f"{REPORTS_URL}/analytics").get_json()["report"]
    assert [row["severity"] for row in report["response_times"]] == ["High"]
    row = report["response_times"][0]
    assert row["resolved_incidents"] == 2
    assert row["average_hours"] == pytest.approx(3.5, abs=0.02)
    assert row["fastest_hours"] == pytest.approx(2, abs=0.02)
    assert row["slowest_hours"] == pytest.approx(5, abs=0.02)


def test_analytics_ranks_affected_assets(auditor, make_asset, make_incident, make_vulnerability):
    busy, quiet, unaffected = (make_asset(asset_name=name)["asset_id"] for name in ("Busy", "Quiet", "None"))
    make_incident(asset_id=busy)
    make_vulnerability(affected_asset_id=busy)
    make_vulnerability(affected_asset_id=quiet)
    report = auditor.get(f"{REPORTS_URL}/analytics").get_json()["report"]
    assert [(row["asset_name"], row["incidents"], row["open_vulnerabilities"])
            for row in report["most_affected_assets"]] == [("Busy", 1, 1), ("Quiet", 0, 1)]
    assert report["open_vulnerabilities"]["total"] == 2
    assert unaffected not in [row["asset_id"] for row in report["most_affected_assets"]]


@pytest.mark.parametrize("value, valid", [
    ("1", True), ("365", True), ("0", False), ("366", False), ("-5", False), ("week", False), ("1.5", False),
])
def test_period_boundaries(value, valid):
    if valid:
        assert validation.analytics_period({"days": value}) == int(value)
    else:
        with pytest.raises(ApiError) as error:
            validation.analytics_period({"days": value})
        assert error.value.code == 400


def test_error_status_codes(admin, analyst, regular, check_failures, assert_error):
    assert_error(admin.get(f"{REPORTS_URL}/analytics?days=0"), 400, "days")
    assert_error(admin.get(f"{REPORTS_URL}/analytics?weeks=1"), 400, "Unknown fields")
    assert_error(analyst.get(f"{REPORTS_URL}/summary"), 403)
    assert_error(regular.get(f"{REPORTS_URL}/analytics"), 403)
    assert_error(admin.get(f"{REPORTS_URL}/unknown"), 404)
    check_failures(f"{REPORTS_URL}/summary", "incidents")
