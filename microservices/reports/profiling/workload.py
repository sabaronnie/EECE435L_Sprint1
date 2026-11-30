"""Profiling workload: generate the grouped security reports."""

import seed as data
from database import get_db, reports
from services import reports_management
from services.reports_management import (
    INCIDENT_STATUSES, SEVERITIES, THREAT_TYPES, VULNERABILITY_STATUSES, complete_counts,
)

SERVICE = "Security Reports"
WORKLOAD = (
    "Generate the incident, asset, threat, and vulnerability reports from 30,000 incidents, "
    "20,000 assets, 20,000 threats, and 30,000 vulnerabilities"
)
OPTIMIZATION = (
    "Add up the grouped counts to get each total, and read the critical vulnerability count from its "
    "group. Sprint I ran separate COUNT queries for numbers it had already calculated."
)


def seed(db):
    data.add_users(db, 1)
    data.add_assets(db, 20000)
    data.add_incidents(db, 30000)
    data.add_threats(db, 20000)
    data.add_vulnerabilities(db, 30000)


def critical_vulnerability_count():
    return get_db().execute(
        "SELECT COUNT(*) FROM vulnerabilities WHERE severity_level = 'Critical'"
    ).fetchone()[0]


def incident_report():
    return {
        "total_incidents": reports.count_rows("incidents"),
        "incidents_by_severity": complete_counts(reports.grouped_count("incidents", "severity"), SEVERITIES),
        "incidents_by_status": complete_counts(
            reports.grouped_count("incidents", "status"), INCIDENT_STATUSES,
        ),
    }


def asset_report():
    return {
        "total_assets": reports.count_rows("assets"),
        "critical_assets": reports.critical_asset_count(),
        "assets_by_type": reports.grouped_count("assets", "asset_type"),
    }


def threat_report():
    return {
        "total_threats": reports.count_rows("threats"),
        "threats_by_severity": complete_counts(
            reports.grouped_count("threats", "severity_level"), SEVERITIES,
        ),
        "threats_by_type": complete_counts(
            reports.grouped_count("threats", "threat_type"), THREAT_TYPES,
        ),
        "recent_threats": reports.recent_threats(),
    }


def vulnerability_report():
    return {
        "total_vulnerabilities": reports.count_rows("vulnerabilities"),
        "vulnerabilities_by_severity": complete_counts(
            reports.grouped_count("vulnerabilities", "severity_level"), SEVERITIES,
        ),
        "vulnerabilities_by_status": complete_counts(
            reports.grouped_count("vulnerabilities", "status"), VULNERABILITY_STATUSES,
        ),
        "critical_vulnerabilities": critical_vulnerability_count(),
    }


def restore_baseline(_db):
    for function in (incident_report, asset_report, threat_report, vulnerability_report):
        setattr(reports_management, function.__name__, function)


def run():
    return [
        reports_management.incident_report(), reports_management.asset_report(),
        reports_management.threat_report(), reports_management.vulnerability_report(),
    ]


def profiled_functions():
    return [
        reports_management.incident_report, reports_management.asset_report,
        reports_management.threat_report, reports_management.vulnerability_report,
    ]
