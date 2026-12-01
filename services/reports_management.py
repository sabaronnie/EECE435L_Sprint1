"""Security report aggregation. HTTP routes are defined in app.py."""

from database import reports

SEVERITIES = ("Low", "Medium", "High", "Critical")
INCIDENT_STATUSES = ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")
VULNERABILITY_STATUSES = ("Open", "Under Investigation", "In Progress", "Resolved", "Closed")
THREAT_TYPES = ("IP Address", "Domain", "File Hash", "Malware Signature", "Other Indicators")


def complete_counts(values, categories):
    return {category: values.get(category, 0) for category in categories}


def summary_report():
    return {
        "users": reports.count_rows("users"),
        "assets": reports.count_rows("assets"),
        "open_incidents": reports.active_incident_count(),
        "critical_threats": reports.critical_threat_count(),
        "recent_security_activities": reports.recent_activities(),
    }


# Every row belongs to exactly one group, so the reports below add up the grouped
# counts for their totals instead of scanning the same table again.


def incident_report():
    by_severity = complete_counts(reports.grouped_count("incidents", "severity"), SEVERITIES)
    return {
        "total_incidents": sum(by_severity.values()),
        "incidents_by_severity": by_severity,
        "incidents_by_status": complete_counts(
            reports.grouped_count("incidents", "status"), INCIDENT_STATUSES,
        ),
    }


def asset_report():
    by_type = reports.grouped_count("assets", "asset_type")
    return {
        "total_assets": sum(by_type.values()),
        "critical_assets": reports.critical_asset_count(),
        "assets_by_type": by_type,
    }


def threat_report():
    by_severity = complete_counts(reports.grouped_count("threats", "severity_level"), SEVERITIES)
    return {
        "total_threats": sum(by_severity.values()),
        "threats_by_severity": by_severity,
        "threats_by_type": complete_counts(
            reports.grouped_count("threats", "threat_type"), THREAT_TYPES,
        ),
        "recent_threats": reports.recent_threats(),
    }


def vulnerability_report():
    by_severity = complete_counts(reports.grouped_count("vulnerabilities", "severity_level"), SEVERITIES)
    return {
        "total_vulnerabilities": sum(by_severity.values()),
        "vulnerabilities_by_severity": by_severity,
        "vulnerabilities_by_status": complete_counts(
            reports.grouped_count("vulnerabilities", "status"), VULNERABILITY_STATUSES,
        ),
        "critical_vulnerabilities": by_severity["Critical"],
    }


def activity_report():
    return {
        **reports.activity_totals(),
        "most_performed_actions": reports.most_performed_actions(),
    }
