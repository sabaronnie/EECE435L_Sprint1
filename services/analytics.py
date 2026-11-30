"""Security analytics over a recent period, for administrators and auditors."""

from datetime import datetime, timedelta, timezone

from database import reports
from services.reports_management import SEVERITIES, complete_counts
import validation


def security_analytics(query):
    days = validation.analytics_period(query)
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=days - 1)
    # ISO timestamps sort as text, so a plain date is a valid lower bound.
    since = start.isoformat()

    by_day = reports.incident_trend(since)
    # Days without incidents must appear as zero, or a chart would hide them.
    trend = []
    for offset in range(days):
        day = (start + timedelta(days=offset)).isoformat()
        trend.append({"date": day, "incidents": by_day.get(day, 0)})

    severities = complete_counts(reports.incident_severities(since), SEVERITIES)
    total = sum(severities.values())
    response_times = {row["severity"]: row for row in reports.resolution_times(since)}
    open_vulnerabilities = complete_counts(reports.open_vulnerabilities_by_severity(), SEVERITIES)
    return {
        "period": {"days": days, "from": since, "to": today.isoformat()},
        "incidents": {
            "total": total,
            "daily_average": round(total / days, 2),
            "trend": trend,
            "severity_distribution": {
                severity: {"count": count, "percentage": round(100 * count / total, 1) if total else 0.0}
                for severity, count in severities.items()
            },
        },
        "response_times": [response_times[severity] for severity in SEVERITIES if severity in response_times],
        "most_affected_assets": reports.most_affected_assets(since),
        "open_vulnerabilities": {
            "total": sum(open_vulnerabilities.values()), "by_severity": open_vulnerabilities,
        },
    }
