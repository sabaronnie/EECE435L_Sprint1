"""Read-only aggregate queries used by the security reports service."""

from database.connection import fetch_dicts, get_db


def count_rows(table):
    # Callers use only fixed table names defined by the application.
    return get_db().execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def grouped_count(table, column):
    rows = get_db().execute(
        f"SELECT {column}, COUNT(*) AS count FROM {table} GROUP BY {column} ORDER BY {column}"
    ).fetchall()
    return {row[0]: row[1] for row in rows}


def incident_trend(since):
    rows = get_db().execute(
        """SELECT substr(creation_date, 1, 10) AS day, COUNT(*) FROM incidents
           WHERE creation_date >= ? GROUP BY day""", (since,),
    ).fetchall()
    return {row[0]: row[1] for row in rows}


def incident_severities(since):
    rows = get_db().execute(
        "SELECT severity, COUNT(*) FROM incidents WHERE creation_date >= ? GROUP BY severity", (since,),
    ).fetchall()
    return {row[0]: row[1] for row in rows}


def resolution_times(since):
    """Average, fastest, and slowest hours to resolve incidents created in the period."""
    return fetch_dicts(get_db().execute(
        """SELECT severity, COUNT(*) AS resolved_incidents, ROUND(AVG(hours), 2) AS average_hours,
                  ROUND(MIN(hours), 2) AS fastest_hours, ROUND(MAX(hours), 2) AS slowest_hours
           FROM (SELECT severity, (julianday(resolution_date) - julianday(creation_date)) * 24 AS hours
                 FROM incidents WHERE creation_date >= ? AND resolution_date IS NOT NULL)
           GROUP BY severity""", (since,),
    ))


def most_affected_assets(since, limit=5):
    """Assets with incidents in the period or vulnerabilities that are still unresolved."""
    return fetch_dicts(get_db().execute(
        """SELECT * FROM (
               SELECT a.asset_id, a.asset_name, a.criticality_level,
                      (SELECT COUNT(*) FROM incidents i
                       WHERE i.asset_id = a.asset_id AND i.creation_date >= ?) AS incidents,
                      (SELECT COUNT(*) FROM vulnerabilities v WHERE v.affected_asset_id = a.asset_id
                       AND v.status NOT IN ('Resolved', 'Closed')) AS open_vulnerabilities
               FROM assets a)
           WHERE incidents + open_vulnerabilities > 0
           ORDER BY incidents + open_vulnerabilities DESC, incidents DESC, asset_id LIMIT ?""",
        (since, limit),
    ))


def open_vulnerabilities_by_severity():
    rows = get_db().execute(
        """SELECT severity_level, COUNT(*) FROM vulnerabilities
           WHERE status NOT IN ('Resolved', 'Closed') GROUP BY severity_level"""
    ).fetchall()
    return {row[0]: row[1] for row in rows}


def active_incident_count():
    return get_db().execute(
        "SELECT COUNT(*) FROM incidents WHERE status NOT IN ('Resolved', 'Closed')"
    ).fetchone()[0]


def critical_threat_count():
    return get_db().execute(
        "SELECT COUNT(*) FROM threats WHERE severity_level = 'Critical'"
    ).fetchone()[0]


def critical_asset_count():
    return get_db().execute(
        "SELECT COUNT(*) FROM assets WHERE criticality_level = 'Critical'"
    ).fetchone()[0]


def recent_threats(limit=5):
    rows = get_db().execute(
        "SELECT * FROM threats ORDER BY date_added DESC, threat_id DESC LIMIT ?", (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def recent_activities(limit=5):
    rows = get_db().execute(
        """SELECT log_id, COALESCE(user_id, actor_user_id) AS user_id, actor_username,
                  action_performed, description, timestamp, severity_level, related_service
           FROM logs ORDER BY timestamp DESC, log_id DESC LIMIT ?""", (limit,),
    ).fetchall()
    return [dict(row) for row in rows]


def activity_totals():
    row = get_db().execute(
        """SELECT COUNT(*) AS total_activity_records,
                  SUM(CASE WHEN COALESCE(user_id, actor_user_id) IS NOT NULL THEN 1 ELSE 0 END)
                      AS total_user_activities,
                  SUM(CASE WHEN action_performed IN ('LOGIN_SUCCESS', 'LOGIN_FAILED') THEN 1 ELSE 0 END)
                      AS login_attempts,
                  SUM(CASE WHEN action_performed = 'LOGIN_FAILED' THEN 1 ELSE 0 END)
                      AS failed_login_attempts
           FROM logs"""
    ).fetchone()
    return {key: row[key] or 0 for key in row.keys()}


def most_performed_actions(limit=10):
    rows = get_db().execute(
        """SELECT action_performed AS action, COUNT(*) AS count FROM logs
           GROUP BY action_performed ORDER BY count DESC, action_performed LIMIT ?""", (limit,),
    ).fetchall()
    return [dict(row) for row in rows]
