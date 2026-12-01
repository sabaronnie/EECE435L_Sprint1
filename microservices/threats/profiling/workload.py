"""Profiling workload: search threat indicators by part of their value."""

import seed as data
from database import get_db, threats
from services import threats_management

SERVICE = "Threat Intelligence"
WORKLOAD = "20 partial-value searches, ignoring case, among 20,000 indicators"
OPTIMIZATION = (
    "Use an escaped LIKE pattern, which compares text in place. Sprint I used instr(lower(value), "
    "lower(?)), which made a lower-case copy of every stored value."
)


def seed(db):
    data.add_threats(db, 20000)


def sprint1_search_threats(filters):
    columns = {
        "threat_type": "threat_type", "threat_value": "threat_value",
        "severity_level": "severity_level", "source": "source",
    }
    conditions = []
    values = []
    for field, value in filters.items():
        column = columns[field]
        if field in ("threat_value", "source"):
            conditions.append(f"instr(lower({column}), lower(?)) > 0")
        else:
            conditions.append(f"{column} = ?")
        values.append(value)
    query = "SELECT * FROM threats WHERE " + " AND ".join(conditions) + " ORDER BY threat_id"
    return [dict(row) for row in get_db().execute(query, values).fetchall()]


def restore_baseline(_db):
    threats.search_threats = sprint1_search_threats


def run():
    return [threats_management.search_threats({"threat_value": f"HOST-{number}.malicious"})
            for number in range(1000, 20000, 1000)] + [
                threats_management.search_threats({"threat_value": "not-present"})]


def profiled_functions():
    return [threats_management.search_threats, threats.search_threats]
