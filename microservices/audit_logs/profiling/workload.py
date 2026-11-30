"""Profiling workload: list every audit record."""

import seed as data
from database import get_db, logs
from database.connection import fetch_dicts
from services import audit_logging

SERVICE = "Security Audit Logging"
WORKLOAD = "List 20,000 audit records"
OPTIMIZATION = (
    "Build all records in one pass straight from the cursor and then restore preserved user IDs. Sprint I "
    "kept every row in a list and called a conversion function with dict(sqlite3.Row) for each record."
)


def seed(db):
    data.add_users(db, 50)
    data.add_logs(db, 20000)


def sprint1_log_dict(row):
    result = dict(row)
    if result.get("actor_user_id") is not None:
        result["user_id"] = result["actor_user_id"]
    return result


def sprint1_get_logs():
    rows = get_db().execute("SELECT * FROM logs ORDER BY log_id").fetchall()
    return [sprint1_log_dict(row) for row in rows]


def restore_baseline(_db):
    logs.get_logs = sprint1_get_logs


def run():
    return audit_logging.list_logs()


def profiled_functions():
    if logs.get_logs is sprint1_get_logs:
        return [sprint1_get_logs, sprint1_log_dict]
    return [logs.get_logs, logs._log_dicts, fetch_dicts]
