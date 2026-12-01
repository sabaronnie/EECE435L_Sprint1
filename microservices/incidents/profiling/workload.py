"""Profiling workload: list every incident."""

import seed as data
from database import get_db, incidents
from database.connection import fetch_dicts
from services import incidents_management

SERVICE = "Incident Management"
WORKLOAD = "List 10,000 incidents with reporter, asset, and analyst details"
OPTIMIZATION = (
    "Build each dictionary straight from the cursor. Sprint I first kept every row in a list and then "
    "converted each one with dict(sqlite3.Row), which looks up all 16 columns by name."
)


def seed(db):
    data.add_users(db, 1)
    data.add_assets(db, 1)
    data.add_incidents(db, 10000)


def sprint1_get_incidents():
    return [dict(row) for row in get_db().execute(
        incidents.INCIDENT_SELECT + " ORDER BY i.incident_id").fetchall()]


def restore_baseline(_db):
    incidents.get_incidents = sprint1_get_incidents


def run():
    return incidents_management.list_incidents()


def profiled_functions():
    if incidents.get_incidents is sprint1_get_incidents:
        return [incidents_management.list_incidents, sprint1_get_incidents]
    return [incidents_management.list_incidents, incidents.get_incidents, fetch_dicts]
