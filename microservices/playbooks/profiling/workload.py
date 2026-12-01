"""Profiling workload: list every playbook with its progress."""

import seed as data
from database import get_db, playbooks
from database.connection import fetch_dicts
from services import playbooks_management

SERVICE = "Security Playbook and Response Automation"
WORKLOAD = "List 3,000 playbooks that have 18,000 response actions in total"
OPTIMIZATION = (
    "Count all actions in one grouped pass and join the totals to the playbooks. Sprint I ran two counting "
    "subqueries for every playbook."
)


def seed(db):
    data.add_users(db, 1)
    data.insert(db, "playbooks",
                "playbook_name, description, incident_category, severity_level, created_by, creation_date", (
                    (f"Playbook {n}", "Response steps", "Malware", data.LEVELS[n % 4], 1, data.timestamp(n))
                    for n in range(1, 3001)))
    data.insert(db, "response_actions",
                "playbook_id, action_description, step_number, status, status_changed_at", (
                    (n, f"Step {step}", step, "Completed" if step <= n % 7 else "Pending", data.timestamp(n))
                    for n in range(1, 3001) for step in range(1, 7)))


def sprint1_get_playbooks():
    rows = get_db().execute(playbooks.PLAYBOOK_SELECT + " ORDER BY p.playbook_id").fetchall()
    return [dict(row) for row in rows]


def restore_baseline(_db):
    playbooks.get_playbooks = sprint1_get_playbooks


def run():
    return playbooks_management.list_playbooks()


def profiled_functions():
    if playbooks.get_playbooks is sprint1_get_playbooks:
        return [playbooks_management.list_playbooks, sprint1_get_playbooks]
    return [playbooks_management.list_playbooks, playbooks.get_playbooks, fetch_dicts]
