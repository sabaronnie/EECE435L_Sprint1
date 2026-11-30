"""Profiling workload: search vulnerabilities by CVE identifier."""

import seed as data
from database import get_db, vulnerabilities
from services import vulnerabilities_management

SERVICE = "Vulnerability Management"
WORKLOAD = "50 CVE identifier searches among 20,000 vulnerabilities"
OPTIMIZATION = (
    "Run searches that start with CVE- as a range on a new cve_identifier index. Identifiers are stored in "
    "upper case and contain CVE- only at the start, so the results are the same. Sprint I checked every row "
    "with instr(lower(...))."
)


def seed(db):
    data.add_users(db, 1)
    data.add_assets(db, 1)
    data.add_vulnerabilities(db, 20000)


def sprint1_search_vulnerabilities(filters):
    columns = {
        "cve_identifier": "v.cve_identifier", "severity_level": "v.severity_level",
        "affected_asset_id": "v.affected_asset_id", "asset_name": "a.asset_name",
        "status": "v.status",
    }
    conditions = []
    values = []
    for field, value in filters.items():
        column = columns[field]
        if field in ("cve_identifier", "asset_name"):
            conditions.append(f"instr(lower({column}), lower(?)) > 0")
        else:
            conditions.append(f"{column} = ?")
        values.append(value)
    query = (vulnerabilities.VULNERABILITY_SELECT + " WHERE " + " AND ".join(conditions)
             + " ORDER BY v.vulnerability_id")
    return [dict(row) for row in get_db().execute(query, values).fetchall()]


def restore_baseline(db):
    db.execute("DROP INDEX idx_vulnerabilities_cve")
    vulnerabilities.search_vulnerabilities = sprint1_search_vulnerabilities


def run():
    return [vulnerabilities_management.search_vulnerabilities({"cve_identifier": data.cve(number)})
            for number in range(1, 20001, 400)]


def profiled_functions():
    return [vulnerabilities_management.search_vulnerabilities, vulnerabilities.search_vulnerabilities]
