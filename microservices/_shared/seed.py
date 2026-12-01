"""Deterministic records for profiling and benchmarks. Use only with temporary databases."""

from datetime import datetime, timedelta, timezone

from database.users import UserRepository

LEVELS = ("Low", "Medium", "High", "Critical")
START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def timestamp(number):
    """A fixed time that moves forward seven minutes with each record."""
    return (START + timedelta(minutes=7 * number)).isoformat(timespec="microseconds")


def insert(db, table, columns, rows):
    marks = ", ".join("?" * len(columns.split(",")))
    db.executemany(f"INSERT INTO {table} ({columns}) VALUES ({marks})", rows)


def add_users(db, count, role="REGULAR_USER", prefix="user"):
    users = UserRepository()
    department_id, role_id = users.department_id("Security"), users.role_id(role)
    # The hash has a realistic length but can never match a password.
    insert(db, "users", "full_name, username, email, password_hash, department_id, role_id, created_at", (
        (f"User Number {n}", f"{prefix}{n}", f"{prefix}{n}@example.com", "scrypt:unusable$" + "0" * 144,
         department_id, role_id, timestamp(n)) for n in range(1, count + 1)))


def asset_ip(number):
    return f"10.{number >> 16 & 255}.{number >> 8 & 255}.{number & 255}"


def add_assets(db, count):
    """Assets belong to user 1, so add a user first."""
    department_id = UserRepository().department_id("Security")
    insert(db, "assets", "asset_name, asset_type, ip_address, owner_id, department_id, criticality_level", (
        (f"Asset {n}", ("Server", "Database", "Workstation")[n % 3], asset_ip(n), 1, department_id,
         LEVELS[n % 4]) for n in range(1, count + 1)))


def add_incidents(db, count):
    """Incidents use user 1 and asset 1."""
    statuses = ("Open", "Under Investigation", "Mitigated", "Resolved", "Closed")
    insert(db, "incidents",
           "title, description, category, severity, reporter_id, asset_id, status, creation_date", (
               (f"Incident {n}", f"Details of incident {n}", "Malware", LEVELS[n % 4], 1, 1,
                statuses[n % 5], timestamp(n)) for n in range(1, count + 1)))


def cve(number):
    return f"CVE-{2000 + number % 25}-{10000 + number}"


def add_vulnerabilities(db, count):
    """Vulnerabilities use asset 1."""
    statuses = ("Open", "Under Investigation", "In Progress", "Resolved", "Closed")
    insert(db, "vulnerabilities",
           "title, description, cve_identifier, cvss_score, severity_level, affected_asset_id, "
           "discovery_source, status, creation_date", (
               (f"Vulnerability {n}", f"Details of vulnerability {n}", cve(n), (2.0, 5.0, 8.0, 9.5)[n % 4],
                LEVELS[n % 4], 1, "Scanner", statuses[n % 5], timestamp(n)) for n in range(1, count + 1)))


def add_threats(db, count):
    insert(db, "threats", "threat_type, threat_value, description, severity_level, source, date_added", (
        ("Domain", f"host-{n}.Malicious-Campaign-{n % 97}.example.com", f"Indicator {n}", LEVELS[n % 4],
         f"Threat Research Team {n % 10}", timestamp(n)) for n in range(1, count + 1)))


def add_logs(db, count, users=50):
    """Logs refer to users 1 to the given number, so add that many users first."""
    actions = ("LOGIN_SUCCESS", "LOGIN_FAILED", "ASSET_UPDATED", "INCIDENT_CREATED", "THREAT_CREATED")
    severities = ("Information", "Information", "Information", "Warning", "Error")
    insert(db, "logs",
           "user_id, actor_user_id, actor_username, action_performed, description, timestamp, "
           "severity_level, related_service", (
               (n % users + 1, n % users + 1, f"user{n % users + 1}", actions[n % 5], f"Activity {n}",
                timestamp(n), severities[n // 5 % 5], "Asset Management") for n in range(1, count + 1)))
