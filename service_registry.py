"""Route prefixes and display names of the nine services.

Every service runs the same code base. Setting SERVICE_NAME to one of the keys
below makes a process serve only that service, which is how each container is
deployed. Leaving it unset serves all nine, exactly as in Sprint I.
"""

USERS_URL = "/api/RonnieSaba/users"
ASSETS_URL = "/api/RonnieSaba/assets"
INCIDENTS_URL = "/api/RonnieSaba/incidents"
THREATS_URL = "/api/TracyGhosn/threats"
LOGS_URL = "/api/TracyGhosn/logs"
REPORTS_URL = "/api/TracyGhosn/reports"
VULNERABILITIES_URL = "/api/FaridAbiDoumit/vulnerabilities"
NOTIFICATIONS_URL = "/api/FaridAbiDoumit/notifications"
PLAYBOOKS_URL = "/api/FaridAbiDoumit/playbooks"
ACTIONS_URL = "/api/FaridAbiDoumit/actions"

SERVICES = {
    "users": ("Users and Identity Management", (USERS_URL,)),
    "assets": ("Asset Management", (ASSETS_URL,)),
    "incidents": ("Incident Management", (INCIDENTS_URL,)),
    "threats": ("Threat Intelligence", (THREATS_URL,)),
    "audit_logs": ("Security Audit Logging", (LOGS_URL,)),
    "reports": ("Security Reports", (REPORTS_URL,)),
    "vulnerabilities": ("Vulnerability Management", (VULNERABILITIES_URL,)),
    "notifications": ("Notification and Alert Management", (NOTIFICATIONS_URL,)),
    "playbooks": ("Security Playbook and Response Automation", (PLAYBOOKS_URL, ACTIONS_URL)),
}


def owns_path(service, path):
    return any(path == prefix or path.startswith(prefix + "/") for prefix in SERVICES[service][1])


def service_title(path):
    """Name the service responsible for a request path, for audit records."""
    for service, (title, _prefixes) in SERVICES.items():
        if owns_path(service, path):
            return title
    return SERVICES["users"][0]
