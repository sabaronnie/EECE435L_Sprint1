"""Flask app setup shared by the project services."""

import os
import sqlite3
import time

import click
from flask import Flask, g, jsonify, request
from flask_cors import CORS
from werkzeug.exceptions import HTTPException
from werkzeug.security import generate_password_hash

from auth import (
    ADMIN, ANALYST, AUDITOR, REGULAR, admin_required, login_required,
    incident_access_required, notification_access_required, own_notifications_required,
    own_profile_required, recent_mfa_required, registration_allowed, roles_required,
)
import config
from database import close_db, create_db_tables, get_db
from database.connection import rollback_db
from database.logs import record_activity
from errors import ApiError, database_unavailable, error_response
from rate_limit import rate_limited
import runtime
from service_registry import (
    ACTIONS_URL, ASSETS_URL, INCIDENTS_URL, LOGS_URL, NOTIFICATIONS_URL, PLAYBOOKS_URL,
    REPORTS_URL, THREATS_URL, USERS_URL, VULNERABILITIES_URL, service_title,
)
from services import (
    analytics, audit_logging, assets_management, incidents_management, mfa_management,
    notification_provider, notifications_management, playbooks_management, recommendations,
    remediation, reports_management, threat_feed, threats_management, users_management,
    vulnerabilities_management, workflow_alerts,
)


app = Flask(__name__)
app.config.from_mapping(
    MAX_CONTENT_LENGTH=16 * 1024,
    TOKEN_TTL_SECONDS=3 * 24 * 60 * 60,
    DUMMY_PASSWORD_HASH=generate_password_hash("Dummy-check-only-1!", method="scrypt"),
    **config.load_settings(),
)
origins = [origin.strip() for origin in os.environ.get("CORS_ORIGINS", "").split(",") if origin.strip()]
if origins:
    CORS(app, resources={r"/api/*": {"origins": origins}})
app.teardown_appcontext(close_db)
runtime.init_app(app)
with app.app_context():
    create_db_tables()


@app.errorhandler(ApiError)
def api_error(error):
    rollback_db()
    if error.code in (401, 403) and not request.path.startswith(USERS_URL + "/login"):
        action = "AUTHENTICATION_FAILED" if error.code == 401 else "PERMISSION_DENIED"
        try:
            record_activity(getattr(g, "actor", None), action,
                            f"HTTP {error.code}: {request.method} {request.path}", "Warning",
                            related_service=service_title(request.path))
        except sqlite3.Error:
            # The request is refused either way, so a failed audit write must not change the response.
            rollback_db()
            app.logger.exception("Request %s: could not record %s", g.get("request_id"), action)
    return error_response(error.message, error.code, error.details, error.headers)


@app.errorhandler(sqlite3.IntegrityError)
def database_error(error):
    rollback_db()
    if "UNIQUE constraint failed: threats.threat_type, threats.threat_value" in str(error):
        message = "A threat indicator with this type and value already exists"
    elif "UNIQUE constraint failed: response_actions.playbook_id, response_actions.step_number" in str(error):
        message = "Playbook already has a response action for this step number"
    elif "UNIQUE constraint failed" in str(error):
        message = "Username or email already exists"
    elif "FOREIGN KEY constraint failed" in str(error):
        if request.path.startswith(ASSETS_URL) and request.method == "DELETE":
            message = "Asset is still linked to incidents or vulnerabilities and cannot be deleted"
        elif request.path.startswith((INCIDENTS_URL, VULNERABILITIES_URL)):
            message = "A referenced user or asset is no longer available"
        elif request.path.startswith((PLAYBOOKS_URL, ACTIONS_URL)):
            message = "A referenced user or playbook is no longer available"
        else:
            message = "User is still linked to other records and cannot be deleted"
    else:
        message = "The change conflicts with a database rule"
    return error_response(message, 409)


@app.errorhandler(sqlite3.OperationalError)
def database_operation_error(error):
    """A locked or unreachable database is a temporary 503; any other database fault is a 500."""
    if not database_unavailable(error):
        return server_error(error)
    rollback_db()
    app.logger.exception("Request %s failed: database unavailable", g.get("request_id"))
    return error_response("The service is temporarily unavailable. Please try again later", 503,
                          headers={"Retry-After": "5"})


@app.errorhandler(HTTPException)
def http_error(error):
    rollback_db()
    return error_response(error.description, error.code)


@app.errorhandler(Exception)
def server_error(error):
    # Full details go only to the server log, linked to the response by its request ID.
    rollback_db()
    app.logger.error("Request %s failed", g.get("request_id"), exc_info=error)
    return error_response("An unexpected server error occurred", 500)


@app.after_request
def response_headers(response):
    if g.get("request_id"):
        response.headers["X-Request-ID"] = g.request_id
    if g.get("cache_status"):
        response.headers["X-Cache"] = g.cache_status
    response.headers.update(g.get("rate_limit_headers", {}))
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response


@app.route(USERS_URL + "/register", methods=["POST"])
@registration_allowed
def register_user():
    user = users_management.register_user(request.get_json(), g.actor)
    return jsonify(status="success", message="User registered successfully", user=user), 201


@app.route(USERS_URL + "/login", methods=["POST"])
@rate_limited("login")
def login_user():
    result = users_management.login_user(request.get_json())
    return jsonify(status="success", message="Authentication successful", **result)


@app.route(USERS_URL + "/logout", methods=["POST"])
@login_required
def logout_user():
    users_management.logout_user(g.session_id, g.actor)
    return jsonify(status="success", message="Logged out successfully")


@app.route(USERS_URL + "/mfa", methods=["GET"])
@admin_required
def get_mfa_status():
    return jsonify(status="success", mfa=mfa_management.status(g.actor))


@app.route(USERS_URL + "/mfa/enroll", methods=["POST"])
@admin_required
@rate_limited("mfa")
def enroll_mfa():
    enrollment = mfa_management.enroll(request.get_json(), g.actor)
    return jsonify(status="success", message="Add this secret to an authenticator app, then confirm a code",
                   enrollment=enrollment), 201


@app.route(USERS_URL + "/mfa/confirm", methods=["POST"])
@admin_required
@rate_limited("mfa")
def confirm_mfa():
    mfa_management.confirm(request.get_json(), g.actor, g.session_id)
    return jsonify(status="success", message="Multi-factor authentication enabled")


@app.route(USERS_URL + "/mfa/verify", methods=["POST"])
@admin_required
@rate_limited("mfa")
def verify_mfa():
    valid_for = mfa_management.verify(request.get_json(), g.actor, g.session_id)
    return jsonify(status="success", message="Multi-factor verification successful",
                   valid_for_seconds=valid_for)


@app.route(USERS_URL + "/mfa/disable", methods=["POST"])
@admin_required
@rate_limited("mfa")
def disable_mfa():
    mfa_management.disable(request.get_json(), g.actor)
    return jsonify(status="success", message="Multi-factor authentication disabled")


@app.route(USERS_URL, methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def list_users():
    return jsonify(status="success", users=users_management.list_users())


@app.route(USERS_URL + "/<username>", methods=["GET"])
@roles_required(ADMIN, AUDITOR, REGULAR)
@own_profile_required
def get_user(username):
    user = users_management.get_user(username)
    return jsonify(status="success", user=user)


@app.route(USERS_URL + "/<int:user_id>", methods=["PUT"])
@roles_required(ADMIN, REGULAR)
@own_profile_required
def update_user(user_id):
    user = users_management.update_user(user_id, request.get_json(), g.actor)
    return jsonify(status="success", message="User updated successfully", user=user)


@app.route(USERS_URL + "/<int:user_id>", methods=["DELETE"])
@admin_required
@recent_mfa_required
def delete_user(user_id):
    users_management.delete_user(user_id, g.actor)
    return jsonify(status="success", message="User deleted successfully")


@app.route(USERS_URL + "/<int:user_id>/role", methods=["PUT"])
@admin_required
@recent_mfa_required
def change_role(user_id):
    user = users_management.change_role(user_id, request.get_json(), g.actor)
    return jsonify(status="success", message="User role updated successfully", user=user)


@app.route(USERS_URL + "/<int:user_id>/status", methods=["PUT"])
@admin_required
@recent_mfa_required
def change_status(user_id):
    user = users_management.change_status(user_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Account status updated successfully", user=user)


@app.route(ASSETS_URL, methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def list_assets():
    return jsonify(status="success", assets=assets_management.list_assets())


@app.route(ASSETS_URL, methods=["POST"])
@admin_required
def create_asset():
    asset = assets_management.create_asset(request.get_json(), g.actor)
    return jsonify(status="success", message="Asset created successfully", asset=asset), 201


@app.route(ASSETS_URL + "/search", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def search_assets():
    assets = assets_management.search_assets(request.args.to_dict())
    return jsonify(status="success", assets=assets)


@app.route(ASSETS_URL + "/<int:asset_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_asset(asset_id):
    asset = assets_management.get_asset(asset_id)
    return jsonify(status="success", asset=asset)


@app.route(ASSETS_URL + "/<int:asset_id>", methods=["PUT"])
@admin_required
def update_asset(asset_id):
    asset = assets_management.update_asset(asset_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Asset updated successfully", asset=asset)


@app.route(ASSETS_URL + "/<int:asset_id>", methods=["DELETE"])
@admin_required
def delete_asset(asset_id):
    assets_management.delete_asset(asset_id, g.actor)
    return jsonify(status="success", message="Asset deleted successfully")


@app.route(INCIDENTS_URL, methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def list_incidents():
    return jsonify(status="success", incidents=incidents_management.list_incidents())


@app.route(THREATS_URL, methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def list_threats():
    return jsonify(status="success", threats=threats_management.list_threats())


@app.route(THREATS_URL, methods=["POST"])
@admin_required
def create_threat():
    threat = threats_management.create_threat(request.get_json(), g.actor)
    return jsonify(status="success", message="Threat indicator added successfully", threat=threat), 201


@app.route(THREATS_URL + "/search", methods=["GET"])
@roles_required(ADMIN, ANALYST)
def search_threats():
    return jsonify(status="success", threats=threats_management.search_threats(request.args.to_dict()))


@app.route(THREATS_URL + "/feed/import", methods=["POST"])
@admin_required
def import_threat_feed():
    result = threat_feed.import_feed(g.actor)
    return jsonify(status="success", message="Threat feed imported successfully", result=result)


@app.route(THREATS_URL + "/<int:threat_id>/enrichments", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_threat_enrichments(threat_id):
    return jsonify(status="success", threat=threat_feed.get_enrichments(threat_id))


@app.route(THREATS_URL + "/<int:threat_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_threat(threat_id):
    return jsonify(status="success", threat=threats_management.get_threat(threat_id))


@app.route(THREATS_URL + "/<int:threat_id>", methods=["PUT"])
@admin_required
def update_threat(threat_id):
    threat = threats_management.update_threat(threat_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Threat information updated successfully", threat=threat)


@app.route(THREATS_URL + "/<int:threat_id>", methods=["DELETE"])
@admin_required
def delete_threat(threat_id):
    threats_management.delete_threat(threat_id, g.actor)
    return jsonify(status="success", message="Threat indicator deleted successfully")


@app.route(LOGS_URL, methods=["POST"])
@admin_required
def create_log():
    log = audit_logging.create_log(request.get_json())
    return jsonify(status="success", message="Audit log created successfully", log=log), 201


@app.route(LOGS_URL, methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def list_logs():
    return jsonify(status="success", logs=audit_logging.list_logs())


@app.route(LOGS_URL + "/search", methods=["GET"])
@roles_required(ADMIN, AUDITOR, ANALYST)
def search_logs():
    return jsonify(status="success", logs=audit_logging.search_logs(request.args.to_dict()))


@app.route(LOGS_URL + "/user/<int:user_id>", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def get_logs_for_user(user_id):
    return jsonify(status="success", logs=audit_logging.logs_for_user(user_id))


@app.route(LOGS_URL + "/<int:log_id>", methods=["GET"])
@roles_required(ADMIN, AUDITOR, ANALYST)
def get_log(log_id):
    return jsonify(status="success", log=audit_logging.get_log(log_id))


@app.route(LOGS_URL + "/<int:log_id>", methods=["DELETE"])
@admin_required
def delete_log(log_id):
    audit_logging.delete_log(log_id, g.actor)
    return jsonify(status="success", message="Audit log deleted successfully")


@app.route(REPORTS_URL + "/summary", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def security_summary_report():
    return jsonify(status="success", report=reports_management.summary_report())


@app.route(REPORTS_URL + "/incidents", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def incident_report():
    return jsonify(status="success", report=reports_management.incident_report())


@app.route(REPORTS_URL + "/assets", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def asset_report():
    return jsonify(status="success", report=reports_management.asset_report())


@app.route(REPORTS_URL + "/threats", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def threat_report():
    return jsonify(status="success", report=reports_management.threat_report())


@app.route(REPORTS_URL + "/vulnerabilities", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def vulnerability_report():
    return jsonify(status="success", report=reports_management.vulnerability_report())


@app.route(REPORTS_URL + "/activity", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def activity_report():
    return jsonify(status="success", report=reports_management.activity_report())


@app.route(REPORTS_URL + "/analytics", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def security_analytics():
    return jsonify(status="success", report=analytics.security_analytics(request.args.to_dict()))


@app.route(VULNERABILITIES_URL, methods=["POST"])
@admin_required
def create_vulnerability():
    vulnerability = vulnerabilities_management.create_vulnerability(request.get_json(), g.actor)
    return jsonify(status="success", message="Vulnerability added successfully", vulnerability=vulnerability), 201


@app.route(VULNERABILITIES_URL, methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def list_vulnerabilities():
    return jsonify(status="success", vulnerabilities=vulnerabilities_management.list_vulnerabilities())


@app.route(VULNERABILITIES_URL + "/search", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def search_vulnerabilities():
    vulnerabilities = vulnerabilities_management.search_vulnerabilities(request.args.to_dict())
    return jsonify(status="success", vulnerabilities=vulnerabilities)


@app.route(VULNERABILITIES_URL + "/recommendations", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def recommend_remediation():
    result = remediation.recommend_remediation(request.args.to_dict())
    return jsonify(status="success", **result)


@app.route(VULNERABILITIES_URL + "/<int:vulnerability_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_vulnerability(vulnerability_id):
    vulnerability = vulnerabilities_management.get_vulnerability(vulnerability_id)
    return jsonify(status="success", vulnerability=vulnerability)


@app.route(VULNERABILITIES_URL + "/<int:vulnerability_id>", methods=["PUT"])
@roles_required(ADMIN, ANALYST)
def update_vulnerability(vulnerability_id):
    vulnerability = vulnerabilities_management.update_vulnerability(vulnerability_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Vulnerability updated successfully", vulnerability=vulnerability)


@app.route(VULNERABILITIES_URL + "/<int:vulnerability_id>", methods=["DELETE"])
@admin_required
def delete_vulnerability(vulnerability_id):
    vulnerabilities_management.delete_vulnerability(vulnerability_id, g.actor)
    return jsonify(status="success", message="Vulnerability deleted successfully")


@app.route(NOTIFICATIONS_URL, methods=["POST"])
@admin_required
def create_notification():
    notification = notifications_management.create_notification(request.get_json(), g.actor)
    return jsonify(status="success", message="Notification created successfully", notification=notification), 201


@app.route(NOTIFICATIONS_URL + "/user/<int:user_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR, REGULAR)
@own_notifications_required
def get_user_notifications(user_id):
    notifications = notifications_management.user_notifications(user_id)
    return jsonify(status="success", notifications=notifications)


@app.route(NOTIFICATIONS_URL + "/search", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def search_notifications():
    notifications = notifications_management.search_notifications(request.args.to_dict(), g.actor)
    return jsonify(status="success", notifications=notifications)


@app.route(NOTIFICATIONS_URL + "/deliveries", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def list_deliveries():
    deliveries = notification_provider.list_deliveries(request.args.to_dict())
    return jsonify(status="success", deliveries=deliveries)


@app.route(NOTIFICATIONS_URL + "/deliveries/dispatch", methods=["POST"])
@admin_required
def dispatch_deliveries():
    return jsonify(status="success", message="Pending deliveries processed",
                   result=notification_provider.dispatch(g.actor))


@app.route(NOTIFICATIONS_URL + "/deliveries/<int:delivery_id>/retry", methods=["POST"])
@admin_required
def retry_delivery(delivery_id):
    delivery = notification_provider.retry(delivery_id, g.actor)
    return jsonify(status="success", message="Delivery queued again", delivery=delivery)


@app.route(NOTIFICATIONS_URL + "/workflow-alerts", methods=["GET"])
@roles_required(ADMIN, AUDITOR)
def list_workflow_alerts():
    return jsonify(status="success", alerts=workflow_alerts.list_alerts())


@app.route(NOTIFICATIONS_URL + "/workflow-alerts/scan", methods=["POST"])
@admin_required
def scan_workflows():
    return jsonify(status="success", message="Workflow scan completed", result=workflow_alerts.scan(g.actor))


@app.route(NOTIFICATIONS_URL + "/<int:notification_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR, REGULAR)
@notification_access_required
def get_notification(notification_id):
    notification = notifications_management.get_notification(notification_id)
    return jsonify(status="success", notification=notification)


@app.route(NOTIFICATIONS_URL + "/<int:notification_id>/read", methods=["PUT"])
@roles_required(ADMIN, ANALYST, REGULAR)
@notification_access_required
def mark_notification_read(notification_id):
    notification = notifications_management.mark_read(notification_id, g.actor)
    return jsonify(status="success", message="Notification marked as read", notification=notification)


@app.route(NOTIFICATIONS_URL + "/<int:notification_id>", methods=["DELETE"])
@admin_required
def delete_notification(notification_id):
    notifications_management.delete_notification(notification_id, g.actor)
    return jsonify(status="success", message="Notification deleted successfully")


@app.route(PLAYBOOKS_URL, methods=["POST"])
@admin_required
def create_playbook():
    playbook = playbooks_management.create_playbook(request.get_json(), g.actor)
    return jsonify(status="success", message="Playbook created successfully", playbook=playbook), 201


@app.route(PLAYBOOKS_URL, methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def list_playbooks():
    return jsonify(status="success", playbooks=playbooks_management.list_playbooks())


@app.route(PLAYBOOKS_URL + "/recommendations", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def recommend_playbooks():
    result = recommendations.recommend_playbooks(request.args.to_dict(), g.actor)
    return jsonify(status="success", recommendation=result)


@app.route(PLAYBOOKS_URL + "/<int:playbook_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR)
def get_playbook(playbook_id):
    return jsonify(status="success", playbook=playbooks_management.get_playbook(playbook_id))


@app.route(PLAYBOOKS_URL + "/<int:playbook_id>/actions", methods=["POST"])
@roles_required(ADMIN, ANALYST)
def add_response_action(playbook_id):
    action = playbooks_management.add_action(playbook_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Response action added successfully", action=action), 201


@app.route(ACTIONS_URL + "/<int:action_id>/status", methods=["PUT"])
@roles_required(ADMIN, ANALYST)
def update_response_action_status(action_id):
    action = playbooks_management.update_action_status(action_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Response action updated successfully", action=action)


@app.route(PLAYBOOKS_URL + "/<int:playbook_id>", methods=["DELETE"])
@admin_required
def delete_playbook(playbook_id):
    playbooks_management.delete_playbook(playbook_id, g.actor)
    return jsonify(status="success", message="Playbook deleted successfully")


@app.route(INCIDENTS_URL, methods=["POST"])
@roles_required(ADMIN, REGULAR)
@rate_limited("incident_create")
def create_incident():
    incident = incidents_management.create_incident(request.get_json(), g.actor)
    return jsonify(status="success", message="Incident created successfully", incident=incident), 201


@app.route(INCIDENTS_URL + "/<int:incident_id>", methods=["GET"])
@roles_required(ADMIN, ANALYST, AUDITOR, REGULAR)
@incident_access_required
def get_incident(incident_id):
    incident = incidents_management.get_incident(incident_id)
    return jsonify(status="success", incident=incident)


@app.route(INCIDENTS_URL + "/<int:incident_id>/assign", methods=["PUT"])
@admin_required
def assign_incident(incident_id):
    incident = incidents_management.assign_incident(incident_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Incident assigned successfully", incident=incident)


@app.route(INCIDENTS_URL + "/<int:incident_id>/status", methods=["PUT"])
@roles_required(ADMIN, ANALYST)
@incident_access_required
def update_incident_status(incident_id):
    incident = incidents_management.update_status(incident_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Incident status updated successfully", incident=incident)


@app.route(INCIDENTS_URL + "/<int:incident_id>/notes", methods=["POST"])
@roles_required(ADMIN, ANALYST)
@incident_access_required
def add_investigation_note(incident_id):
    note = incidents_management.add_note(incident_id, request.get_json(), g.actor)
    return jsonify(status="success", message="Investigation note added successfully", note=note), 201


@app.cli.command("init-db")
def init_db_command():
    """Create missing tables without deleting existing records."""
    create_db_tables()
    click.echo("Database tables are ready.")


@app.cli.command("create-admin")
@click.option("--full-name", prompt=True)
@click.option("--username", prompt=True)
@click.option("--email", prompt=True)
@click.option("--department", prompt=True)
@click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
def create_admin(full_name, username, email, department, password):
    """Create the first administrator through a trusted local command."""
    try:
        user = users_management.create_admin(dict(
            full_name=full_name, username=username, email=email,
            department=department, password=password,
        ))
    except (ApiError, sqlite3.IntegrityError) as error:
        get_db().rollback()
        message = error.message if isinstance(error, ApiError) else "Username or email already exists"
        raise click.ClickException(message) from error
    click.echo(f"Administrator {user['username']} created.")


@app.cli.command("reset-mfa")
@click.option("--username", prompt=True)
def reset_mfa(username):
    """Remove a user's second factor through a trusted local command."""
    try:
        mfa_management.reset(username)
    except ApiError as error:
        raise click.ClickException(error.message) from error
    click.echo(f"MFA was reset for {username}.")


@app.cli.command("run-worker")
@click.option("--interval", default=30, show_default=True, type=click.IntRange(min=1),
              help="Seconds between runs.")
@click.option("--once", is_flag=True, help="Run one time and exit.")
def run_worker(interval, once):
    """Scan for stalled work and send queued external alerts."""
    while True:
        jobs = [("workflow scan", workflow_alerts.scan)]
        if app.config["NOTIFICATION_PROVIDER_ENABLED"]:
            jobs.append(("alert delivery", notification_provider.dispatch))
        for name, job in jobs:
            try:
                click.echo(f"{name}: {job()}")
            except Exception:
                # One failed run, such as a locked database, must not stop the worker.
                rollback_db()
                app.logger.exception("Worker job failed: %s", name)
        if once:
            return
        # Do not keep a database connection open while waiting.
        close_db()
        time.sleep(interval)


if __name__ == "__main__":
    app.run(port=5001)
