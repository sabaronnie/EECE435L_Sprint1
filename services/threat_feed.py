"""Import indicators from an external threat-intelligence feed.

Everything in a feed is untrusted. Downloads are limited in time and size,
redirects are refused, and each entry passes the same validation as an
analyst's own indicator. Nothing received is ever requested or executed.
"""

import json
import time

from flask import current_app
import requests

from auth import ANALYST
from database import get_db, threat_enrichments, threats
from database.logs import record_activity
from errors import ApiError
from services.notifications_management import notify_role
from services.threats_management import find_threat
import validation

MAX_BYTES = 1024 * 1024
MAX_INDICATORS = 500
MAX_REPORTED_REJECTIONS = 20
TYPES = {
    "ipv4": "IP Address", "ipv6": "IP Address", "ip": "IP Address",
    "domain": "Domain", "hostname": "Domain",
    "md5": "File Hash", "sha1": "File Hash", "sha256": "File Hash", "sha512": "File Hash",
}


def feed_error(reason, *details):
    """Log the cause, but tell the client only that the feed cannot be used."""
    current_app.logger.warning("Threat feed failed: " + reason, *details)
    return ApiError("The threat intelligence feed is temporarily unavailable", 503,
                    headers={"Retry-After": "30"})


def download():
    """Return the raw indicator list, or raise a 503 error for any failure."""
    url = current_app.config["THREAT_FEED_URL"]
    api_key = current_app.config["THREAT_FEED_API_KEY"]
    timeout = current_app.config["THREAT_FEED_TIMEOUT_SECONDS"]
    if not url.startswith(("http://", "https://")) or not api_key:
        raise feed_error("THREAT_FEED_URL or THREAT_FEED_API_KEY is not configured")
    # The requests timeout applies to each read, so a slow trickle also needs a total deadline.
    deadline = time.monotonic() + timeout * 2
    content = bytearray()
    try:
        with requests.get(url, headers={"X-API-Key": api_key, "Accept": "application/json"},
                          timeout=timeout, allow_redirects=False, stream=True) as response:
            if response.status_code != 200:
                raise feed_error("HTTP status %s", response.status_code)
            for chunk in response.iter_content(8192):
                content.extend(chunk)
                if len(content) > MAX_BYTES:
                    raise feed_error("response is larger than %s bytes", MAX_BYTES)
                if time.monotonic() > deadline:
                    raise feed_error("download took too long")
    except requests.RequestException as error:
        # Only the type is logged, because the message can contain the URL.
        raise feed_error("%s", type(error).__name__) from None
    try:
        indicators = json.loads(content)["indicators"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise feed_error("response is not in the expected format") from None
    if not isinstance(indicators, list):
        raise feed_error("indicators is not a list")
    return indicators


def severity_for(confidence):
    if confidence >= 90:
        return "Critical"
    if confidence >= 70:
        return "High"
    if confidence >= 40:
        return "Medium"
    return "Low"


def normalize(item, feed_name):
    """Convert one feed entry to the project's threat format, or raise ApiError."""
    if not isinstance(item, dict):
        raise ApiError("Indicator must be an object")
    raw_type = item.get("type")
    threat_type = TYPES.get(raw_type.lower()) if isinstance(raw_type, str) else None
    if threat_type is None:
        raise ApiError("Indicator type is not supported")
    confidence = item.get("confidence")
    if type(confidence) is not int or not 0 <= confidence <= 100:
        raise ApiError("confidence must be an integer from 0 to 100")
    indicator = validation.threat_indicator({
        "threat_type": threat_type, "threat_value": item.get("value"),
        "description": item.get("description"), "severity": severity_for(confidence),
        # The source is the configured name; a feed cannot claim to be someone else.
        "source": feed_name,
    })
    enrichment = {
        "external_id": validation.text(item, "id", 100),
        "confidence": confidence, "description": indicator["description"],
    }
    return indicator, enrichment


def import_feed(actor):
    feed_name = current_app.config["THREAT_FEED_NAME"]
    # Finish the slow network work before taking the database write lock.
    items = download()
    accepted, rejected = [], []
    for position, item in enumerate(items[:MAX_INDICATORS]):
        try:
            accepted.append(normalize(item, feed_name))
        except ApiError as error:
            # Report the reason by position without repeating the untrusted value.
            rejected.append({"position": position, "reason": error.message})

    imported, enriched, urgent = 0, 0, 0
    get_db().execute("BEGIN IMMEDIATE")
    for indicator, enrichment in accepted:
        threat = threats.find_threat(indicator["threat_type"], indicator["threat_value"])
        if threat is None:
            threat = threats.insert_threat(indicator)
            imported += 1
            urgent += threat["severity_level"] in ("High", "Critical")
        else:
            # An existing record is the analysts' decision, so the feed only adds context to it.
            enriched += 1
        threat_enrichments.save_enrichment(threat["threat_id"], feed_name, enrichment)
    if urgent:
        # One summary instead of a separate alert for every imported indicator.
        notify_role(ANALYST, "New threat indicators imported",
                    f"{urgent} high or critical indicators were imported from {feed_name}",
                    "Threat Alert", "High")
    record_activity(actor, "THREAT_FEED_IMPORTED",
                    f"Feed {feed_name}: {imported} imported, {enriched} enriched, {len(rejected)} rejected",
                    related_service="Threat Intelligence")
    return {
        "feed": feed_name, "received": len(items), "imported": imported, "enriched": enriched,
        "rejected": len(rejected), "ignored_over_limit": max(0, len(items) - MAX_INDICATORS),
        "rejection_reasons": rejected[:MAX_REPORTED_REJECTIONS],
    }


def get_enrichments(threat_id):
    threat = find_threat(threat_id)
    threat["enrichments"] = threat_enrichments.get_enrichments(threat_id)
    return threat
