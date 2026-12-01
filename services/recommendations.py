"""Rule-based playbook recommendations for incidents.

Every point in a score comes with a written reason, so an analyst can check a
suggestion before acting on it. Recommendations never change any record.
"""

import re

from auth import check_incident_access
from database import assets, playbooks, threats
from services.incidents_management import find_incident
import validation

LEVELS = ("Low", "Medium", "High", "Critical")
MAX_PLAYBOOKS = 5
# Words that appear in many categories and so say nothing about the type of incident.
COMMON_WORDS = {"and", "or", "of", "the", "attack", "incident", "security", "response"}


def words(text):
    return set(re.findall(r"[a-z0-9]+", text.lower())) - COMMON_WORDS


def incident_context(incident):
    """Raise the incident's severity when its asset or known indicators make it more serious."""
    level = LEVELS.index(incident["severity"])
    reasons = []
    asset = assets.get_asset_by_id(incident["asset_id"]) if incident["asset_id"] else None
    if asset is not None and asset["criticality_level"] == "Critical" and level < len(LEVELS) - 1:
        level += 1
        reasons.append(f"Raised one level because {asset['asset_name']} is a critical asset")
    # Remove surrounding punctuation, so "203.0.113.9," still matches its indicator.
    text = " ".join(token.strip(".,;:!?()[]{}<>\"'") for token
                    in f"{incident['title']} {incident['description']}".split())
    related = threats.threats_mentioned_in(text + " " + text.lower())
    if related:
        highest = max(LEVELS.index(threat["severity_level"]) for threat in related)
        if highest > level:
            level = highest
            reasons.append(f"Raised to {LEVELS[level]} because of a related threat indicator")
    return LEVELS[level], reasons, related


def score_playbook(playbook, category, severity):
    """Score a playbook from 0 to 100. A playbook for another category always scores 0."""
    category_words, playbook_words = words(category), words(playbook["incident_category"])
    if playbook["incident_category"].strip().lower() == category.strip().lower():
        score, reasons = 60, [f"Same incident category: {category}"]
    elif category_words & playbook_words:
        shared = sorted(category_words & playbook_words)
        overlap = len(shared) / len(category_words | playbook_words)
        score, reasons = round(45 * overlap), [f"Similar incident category: {', '.join(shared)}"]
    else:
        return 0, []
    distance = LEVELS.index(playbook["severity_level"]) - LEVELS.index(severity)
    if distance == 0:
        score += 30
        reasons.append(f"Designed for {severity} severity")
    elif distance == 1:
        score += 15
        reasons.append(f"Designed for {playbook['severity_level']} severity, one level above the effective severity")
    elif distance == -1:
        score += 10
        reasons.append(f"Designed for {playbook['severity_level']} severity, one level below the effective severity")
    if playbook["action_count"]:
        score += 10
        reasons.append(f"Has {playbook['action_count']} response steps defined")
    return score, reasons


def recommend_playbooks(query, actor):
    incident = find_incident(validation.playbook_recommendation(query))
    check_incident_access(incident, actor)
    severity, context, related = incident_context(incident)
    results = []
    for playbook in playbooks.get_playbooks():
        score, reasons = score_playbook(playbook, incident["category"], severity)
        if score:
            results.append({
                "playbook_id": playbook["playbook_id"], "playbook_name": playbook["playbook_name"],
                "incident_category": playbook["incident_category"],
                "severity_level": playbook["severity_level"], "score": score, "reasons": reasons,
            })
    results.sort(key=lambda result: (-result["score"], result["playbook_id"]))
    return {
        "incident_id": incident["incident_id"], "category": incident["category"],
        "reported_severity": incident["severity"], "effective_severity": severity,
        "severity_reasons": context,
        "related_threats": [
            {key: threat[key] for key in ("threat_id", "threat_type", "threat_value", "severity_level")}
            for threat in related
        ],
        "recommended_playbooks": results[:MAX_PLAYBOOKS],
    }
