"""Rule-based remediation priorities for unresolved vulnerabilities.

As with playbook recommendations, every score is explained and nothing is changed.
"""

from datetime import datetime, timezone

from database import vulnerabilities
import validation

CRITICALITY_POINTS = {"Low": 0, "Medium": 7, "High": 14, "Critical": 20}
# Priority, minimum score, suggested days to remediate.
PRIORITIES = (("P1", 80, 2), ("P2", 60, 7), ("P3", 35, 30), ("P4", 0, 90))


def prioritize(vulnerability, now):
    """Score one vulnerability: CVSS 60, asset criticality 20, active incidents 10, age 10."""
    score = vulnerability["cvss_score"] * 6
    reasons = [f"CVSS score {vulnerability['cvss_score']}"]
    criticality = vulnerability["criticality_level"]
    score += CRITICALITY_POINTS[criticality]
    reasons.append(f"Affects a {criticality.lower()}-criticality asset")
    if vulnerability["active_incidents"]:
        score += 10
        reasons.append(f"The asset has {vulnerability['active_incidents']} active incidents")
    age = max(0, (now - datetime.fromisoformat(vulnerability["creation_date"])).days)
    if age:
        # One point every nine days reaches the maximum after 90 days.
        score += min(10, age / 9)
        reasons.append(f"Unresolved for {age} days")
    if vulnerability["asset_status"] == "Inactive":
        score /= 2
        reasons.append("Score halved because the asset is inactive")
    score = round(score, 1)
    priority, _minimum, days = next(entry for entry in PRIORITIES if score >= entry[1])
    return {
        "vulnerability_id": vulnerability["vulnerability_id"], "title": vulnerability["title"],
        "cve_identifier": vulnerability["cve_identifier"], "severity_level": vulnerability["severity_level"],
        "status": vulnerability["status"], "asset_id": vulnerability["affected_asset_id"],
        "asset_name": vulnerability["asset_name"], "score": score, "priority": priority,
        "remediate_within_days": days, "reasons": reasons,
    }


def recommend_remediation(query):
    limit = validation.remediation_limit(query)
    now = datetime.now(timezone.utc)
    results = [prioritize(row, now) for row in vulnerabilities.get_remediation_candidates()]
    results.sort(key=lambda result: (-result["score"], result["vulnerability_id"]))
    return {"total_unresolved": len(results), "recommendations": results[:limit]}
