
"""
ARXPSI - Risk Prioritizer
Phase 14.2

Prioritizes correlated vulnerability findings.

The ARXPSI priority score is a project-defined heuristic.
It is not a replacement for CVSS.
"""


def safe_score(value):
    """Convert CVSS score to a safe numeric value."""

    try:
        score = float(value)

        if 0 <= score <= 10:
            return score

    except (TypeError, ValueError):
        pass

    return None


def calculate_priority(finding):
    """
    Calculate an ARXPSI priority score from 0 to 100.

    Unverified findings are never presented as confirmed
    vulnerabilities.
    """

    match_status = finding.get(
        "match_status",
        "UNVERIFIED"
    )

    cvss = safe_score(
        finding.get("cvss_score")
    )

    confidence = str(
        finding.get("confidence", "LOW")
    ).upper()

    if match_status == "NO_VERSION_MATCH":
        return {
            "priority_score": 0,
            "priority": "INFORMATIONAL",
            "reason": "Detected version is outside the listed range.",
        }

    if match_status != "POTENTIAL_VERSION_MATCH":
        return {
            "priority_score": 0,
            "priority": "UNVERIFIED",
            "reason": "Insufficient evidence for vulnerability prioritization.",
        }

    if cvss is None:
        return {
            "priority_score": 0,
            "priority": "NEEDS_REVIEW",
            "reason": "CVSS score is unavailable.",
        }

    # Convert CVSS 0-10 into ARXPSI 0-100.
    score = round(cvss * 10)

    # Reduce confidence where software fingerprinting is weak.
    if confidence == "MEDIUM":
        score = round(score * 0.8)

    elif confidence == "LOW":
        score = round(score * 0.5)

    score = max(0, min(score, 100))

    if score >= 90:
        priority = "CRITICAL"
    elif score >= 70:
        priority = "HIGH"
    elif score >= 40:
        priority = "MEDIUM"
    elif score > 0:
        priority = "LOW"
    else:
        priority = "INFORMATIONAL"

    return {
        "priority_score": score,
        "priority": priority,
        "reason": (
            "Potential version match prioritized using CVSS "
            "and fingerprint confidence."
        ),
    }


def prioritize_findings(correlated_data):
    """
    Add priority information to correlated findings.
    """

    prioritized = []

    for finding in correlated_data.get("findings", []):

        result = calculate_priority(finding)

        updated = {
            **finding,
            **result,
        }

        prioritized.append(updated)

    priority_order = {
        "CRITICAL": 0,
        "HIGH": 1,
        "MEDIUM": 2,
        "LOW": 3,
        "NEEDS_REVIEW": 4,
        "UNVERIFIED": 5,
        "INFORMATIONAL": 6,
    }

    prioritized.sort(
        key=lambda item: (
            priority_order.get(
                item.get("priority"),
                99
            ),
            -item.get("priority_score", 0),
        )
    )

    return {
        "target": correlated_data.get("target"),
        "total_findings": len(prioritized),
        "critical": sum(
            1 for item in prioritized
            if item["priority"] == "CRITICAL"
        ),
        "high": sum(
            1 for item in prioritized
            if item["priority"] == "HIGH"
        ),
        "medium": sum(
            1 for item in prioritized
            if item["priority"] == "MEDIUM"
        ),
        "low": sum(
            1 for item in prioritized
            if item["priority"] == "LOW"
        ),
        "findings": prioritized,
        "scoring_note": (
            "ARXPSI priority score is a project-defined heuristic, "
            "not an official CVSS score."
        ),
    }
