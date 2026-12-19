
"""
ARXPSI - CVE Correlator
Phase 14.1

Correlates NVD CVE records with detected software inventory.
"""

from collections import defaultdict


VALID_MATCH_STATUSES = {
    "POTENTIAL_VERSION_MATCH",
    "NO_VERSION_MATCH",
    "UNVERIFIED",
}


def normalize(value):
    """Normalize text for comparison."""
    return "".join(
        char.lower()
        for char in str(value or "")
        if char.isalnum()
    )


def deduplicate_cves(cves):
    """Remove duplicate CVEs using their CVE IDs."""

    unique = {}
    unidentified = []

    for cve in cves:

        if not isinstance(cve, dict):
            continue

        cve_id = cve.get("cve_id")

        if not cve_id:
            unidentified.append(cve)
            continue

        # Keep the first occurrence of each CVE ID.
        unique.setdefault(cve_id.upper(), cve)

    return list(unique.values()) + unidentified


def correlate_inventory(inventory_data):
    """
    Correlate software inventory with possible CVE records.

    Args:
        inventory_data: Result from build_software_inventory().

    Returns:
        Dictionary containing correlated findings and summary.
    """

    inventory = inventory_data.get("inventory", [])

    correlated = []
    grouped = defaultdict(list)

    for software in inventory:

        product = software.get("product", "Unknown")
        version = software.get("version")
        port = software.get("port")
        service = software.get("service")

        cves = deduplicate_cves(
            software.get("possible_cves", [])
        )

        for cve in cves:

            match_status = cve.get(
                "match_status",
                "UNVERIFIED"
            )

            if match_status not in VALID_MATCH_STATUSES:
                match_status = "UNVERIFIED"

            cve_id = cve.get("cve_id", "Unknown")

            finding = {
                "cve_id": cve_id,
                "host": software.get("host"),
                "port": port,
                "protocol": software.get("protocol"),
                "service": service,
                "product": product,
                "version": version,
                "cvss_score": cve.get("cvss_score"),
                "severity": cve.get("severity", "Unknown"),
                "match_status": match_status,
                "description": cve.get("description", ""),
                "url": cve.get("url", ""),
                "match_explanation": cve.get(
                    "match_explanation", ""
                ),
                "confidence": software.get("confidence", "LOW"),
                "evidence": software.get("evidence"),
            }

            correlated.append(finding)

            key = (
                normalize(product),
                normalize(version),
                cve_id.upper()
            )

            grouped[key].append(finding)

    # Remove duplicate findings across inventory entries.
    unique_findings = []
    seen = set()

    for finding in correlated:

        key = (
            finding.get("cve_id", "").upper(),
            normalize(finding.get("product")),
            normalize(finding.get("version")),
            finding.get("port"),
        )

        if key in seen:
            continue

        seen.add(key)
        unique_findings.append(finding)

    return {
        "target": inventory_data.get("target"),
        "total_findings": len(unique_findings),
        "potential_matches": sum(
            1 for item in unique_findings
            if item["match_status"] == "POTENTIAL_VERSION_MATCH"
        ),
        "no_version_match": sum(
            1 for item in unique_findings
            if item["match_status"] == "NO_VERSION_MATCH"
        ),
        "unverified": sum(
            1 for item in unique_findings
            if item["match_status"] == "UNVERIFIED"
        ),
        "findings": unique_findings,
    }


def correlate_cve_records(inventory_data):
    """Public alias for inventory correlation."""
    return correlate_inventory(inventory_data)
