
import json
from pathlib import Path
from datetime import datetime, timezone


def generate_json_report(
    target,
    results,
    assessment,
    output_dir="reports",
    cve_findings=None,
    intelligence_data=None,
    software_inventory=None
):
    """
    Generate a comprehensive ARXPSI JSON security assessment report.

    Existing function calls remain compatible.
    """

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now(timezone.utc)

    results = results or []
    cve_findings = cve_findings or []
    intelligence_data = intelligence_data or {}

    # Extract software inventory from intelligence data if not supplied.
    if software_inventory is None:
        software_inventory = intelligence_data.get(
            "software_inventory", []
        )

    # Handle dictionary or list inventory structures.
    if software_inventory is None:
        software_inventory = []

    open_ports = [
        item for item in results
        if str(item.get("state", "")).upper() == "OPEN"
    ]

    filtered_ports = [
        item for item in results
        if str(item.get("state", "")).upper() == "FILTERED"
    ]

    closed_ports = [
        item for item in results
        if str(item.get("state", "")).upper() == "CLOSED"
    ]

    report = {
        "report_metadata": {
            "application": "ARXPSI Advanced Port Scanner",
            "version": "5.0",
            "report_type": "Comprehensive Security Assessment",
            "generated_at_utc": timestamp.isoformat(),
            "report_format": "JSON"
        },

        "target_information": {
            "target": target
        },

        "scan_summary": {
            "total_ports": len(results),
            "open_ports": len(open_ports),
            "filtered_ports": len(filtered_ports),
            "closed_ports": len(closed_ports)
        },

        "scan_results": {
            "all_ports": results,
            "open_ports": open_ports,
            "filtered_ports": filtered_ports,
            "closed_ports": closed_ports
        },

        "security_assessment": assessment,

        "software_inventory": software_inventory,

        "vulnerability_intelligence": {
            "total_cve_findings": len(cve_findings),
            "cve_findings": cve_findings,
            "correlation": intelligence_data.get(
                "correlation", {}
            ),
            "prioritization": intelligence_data.get(
                "prioritization", {}
            )
        },

        "vendor_security_advisories": intelligence_data.get(
            "vendor_advisories", {}
        ),

        "evidence_integrity": intelligence_data.get(
            "evidence_verification", {}
        ),

        "remediation_recommendations": intelligence_data.get(
            "remediation_recommendations", []
        ),

        "disclaimer": (
            "ARXPSI findings are security assessment results. "
            "CVE matches are potential findings and require "
            "independent verification. Vendor advisories must "
            "be checked against their official sources. "
            "Only scan systems with proper authorization."
        )
    }

    filename = timestamp.strftime(
        "arxpsi_security_report_%Y%m%d_%H%M%S.json"
    )

    filepath = output_path / filename

    with open(filepath, "w", encoding="utf-8") as file:
        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False,
            default=str
        )

    return str(filepath)
