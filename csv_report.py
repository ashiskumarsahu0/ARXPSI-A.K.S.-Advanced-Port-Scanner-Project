
import csv
from pathlib import Path
from datetime import datetime


def generate_csv_report(
    results,
    output_dir="reports",
    cve_findings=None,
    software_inventory=None
):
    """
    Generate an advanced ARXPSI CSV security assessment report.

    Existing calls remain compatible.
    """

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    results = results or []
    cve_findings = cve_findings or []
    software_inventory = software_inventory or []

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filepath = output_path / f"arxpsi_scan_{timestamp}.csv"

    fields = [
        "record_type",
        "port",
        "protocol",
        "state",
        "service",
        "product",
        "version",
        "category",
        "confidence",
        "detection_method",
        "banner",
        "cve_id",
        "severity",
        "cvss_score",
        "risk_level",
        "description"
    ]

    with open(
        filepath,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            extrasaction="ignore"
        )

        writer.writeheader()

        # Network scan results
        for item in results:
            row = {
                "record_type": "SCAN_RESULT",
                **item
            }
            writer.writerow(row)

        # Software inventory
        for item in software_inventory:
            row = {
                "record_type": "SOFTWARE_INVENTORY",
                "product": item.get("product"),
                "version": item.get("version"),
                "category": item.get("category"),
                "confidence": item.get("confidence"),
                "description": item.get("description")
            }
            writer.writerow(row)

        # CVE findings
        for item in cve_findings:
            row = {
                "record_type": "CVE_FINDING",
                "cve_id": item.get("cve_id"),
                "severity": item.get("severity"),
                "cvss_score": item.get("cvss_score"),
                "risk_level": item.get("risk_level"),
                "description": item.get("description")
            }
            writer.writerow(row)

    return str(filepath)
