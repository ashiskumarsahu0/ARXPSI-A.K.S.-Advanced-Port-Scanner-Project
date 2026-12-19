
"""
ARXPSI - Software Inventory Reporting
Exports inventory to JSON, CSV and TXT.
"""

import csv
import json
import os
from datetime import datetime, timezone


def generate_software_reports(
    inventory_data,
    output_directory="reports"
):
    """Generate JSON, CSV and TXT inventory reports."""

    os.makedirs(output_directory, exist_ok=True)

    target = str(
        inventory_data.get("target", "unknown")
    )

    safe_target = "".join(
        char if char.isalnum() or char in "-_"
        else "_"
        for char in target
    )

    timestamp = datetime.now(
        timezone.utc
    ).strftime("%Y%m%d_%H%M%S")

    base_name = f"software_inventory_{safe_target}_{timestamp}"

    json_path = os.path.join(
        output_directory,
        base_name + ".json"
    )

    csv_path = os.path.join(
        output_directory,
        base_name + ".csv"
    )

    txt_path = os.path.join(
        output_directory,
        base_name + ".txt"
    )

    report_data = {
        "application": "ARXPSI",
        "report_type": "Software Inventory",
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),
        "target": target,
        "total_services": inventory_data.get(
            "total_services", 0
        ),
        "identified_products": inventory_data.get(
            "identified_products", 0
        ),
        "inventory": inventory_data.get(
            "inventory", []
        ),
        "disclaimer": (
            "Banner fingerprints are indicative only. "
            "They do not prove installed versions or patch status. "
            "CVE matches require vendor and patch-level verification."
        ),
    }

    # JSON report
    with open(
        json_path,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report_data,
            file,
            indent=4,
            ensure_ascii=False
        )

    # CSV report
    fields = [
        "host",
        "port",
        "protocol",
        "service",
        "product",
        "version",
        "category",
        "confidence",
        "detection_method",
        "cve_lookup_status",
        "possible_cves",
    ]

    with open(
        csv_path,
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields,
            extrasaction="ignore"
        )

        writer.writeheader()

        for item in report_data["inventory"]:

            row = dict(item)

            row["possible_cves"] = "; ".join(
                str(cve)
                for cve in item.get("possible_cves", [])
            )

            writer.writerow(row)

    # TXT report
    with open(
        txt_path,
        "w",
        encoding="utf-8"
    ) as file:

        file.write("ARXPSI - SOFTWARE INVENTORY REPORT\n")
        file.write("=" * 60 + "\n")
        file.write(f"Target: {target}\n")
        file.write(
            f"Total services: {report_data['total_services']}\n"
        )
        file.write(
            f"Identified products: "
            f"{report_data['identified_products']}\n"
        )
        file.write(
            f"Generated: {report_data['generated_at_utc']}\n"
        )
        file.write("=" * 60 + "\n")

        for item in report_data["inventory"]:

            file.write(
                f"\nPort: {item.get('port')}\n"
            )
            file.write(
                f"Protocol: {item.get('protocol')}\n"
            )
            file.write(
                f"Service: {item.get('service')}\n"
            )
            file.write(
                f"Product: {item.get('product')}\n"
            )
            file.write(
                f"Version: {item.get('version') or 'Not detected'}\n"
            )
            file.write(
                f"Confidence: {item.get('confidence')}\n"
            )
            file.write(
                f"Possible CVEs: "
                f"{item.get('possible_cves', [])}\n"
            )
            file.write("-" * 60 + "\n")

        file.write(
            "\nNote: Banner-based identification is indicative, "
            "not proof of installed software or vulnerability.\n"
        )

    return {
        "json": json_path,
        "csv": csv_path,
        "txt": txt_path,
    }
