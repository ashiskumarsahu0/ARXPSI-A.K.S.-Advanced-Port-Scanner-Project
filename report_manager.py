
from pathlib import Path

from reporting.pdf_report import generate_pdf_report
from reporting.csv_report import generate_csv_report
from reporting.json_report import generate_json_report
from database.history import save_scan


def generate_all_reports(
    target,
    results,
    assessment,
    intelligence_data=None,
    cve_findings=None,
    software_inventory=None
):
    """
    Generate PDF, CSV and JSON security assessment reports.
    """

    safe_target = (
        str(target)
        .replace(".", "_")
        .replace(":", "_")
        .replace("/", "_")
        .replace("\\", "_")
    )

    output_dir = Path("reports") / safe_target
    output_dir.mkdir(parents=True, exist_ok=True)

    intelligence_data = intelligence_data or {}

    if software_inventory is not None:
        intelligence_data["software_inventory"] = software_inventory

    # PDF report
    pdf_path = generate_pdf_report(
        target=target,
        results=results,
        assessment=assessment,
        output_dir=str(output_dir),
        cve_findings=cve_findings,
        intelligence_data=intelligence_data
    )

    # CSV report
    csv_path = generate_csv_report(
    results=results,
    output_dir=str(output_dir),
    cve_findings=cve_findings,
    software_inventory=software_inventory
    )

    # Advanced JSON report
    json_path = generate_json_report(
        target=target,
        results=results,
        assessment=assessment,
        output_dir=str(output_dir),
        cve_findings=cve_findings,
        intelligence_data=intelligence_data,
        software_inventory=software_inventory
    )

    # Save scan history
    save_scan(target, results, assessment)

    return {
        "PDF": pdf_path,
        "CSV": csv_path,
        "JSON": json_path
    }
