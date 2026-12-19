
import json
from pathlib import Path

from reporting.json_report import generate_json_report


def test_advanced_json_report():
    output_dir = Path("reports/test_json_validation")

    sample_results = [
        {
            "port": 8000,
            "state": "OPEN",
            "service": "HTTP-ALT",
            "product": "nginx",
            "version": "1.24.0"
        },
        {
            "port": 443,
            "state": "FILTERED",
            "service": "HTTPS"
        }
    ]

    sample_assessment = {
        "risk_score": 25,
        "risk_level": "LOW"
    }

    sample_inventory = [
        {
            "product": "nginx",
            "version": "1.24.0",
            "confidence": "HIGH"
        }
    ]

    sample_intelligence = {
        "correlation": {
            "total_correlations": 1
        },
        "prioritization": {
            "findings": []
        },
        "vendor_advisories": {
            "records": []
        },
        "evidence_verification": {
            "total_records": 2,
            "valid_records": 2,
            "invalid_records": 0
        },
        "remediation_recommendations": [
            "Verify detected software versions."
        ]
    }

    filepath = generate_json_report(
        target="127.0.0.1",
        results=sample_results,
        assessment=sample_assessment,
        output_dir=str(output_dir),
        cve_findings=[],
        intelligence_data=sample_intelligence,
        software_inventory=sample_inventory
    )

    report_path = Path(filepath)

    assert report_path.exists()

    with report_path.open("r", encoding="utf-8") as file:
        report = json.load(file)

    required_sections = [
        "report_metadata",
        "target_information",
        "scan_summary",
        "scan_results",
        "security_assessment",
        "software_inventory",
        "vulnerability_intelligence",
        "vendor_security_advisories",
        "evidence_integrity",
        "remediation_recommendations"
    ]

    for section in required_sections:
        assert section in report, f"Missing section: {section}"

    assert report["scan_summary"]["total_ports"] == 2
    assert report["scan_summary"]["open_ports"] == 1
    assert report["scan_summary"]["filtered_ports"] == 1

    assert len(report["software_inventory"]) == 1
    assert report["software_inventory"][0]["product"] == "nginx"

    assert report["evidence_integrity"]["valid_records"] == 2

    print("\nJSON report validation successful!")
    print("Generated file:", filepath)


def test_json_report_backward_compatibility():
    filepath = generate_json_report(
        target="127.0.0.1",
        results=[],
        assessment={"risk_score": 0},
        output_dir="reports/test_json_compatibility"
    )

    assert Path(filepath).exists()
