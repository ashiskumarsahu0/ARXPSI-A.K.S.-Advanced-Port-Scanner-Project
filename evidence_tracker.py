
"""
ARXPSI - Evidence Tracker
Phase 14.4

Stores security findings with SHA-256 integrity hashes.

The tracker records evidence for analyst review.
It does not establish chain-of-custody certification.
"""

import hashlib
import json
import os

from datetime import datetime, timezone


DEFAULT_EVIDENCE_FILE = "evidence/arxpsi_evidence.json"


def current_timestamp():
    """Return an ISO-8601 UTC timestamp."""

    return datetime.now(
        timezone.utc
    ).isoformat()


def canonical_json(data):
    """Serialize data consistently for hashing."""

    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def calculate_hash(data):
    """Calculate SHA-256 hash of a record."""

    content = canonical_json(data).encode("utf-8")

    return hashlib.sha256(content).hexdigest()


def create_evidence_record(
    finding,
    scan_id=None,
    analyst="ARXPSI"
):
    """
    Create an evidence record from a vulnerability finding.
    """

    evidence = {
        "scan_id": scan_id,
        "recorded_at": current_timestamp(),
        "analyst": analyst,
        "host": finding.get("host"),
        "port": finding.get("port"),
        "protocol": finding.get("protocol"),
        "service": finding.get("service"),
        "product": finding.get("product"),
        "version": finding.get("version"),
        "cve_id": finding.get("cve_id"),
        "cvss_score": finding.get("cvss_score"),
        "severity": finding.get("severity"),
        "match_status": finding.get("match_status"),
        "priority": finding.get("priority"),
        "priority_score": finding.get("priority_score"),
        "confidence": finding.get("confidence"),
        "detection_method": finding.get("detection_method"),
        "banner_evidence": finding.get("evidence"),
        "description": finding.get("description"),
        "nvd_url": finding.get("url"),
        "analyst_notes": "",
    }

    evidence["sha256"] = calculate_hash(evidence)

    return evidence


def verify_evidence_record(record):
    """Verify whether the stored record matches its SHA-256 hash."""

    if not isinstance(record, dict):
        return False

    stored_hash = record.get("sha256")

    if not isinstance(stored_hash, str):
        return False

    original = {
        key: value
        for key, value in record.items()
        if key != "sha256"
    }

    calculated_hash = calculate_hash(original)

    return stored_hash == calculated_hash


def load_evidence(filepath=DEFAULT_EVIDENCE_FILE):
    """Load existing evidence records."""

    if not os.path.exists(filepath):
        return []

    try:
        with open(
            filepath,
            "r",
            encoding="utf-8"
        ) as file:

            data = json.load(file)

        if not isinstance(data, dict):
            raise ValueError("Invalid evidence file structure")

        records = data.get("records", [])

        if not isinstance(records, list):
            raise ValueError("Evidence records must be a list")

        return records

    except (OSError, json.JSONDecodeError, ValueError) as error:
        raise ValueError(
            f"Unable to load evidence file: {error}"
        ) from error


def save_evidence(
    records,
    filepath=DEFAULT_EVIDENCE_FILE
):
    """Save evidence records to JSON."""

    directory = os.path.dirname(filepath)

    if directory:
        os.makedirs(directory, exist_ok=True)

    document = {
        "application": "ARXPSI",
        "format_version": "1.0",
        "updated_at": current_timestamp(),
        "total_records": len(records),
        "records": records,
    }

    temporary_path = filepath + ".tmp"

    try:
        with open(
            temporary_path,
            "w",
            encoding="utf-8"
        ) as file:

            json.dump(
                document,
                file,
                indent=4,
                ensure_ascii=False
            )

        os.replace(temporary_path, filepath)

    except OSError:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)
        raise

    return filepath


def record_evidence(
    finding,
    filepath=DEFAULT_EVIDENCE_FILE,
    scan_id=None,
    analyst="ARXPSI"
):
    """
    Create and persist a new evidence record.

    Existing records are retained.
    """

    records = load_evidence(filepath)

    record = create_evidence_record(
        finding=finding,
        scan_id=scan_id,
        analyst=analyst
    )

    records.append(record)

    saved_path = save_evidence(
        records,
        filepath
    )

    return {
        "record": record,
        "filepath": saved_path,
        "total_records": len(records),
    }


def verify_evidence_file(filepath=DEFAULT_EVIDENCE_FILE):
    """
    Verify every evidence record in a saved file.

    Returns verification results for analyst review.
    """

    records = load_evidence(filepath)

    results = []

    for index, record in enumerate(records):

        results.append({
            "record_number": index + 1,
            "cve_id": record.get("cve_id"),
            "valid": verify_evidence_record(record),
        })

    return {
        "total_records": len(results),
        "valid_records": sum(
            1 for item in results if item["valid"]
        ),
        "invalid_records": sum(
            1 for item in results if not item["valid"]
        ),
        "results": results,
    }
