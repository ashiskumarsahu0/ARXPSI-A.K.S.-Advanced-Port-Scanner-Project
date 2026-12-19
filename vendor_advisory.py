
"""
ARXPSI - Vendor Advisory Manager
Phase 14.3

Maps detected products to official vendor security resources.
Creates advisory verification records.

This module does not automatically confirm vulnerability status.
"""

from urllib.parse import quote


VENDOR_ADVISORIES = {
    "nginx": {
        "vendor": "F5 / nginx",
        "url": "https://nginx.org/en/security_advisories.html",
    },
    "apache": {
        "vendor": "Apache Software Foundation",
        "url": "https://httpd.apache.org/security/vulnerabilities_24.html",
    },
    "apache http server": {
        "vendor": "Apache Software Foundation",
        "url": "https://httpd.apache.org/security/vulnerabilities_24.html",
    },
    "openssh": {
        "vendor": "OpenBSD / OpenSSH",
        "url": "https://www.openssh.com/security.html",
    },
    "microsoft iis": {
        "vendor": "Microsoft",
        "url": "https://msrc.microsoft.com/update-guide",
    },
    "redis": {
        "vendor": "Redis",
        "url": "https://redis.io/docs/latest/operate/oss_and_stack/management/security/",
    },
    "mysql": {
        "vendor": "Oracle",
        "url": "https://www.oracle.com/security-alerts/",
    },
    "postgresql": {
        "vendor": "PostgreSQL Global Development Group",
        "url": "https://www.postgresql.org/support/security/",
    },
    "mariadb": {
        "vendor": "MariaDB Foundation",
        "url": "https://mariadb.org/about/security-policy/",
    },
    "haproxy": {
        "vendor": "HAProxy Technologies",
        "url": "https://www.haproxy.org/",
    },
    "vsftpd": {
        "vendor": "vsftpd",
        "url": "https://security.appspot.com/vsftpd.html",
    },
}


def normalize_product(product):
    """Normalize product names for advisory lookup."""

    return " ".join(
        str(product or "").lower().replace("_", " ").split()
    )


def get_vendor_advisory(product):
    """
    Get an official advisory resource for a product.

    Returns None for products without a known mapping.
    """

    normalized = normalize_product(product)

    advisory = VENDOR_ADVISORIES.get(normalized)

    if not advisory:
        return None

    return {
        "product": product,
        "vendor": advisory["vendor"],
        "advisory_url": advisory["url"],
        "verification_status": "NOT_VERIFIED",
    }


def build_advisory_record(finding):
    """
    Build an advisory verification record for a finding.
    """

    product = finding.get("product", "Unknown")
    cve_id = finding.get("cve_id", "Unknown")

    advisory = get_vendor_advisory(product)

    if advisory:
        vendor_name = advisory["vendor"]
        advisory_url = advisory["advisory_url"]
        status = "OFFICIAL_SOURCE_AVAILABLE"
    else:
        vendor_name = "Unknown"
        advisory_url = None
        status = "VENDOR_SOURCE_NOT_MAPPED"

    nvd_url = finding.get("url")

    if not nvd_url and cve_id != "Unknown":
        nvd_url = (
            "https://nvd.nist.gov/vuln/detail/"
            + quote(str(cve_id), safe="-")
        )

    return {
        "cve_id": cve_id,
        "product": product,
        "version": finding.get("version"),
        "vendor": vendor_name,
        "vendor_advisory_url": advisory_url,
        "nvd_url": nvd_url,
        "verification_status": status,
        "analyst_verified": False,
        "analyst_notes": "",
    }


def verify_advisory_source(record, verified=False, notes=""):
    """
    Record an analyst's manual verification.

    verified=True must only be supplied after the analyst
    has actually reviewed the official advisory.
    """

    updated = dict(record)

    updated["analyst_verified"] = bool(verified)
    updated["analyst_notes"] = str(notes)

    updated["verification_status"] = (
        "ANALYST_VERIFIED"
        if verified
        else "NOT_VERIFIED"
    )

    return updated


def build_advisory_inventory(findings):
    """Create advisory records for a list of findings."""

    records = []

    for finding in findings:
        records.append(
            build_advisory_record(finding)
        )

    return {
        "total_records": len(records),
        "official_sources_available": sum(
            1 for record in records
            if record["vendor_advisory_url"]
        ),
        "records": records,
    }
