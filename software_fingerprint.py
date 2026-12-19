
"""
ARXPSI - Software Fingerprinting Engine
Phase 15: Advanced Fingerprinting

Identifies software products and versions from service banners.
HTTP protocol versions are never treated as software versions.
"""

import re


# ==========================================
# SOFTWARE FINGERPRINT DATABASE
# ==========================================

SOFTWARE_PATTERNS = [
    {
        "product": "OpenSSH",
        "category": "SSH Server",
        "pattern": r"OpenSSH[_/\s-]*([0-9]+(?:\.[0-9]+)+[a-zA-Z0-9._-]*)",
    },
    {
        "product": "nginx",
        "category": "Web Server",
        "pattern": r"\bnginx[/\s]+([0-9]+(?:\.[0-9]+)+[a-zA-Z0-9._-]*)",
    },
    {
        "product": "Apache HTTP Server",
        "category": "Web Server",
        "pattern": r"\bApache(?:/|[- ]HTTPD[/ ]?)([0-9]+(?:\.[0-9]+)+[a-zA-Z0-9._-]*)",
    },
    {
        "product": "Microsoft IIS",
        "category": "Web Server",
        "pattern": r"\bMicrosoft-IIS/([0-9]+(?:\.[0-9]+)*)",
    },
    {
        "product": "LiteSpeed",
        "category": "Web Server",
        "pattern": r"\bLiteSpeed(?:[/ ]+([0-9]+(?:\.[0-9]+)*))?",
    },
    {
        "product": "lighttpd",
        "category": "Web Server",
        "pattern": r"\blighttpd[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
    {
        "product": "Caddy",
        "category": "Web Server",
        "pattern": r"\bCaddy[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
    {
        "product": "vsftpd",
        "category": "FTP Server",
        "pattern": r"\bvsftpd[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
    {
        "product": "ProFTPD",
        "category": "FTP Server",
        "pattern": r"\bProFTPD[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
    {
        "product": "Redis",
        "category": "Database",
        "pattern": r"\bredis[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
    {
        "product": "HAProxy",
        "category": "Load Balancer",
        "pattern": r"\bHAProxy[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
    {
        "product": "Postfix",
        "category": "Mail Server",
        "pattern": r"\bPostfix[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
    {
        "product": "Exim",
        "category": "Mail Server",
        "pattern": r"\bExim[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
    {
        "product": "OpenSSL",
        "category": "Cryptographic Library",
        "pattern": r"\bOpenSSL[/ ]+([0-9]+(?:\.[0-9]+)+[a-zA-Z0-9._-]*)",
    },
    {
        "product": "PHP",
        "category": "Application Runtime",
        "pattern": r"\bPHP[/ ]+([0-9]+(?:\.[0-9]+)+)",
    },
]


# ==========================================
# HTTP PROTOCOL VERSION FILTER
# ==========================================

HTTP_PROTOCOL_PATTERN = re.compile(
    r"^\s*HTTP/\d+(?:\.\d+)?\s+\d{3}\b",
    re.IGNORECASE
)


def is_http_protocol_version(value):
    """
    Check whether a value is an HTTP protocol version.

    HTTP/1.0 and HTTP/1.1 are protocol versions,
    not application software versions.
    """

    if not value:
        return False

    value = str(value).strip()

    return bool(
        re.fullmatch(
            r"HTTP/\d+(?:\.\d+)?",
            value,
            re.IGNORECASE
        )
    )


# ==========================================
# NORMALIZE BANNER
# ==========================================

def normalize_banner(banner):
    """Normalize banner text before fingerprinting."""

    if banner is None:
        return ""

    return " ".join(str(banner).split())


# ==========================================
# IDENTIFY SOFTWARE
# ==========================================

def identify_software(banner, service_hint="UNKNOWN"):
    """
    Identify software from an existing service banner.

    Returns:
        product
        version
        category
        confidence
        evidence

    HTTP protocol versions are never considered
    software product versions.
    """

    banner = normalize_banner(banner)

    service_hint = str(service_hint or "UNKNOWN").upper()

    result = {
        "product": "UNKNOWN",
        "version": "Not detected",
        "category": "Unknown",
        "confidence": "LOW",
        "evidence": banner[:200]
    }

    if not banner or banner.lower() in (
        "no banner received",
        "none",
        "unknown"
    ):
        return result

    # Reject an HTTP status line as a software fingerprint.
    if HTTP_PROTOCOL_PATTERN.search(banner):
        # Continue examining other headers.
        pass

    for item in SOFTWARE_PATTERNS:

        match = re.search(
            item["pattern"],
            banner,
            re.IGNORECASE
        )

        if not match:
            continue

        version = (
            match.group(1)
            if match.lastindex
            else "Not detected"
        )

        # Never accept HTTP protocol versions as software versions.
        if is_http_protocol_version(version):
            continue

        confidence = "HIGH" if version != "Not detected" else "MEDIUM"

        return {
            "product": item["product"],
            "version": version,
            "category": item["category"],
            "confidence": confidence,
            "evidence": match.group(0)[:200]
        }

    # Do not use HTTP-ALT or similar service labels
    # as software product names.
    if service_hint.startswith("HTTP"):
        result["category"] = "Web Server"
        result["evidence"] = (
            "HTTP service detected, but software product "
            "and version were not identified."
        )

    return result


# ==========================================
# FINGERPRINT SINGLE SERVICE
# ==========================================

def fingerprint_service(banner, service_hint="UNKNOWN"):
    """Fingerprint a single service."""

    return identify_software(
        banner=banner,
        service_hint=service_hint
    )


# ==========================================
# FINGERPRINT OPEN SERVICES
# ==========================================

def fingerprint_open_services(scan_results):
    """
    Fingerprint already-scanned OPEN TCP services.

    This function does not perform another network scan.
    """

    inventory = []

    for item in scan_results:

        if item.get("state") != "OPEN":
            continue

        if str(item.get("protocol", "")).upper() != "TCP":
            continue

        banner = item.get("banner", "")

        service_hint = item.get(
            "service",
            "UNKNOWN"
        )

        fingerprint = identify_software(
            banner=banner,
            service_hint=service_hint
        )

        inventory.append({
            "host": item.get("host", ""),
            "port": item.get("port"),
            "protocol": "TCP",
            "service": service_hint,
            "product": fingerprint["product"],
            "version": fingerprint["version"],
            "category": fingerprint["category"],
            "confidence": fingerprint["confidence"],
            "evidence": fingerprint["evidence"]
        })

    return inventory


# ==========================================
# MODULE TEST
# ==========================================

if __name__ == "__main__":

    test_cases = [
        (
            "Server: nginx/1.24.0",
            "HTTP"
        ),
        (
            "Server: Apache/2.4.58",
            "HTTP"
        ),
        (
            "SSH-2.0-OpenSSH_9.6",
            "SSH"
        ),
        (
            "HTTP/1.1 303 See Other",
            "HTTP-ALT"
        ),
        (
            "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0",
            "HTTP"
        )
    ]

    print("\nARXPSI SOFTWARE FINGERPRINT TEST")
    print("=" * 65)

    for banner, service in test_cases:

        result = identify_software(
            banner,
            service
        )

        print(f"\nBanner: {banner}")
        print(f"Product: {result['product']}")
        print(f"Version: {result['version']}")
        print(f"Category: {result['category']}")
        print(f"Confidence: {result['confidence']}")

    print("\nFingerprint testing completed.")
