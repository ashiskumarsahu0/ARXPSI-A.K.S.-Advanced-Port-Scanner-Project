
# ARXPSI - Security Risk Analyzer

RISK_RULES = {
    "TELNET": {
        "points": 35,
        "finding": "Telnet uses unencrypted communication.",
        "recommendation": "Replace Telnet with SSH."
    },
    "FTP": {
        "points": 25,
        "finding": "FTP may transmit credentials without encryption.",
        "recommendation": "Use SFTP or FTPS."
    },
    "HTTP": {
        "points": 15,
        "finding": "HTTP does not encrypt web traffic.",
        "recommendation": "Configure HTTPS with valid TLS."
    },
    "HTTP-ALT": {
        "points": 15,
        "finding": "Alternative HTTP service detected.",
        "recommendation": "Verify whether HTTPS is configured."
    },
    "SMB": {
        "points": 20,
        "finding": "SMB service is exposed.",
        "recommendation": "Restrict SMB access and review configuration."
    },
    "RDP": {
        "points": 20,
        "finding": "Remote Desktop service is exposed.",
        "recommendation": "Restrict access using firewall and VPN."
    },
    "MYSQL": {
        "points": 20,
        "finding": "MySQL database service is exposed.",
        "recommendation": "Restrict database access to trusted systems."
    },
    "MSSQL": {
        "points": 20,
        "finding": "Microsoft SQL Server is exposed.",
        "recommendation": "Restrict database network access."
    },
    "POSTGRESQL": {
        "points": 20,
        "finding": "PostgreSQL database service is exposed.",
        "recommendation": "Restrict access and enforce authentication."
    },
    "REDIS": {
        "points": 30,
        "finding": "Redis service is exposed.",
        "recommendation": "Restrict network access and verify authentication."
    },
    "VNC": {
        "points": 20,
        "finding": "Remote desktop service is exposed.",
        "recommendation": "Restrict VNC access and use secure tunneling."
    }
}


def analyze_service(service):
    """Analyze one detected service."""

    service = service.upper()

    rule = RISK_RULES.get(service)

    if not rule:
        return {
            "service": service,
            "points": 0,
            "finding": "No predefined risk rule.",
            "recommendation": "Review service configuration."
        }

    return {
        "service": service,
        "points": rule["points"],
        "finding": rule["finding"],
        "recommendation": rule["recommendation"]
    }


def calculate_risk(results):
    """Calculate a project-defined heuristic risk score."""

    findings = []
    score = 0

    for item in results:

        if item.get("protocol") != "TCP":
            continue

        if item.get("state") != "OPEN":
            continue

        service = item.get("service", "UNKNOWN")

        analysis = analyze_service(service)

        if analysis["points"] > 0:

            findings.append({
                "port": item["port"],
                "service": service,
                "points": analysis["points"],
                "finding": analysis["finding"],
                "recommendation": analysis["recommendation"]
            })

            score += analysis["points"]

    score = min(score, 100)

    if score >= 75:
        severity = "CRITICAL"
    elif score >= 50:
        severity = "HIGH"
    elif score >= 25:
        severity = "MEDIUM"
    elif score > 0:
        severity = "LOW"
    else:
        severity = "NO RULE-BASED FINDINGS"

    return {
        "score": score,
        "severity": severity,
        "findings": findings
    }
