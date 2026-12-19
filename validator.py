import ipaddress
import re


def validate_ip(target: str) -> dict:
    """Validate an IPv4 or IPv6 address."""
    try:
        ip = ipaddress.ip_address(target.strip())
        return {
            "valid": True,
            "type": "IPv4" if ip.version == 4 else "IPv6",
            "address": str(ip),
        }
    except ValueError:
        return {"valid": False, "type": None, "address": None}


def validate_domain(target: str) -> bool:
    """Validate a domain name (not an URL or host:port value)."""
    target = target.strip().rstrip(".")
    if not target or len(target) > 253 or "://" in target or "/" in target:
        return False

    try:
        domain = target.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    labels = domain.split(".")
    if len(labels) < 2:
        return False

    label_pattern = re.compile(
        r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
    )
    return all(
        len(label) <= 63 and bool(label_pattern.fullmatch(label))
        for label in labels
    )
