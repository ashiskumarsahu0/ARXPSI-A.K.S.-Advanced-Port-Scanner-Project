import dns.exception
import dns.resolver


def resolve_domain(domain: str) -> dict:
    """Resolve a domain into IPv4 (A) and IPv6 (AAAA) addresses."""
    results = {"domain": domain, "ipv4": [], "ipv6": []}

    for record_type, key in (("A", "ipv4"), ("AAAA", "ipv6")):
        try:
            answers = dns.resolver.resolve(domain, record_type, lifetime=5)
            results[key] = sorted({str(answer) for answer in answers})
        except (
            dns.resolver.NoAnswer,
            dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            pass

    return results
