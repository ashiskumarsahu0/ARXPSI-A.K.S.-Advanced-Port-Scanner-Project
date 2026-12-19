
"""
ARXPSI - Advanced CVE Mapper
Version: 2.0.0

Features:
    1. NVD CVE API 2.0 integration.
    2. CPE 2.3 product and vendor matching.
    3. Product alias support.
    4. Version boundary comparison.
    5. Potential vulnerability classification.
    6. CVSS score and severity extraction.
    7. API error handling.

Install:
    pip install requests

Important:
    NVD keyword results are candidates, not proof of vulnerability.
    Vendor patch advisories must be checked before confirming a finding.
"""

import os
import re
import time
import requests

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

USER_AGENT = "ARXPSI-Advanced-Port-Scanner/4.0"

NVD_API_KEY = os.getenv("NVD_API_KEY")

REQUEST_TIMEOUT = 25


# ==========================================================
# 1. PRODUCT ALIASES
# ==========================================================

PRODUCT_ALIASES = {
    "nginx": {
        "nginx",
    },
    "apache http server": {
        "apache",
        "httpd",
        "apache http server",
    },
    "openssh": {
        "openssh",
        "ssh",
    },
    "microsoft iis": {
        "iis",
        "microsoft iis",
        "internet information services",
    },
    "redis": {
        "redis",
        "redis server",
    },
    "vsftpd": {
        "vsftpd",
        "very secure ftp daemon",
    },
    "proftpd": {
        "proftpd",
        "professional ftp daemon",
    },
    "postgresql": {
        "postgresql",
        "postgres",
    },
    "mysql": {
        "mysql",
        "mysql server",
    },
    "mariadb": {
        "mariadb",
    },
    "haproxy": {
        "haproxy",
        "high availability proxy",
    },
}


# ==========================================================
# 2. NAME NORMALIZATION
# ==========================================================

def normalize_name(value):
    """Normalize names for comparison."""

    if value is None:
        return ""

    return re.sub(
        r"[^a-z0-9]",
        "",
        str(value).lower()
    )


def product_names(product):
    """Return normalized aliases for a product."""

    normalized = normalize_name(product)

    for canonical, aliases in PRODUCT_ALIASES.items():

        all_names = {
            normalize_name(canonical)
        }

        all_names.update(
            normalize_name(alias)
            for alias in aliases
        )

        if normalized in all_names:
            return all_names

    return {normalized}


def product_matches(cpe_product, product):
    """Compare a CPE product against known product aliases."""

    return (
        normalize_name(cpe_product)
        in product_names(product)
    )


# ==========================================================
# 3. VERSION PARSING AND COMPARISON
# ==========================================================

def version_parts(version):
    """
    Convert version into comparable tokens.

    Numeric components are compared numerically.
    Text components are compared case-insensitively.
    """

    if version is None:
        return None

    value = str(version).strip()

    if not value or value in ("*", "-", "Not detected"):
        return None

    parts = re.findall(
        r"\d+|[a-zA-Z]+",
        value
    )

    if not parts:
        return None

    return [
        (0, int(part)) if part.isdigit()
        else (1, part.lower())
        for part in parts
    ]


def compare_versions(first, second):
    """
    Compare two versions.

    Returns:
        -1: first is lower
         0: equal
         1: first is higher
        None: comparison unavailable
    """

    a = version_parts(first)
    b = version_parts(second)

    if a is None or b is None:
        return None

    length = max(len(a), len(b))

    a = a + [(0, 0)] * (length - len(a))
    b = b + [(0, 0)] * (length - len(b))

    if a < b:
        return -1

    if a > b:
        return 1

    return 0


# ==========================================================
# 4. CPE 2.3 PARSING
# ==========================================================

def parse_cpe(criteria):
    """
    Parse a formatted CPE 2.3 identifier.

    Expected structure:
    cpe:2.3:part:vendor:product:version:...
    """

    if not isinstance(criteria, str):
        return None

    parts = criteria.split(":")

    if len(parts) < 6:
        return None

    if parts[0] != "cpe" or parts[1] != "2.3":
        return None

    return {
        "part": parts[2],
        "vendor": parts[3],
        "product": parts[4],
        "version": parts[5],
        "raw": criteria,
    }


# ==========================================================
# 5. EXTRACT NVD CPE MATCHES
# ==========================================================

def extract_cpe_matches(configurations):
    """
    Recursively extract vulnerable CPE match entries.

    Supports nested configuration structures.
    """

    matches = []

    def walk(node):

        if isinstance(node, dict):

            for entry in node.get("cpeMatch", []):

                if (
                    isinstance(entry, dict)
                    and entry.get("vulnerable") is True
                ):
                    matches.append(entry)

            for key in (
                "nodes",
                "children",
                "configurations",
            ):

                children = node.get(key, [])

                if isinstance(children, list):
                    for child in children:
                        walk(child)

        elif isinstance(node, list):

            for item in node:
                walk(item)

    walk(configurations)

    return matches


# ==========================================================
# 6. PRODUCT AND VENDOR MATCHING
# ==========================================================

def cpe_product_matches(criteria, product):
    """Check whether the CPE product matches the detected product."""

    parsed = parse_cpe(criteria)

    if not parsed:
        return False

    if parsed["product"] in ("*", "-", ""):
        return False

    return product_matches(
        parsed["product"],
        product
    )


def cpe_vendor_matches(criteria, vendor=None):
    """
    Check vendor if one was supplied.

    Vendor is optional because banner detection generally
    cannot reliably establish the software vendor.
    """

    if not vendor:
        return True

    parsed = parse_cpe(criteria)

    if not parsed:
        return False

    return (
        normalize_name(parsed["vendor"])
        == normalize_name(vendor)
    )


# ==========================================================
# 7. VERSION RANGE EVALUATION
# ==========================================================

def version_in_range(version, match):
    """
    Evaluate an NVD CPE version and its boundaries.

    Returns:
        True  = version falls in the listed range
        False = version is outside the range
        None  = insufficient information to compare
    """

    if not version:
        return None

    parsed = parse_cpe(
        match.get("criteria", "")
    )

    if not parsed:
        return None

    cpe_version = parsed["version"]

    start_including = match.get(
        "versionStartIncluding"
    )

    start_excluding = match.get(
        "versionStartExcluding"
    )

    end_including = match.get(
        "versionEndIncluding"
    )

    end_excluding = match.get(
        "versionEndExcluding"
    )

    has_boundaries = any((
        start_including,
        start_excluding,
        end_including,
        end_excluding,
    ))

    # Exact CPE version.
    if cpe_version not in ("*", "-", ""):

        result = compare_versions(
            version,
            cpe_version
        )

        if result is None:
            return None

        if result != 0:
            return False

    elif not has_boundaries:

        # Wildcard CPE without version boundaries
        # does not establish a precise version match.
        return None

    # Lower inclusive boundary.
    if start_including:

        result = compare_versions(
            version,
            start_including
        )

        if result is None:
            return None

        if result < 0:
            return False

    # Lower exclusive boundary.
    if start_excluding:

        result = compare_versions(
            version,
            start_excluding
        )

        if result is None:
            return None

        if result <= 0:
            return False

    # Upper inclusive boundary.
    if end_including:

        result = compare_versions(
            version,
            end_including
        )

        if result is None:
            return None

        if result > 0:
            return False

    # Upper exclusive boundary.
    if end_excluding:

        result = compare_versions(
            version,
            end_excluding
        )

        if result is None:
            return None

        if result >= 0:
            return False

    return True


# ==========================================================
# 8. PRODUCT VERSION EVALUATION
# ==========================================================

def evaluate_product_version(
    product,
    version,
    configurations,
    vendor=None
):
    """
    Evaluate product/version against NVD vulnerable CPE records.

    Returns:
        status, explanation
    """

    if not product or not version:
        return (
            "UNVERIFIED",
            "Product or version unavailable"
        )

    if version == "Not detected":
        return (
            "UNVERIFIED",
            "Product version unavailable"
        )

    matches = extract_cpe_matches(
        configurations
    )

    product_matches_found = []

    for match in matches:

        criteria = match.get(
            "criteria",
            ""
        )

        if not cpe_product_matches(
            criteria,
            product
        ):
            continue

        if not cpe_vendor_matches(
            criteria,
            vendor
        ):
            continue

        product_matches_found.append(match)

    if not product_matches_found:

        return (
            "UNVERIFIED",
            "No matching vulnerable product CPE found"
        )

    unknown_match = False

    for match in product_matches_found:

        result = version_in_range(
            version,
            match
        )

        if result is True:

            return (
                "POTENTIAL_VERSION_MATCH",
                "Detected version falls within an NVD "
                "vulnerable CPE version range"
            )

        if result is None:
            unknown_match = True

    if unknown_match:

        return (
            "UNVERIFIED",
            "NVD CPE product matched, but version "
            "comparison was inconclusive"
        )

    return (
        "NO_VERSION_MATCH",
        "Detected version is outside the listed "
        "affected version ranges"
    )


# ==========================================================
# 9. CVSS EXTRACTION
# ==========================================================

def extract_cvss(metrics):
    """Extract the highest-priority available CVSS metric."""

    metric_types = (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    )

    for metric_type in metric_types:

        metric_list = metrics.get(
            metric_type,
            []
        )

        if not metric_list:
            continue

        metric = metric_list[0]

        cvss_data = metric.get(
            "cvssData",
            {}
        )

        score = cvss_data.get("baseScore")

        severity = cvss_data.get(
            "baseSeverity",
            metric.get("baseSeverity", "Unknown")
        )

        return score, severity

    return None, "Not available"


# ==========================================================
# 10. NVD API SEARCH
# ==========================================================

def search_cve(
    keyword,
    limit=5,
    product=None,
    version=None,
    vendor=None
):
    """
    Search NVD API 2.0.

    Args:
        keyword: NVD keyword search.
        limit: Maximum returned CVE records.
        product: Detected software product.
        version: Detected software version.
        vendor: Optional detected vendor.

    Returns:
        list: CVE candidates.
        dict: Error information when the request fails.
    """

    if not isinstance(keyword, str) or not keyword.strip():
        return {
            "error": "Search keyword cannot be empty"
        }

    try:
        limit = int(limit)
    except (TypeError, ValueError):
        return {
            "error": "CVE limit must be an integer"
        }

    limit = max(1, min(limit, 100))

    params = {
        "keywordSearch": keyword.strip(),
        "resultsPerPage": limit,
    }

    headers = {
        "User-Agent": USER_AGENT,
    }

    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    try:

        response = requests.get(
            NVD_API,
            params=params,
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 403:
            return {
                "error": (
                    "NVD access denied. Check API permissions "
                    "or request rate limits."
                )
            }

        if response.status_code == 429:
            return {
                "error": (
                    "NVD rate limit reached. Wait before "
                    "trying again."
                )
            }

        response.raise_for_status()

        data = response.json()

        vulnerabilities = data.get(
            "vulnerabilities",
            []
        )

        results = []

        for item in vulnerabilities:

            cve = item.get(
                "cve",
                {}
            )

            cve_id = cve.get(
                "id",
                "Unknown"
            )

            descriptions = cve.get(
                "descriptions",
                []
            )

            description = next(
                (
                    entry.get("value", "")
                    for entry in descriptions
                    if entry.get("lang") == "en"
                ),
                "No description available."
            )

            score, severity = extract_cvss(
                cve.get("metrics", {})
            )

            if product and version:

                status, explanation = evaluate_product_version(
                    product=product,
                    version=version,
                    configurations=cve.get(
                        "configurations",
                        []
                    ),
                    vendor=vendor
                )

            else:

                status = "UNVERIFIED"

                explanation = (
                    "Product/version matching was not performed"
                )

            results.append({
                "cve_id": cve_id,
                "description": description,
                "cvss_score": score,
                "severity": severity,
                "url": (
                    f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                ),
                "product": product or keyword,
                "detected_version": version or "Not supplied",
                "vendor": vendor,
                "match_status": status,
                "match_explanation": explanation,
            })

        return results

    except requests.exceptions.Timeout:

        return {
            "error": "NVD API request timed out"
        }

    except requests.exceptions.ConnectionError:

        return {
            "error": (
                "Unable to connect to NVD. "
                "Check your internet connection."
            )
        }

    except requests.exceptions.HTTPError as error:

        return {
            "error": f"NVD HTTP error: {error}"
        }

    except requests.exceptions.RequestException as error:

        return {
            "error": f"NVD request failed: {error}"
        }

    except ValueError as error:

        return {
            "error": f"Invalid NVD response: {error}"
        }


# ==========================================================
# 11. FILTER POTENTIAL VERSION MATCHES
# ==========================================================

def get_potential_matches(cve_results):
    """
    Return only records with a potential version match.

    This is still not proof of vulnerability.
    """

    if not isinstance(cve_results, list):
        return []

    return [
        item
        for item in cve_results
        if item.get("match_status") == "POTENTIAL_VERSION_MATCH"
    ]


# ==========================================================
# 12. SIMPLE CVE SUMMARY
# ==========================================================

def summarize_cve_results(cve_results):
    """Create a summary of NVD search results."""

    if not isinstance(cve_results, list):
        return {
            "total": 0,
            "potential_matches": 0,
            "no_version_match": 0,
            "unverified": 0,
        }

    return {
        "total": len(cve_results),

        "potential_matches": sum(
            1 for item in cve_results
            if item.get("match_status")
            == "POTENTIAL_VERSION_MATCH"
        ),

        "no_version_match": sum(
            1 for item in cve_results
            if item.get("match_status")
            == "NO_VERSION_MATCH"
        ),

        "unverified": sum(
            1 for item in cve_results
            if item.get("match_status")
            == "UNVERIFIED"
        ),
    }
