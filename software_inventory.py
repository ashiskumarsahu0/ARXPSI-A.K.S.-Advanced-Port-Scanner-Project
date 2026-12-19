
"""
ARXPSI - Automatic Software Inventory
Version: 1.0.0

Features:
    1. Software product identification.
    2. Software version identification.
    3. Automatic NVD CVE lookup.
    4. Duplicate query prevention.
    5. Confidence-based lookup.
    6. Software inventory generation.
    7. Rich terminal display.

Dependencies:
    detection/software_fingerprint.py
    analysis/cve_mapper.py
    rich
"""

from detection.software_fingerprint import identify_software
from analysis.cve_mapper import search_cve


def build_software_inventory(
    target,
    scan_results,
    cve_lookup=True,
    cve_limit=5
):
    """
    Build software inventory from existing scan results.

    Args:
        target (str): Scanned IP address or hostname.
        scan_results (list): Enriched scan results from main.py.
        cve_lookup (bool): Enable or disable NVD lookup.
        cve_limit (int): Maximum CVE records per product/version.

    Returns:
        dict: Complete software inventory.
    """

    inventory = []
    query_cache = {}

    for item in scan_results:

        # Process only open TCP services.
        state = str(
            item.get("state", "")
        ).upper()

        protocol = str(
            item.get("protocol", "")
        ).upper()

        if state != "OPEN" or protocol != "TCP":
            continue

        port = item.get("port")
        service = item.get("service", "UNKNOWN")
        banner = item.get("banner", "")

        # Identify product and version from existing banner.
        fingerprint = identify_software(
            banner=banner,
            service_hint=service
        )

        product = fingerprint.get("product") or "UNKNOWN"
        version = fingerprint.get("version")

        confidence = fingerprint.get(
            "confidence",
            "LOW"
        )

        # Create inventory entry.
        entry = {
            "host": target,
            "port": port,
            "protocol": protocol,
            "service": service,
            "product": product,
            "version": version,
            "category": fingerprint.get("category"),
            "confidence": confidence,
            "detection_method": fingerprint.get(
                "detection_method"
            ),
            "evidence": fingerprint.get("evidence"),
            "banner": banner,
            "possible_cves": [],
            "cve_lookup_status": "NOT_REQUESTED",
            "cve_lookup_error": None,
        }

        # CVE lookup disabled.
        if not cve_lookup:
            entry["cve_lookup_status"] = "DISABLED"
            inventory.append(entry)
            continue

        # No reliable version available.
        if not version:
            entry["cve_lookup_status"] = "SKIPPED_NO_VERSION"
            inventory.append(entry)
            continue

        # Do not search using generic or weak version guesses.
        if (
            confidence == "LOW"
            or product == "UNKNOWN"
            or str(product).lower() == str(service).lower()
        ):
            entry["cve_lookup_status"] = (
                "SKIPPED_LOW_CONFIDENCE"
            )
            inventory.append(entry)
            continue

        # Prevent repeated NVD requests for identical products.
        query_key = (
            str(product).lower(),
            str(version).lower()
        )

        if query_key in query_cache:

            entry["possible_cves"] = query_cache[query_key]
            entry["cve_lookup_status"] = "REUSED_RESULT"

            inventory.append(entry)
            continue

        # Automatic NVD lookup.
        keyword = f"{product} {version}"

        try:

            cve_results = search_cve(
                keyword=keyword,
                limit=cve_limit,
                product=product,
                version=version
            )

            if (
                isinstance(cve_results, dict)
                and "error" in cve_results
            ):

                entry["cve_lookup_status"] = "ERROR"
                entry["cve_lookup_error"] = (
                    cve_results["error"]
                )

            elif isinstance(cve_results, list):

                entry["possible_cves"] = cve_results
                entry["cve_lookup_status"] = "COMPLETED"

                query_cache[query_key] = cve_results

            else:

                entry["cve_lookup_status"] = "INVALID_RESPONSE"

        except Exception as error:

            entry["cve_lookup_status"] = "ERROR"
            entry["cve_lookup_error"] = str(error)

        inventory.append(entry)

    # Calculate inventory summary.
    identified_products = sum(
        1
        for item in inventory
        if item["product"] not in ("UNKNOWN", "Unknown")
    )

    total_cves = sum(
        len(item["possible_cves"])
        for item in inventory
    )

    return {
        "application": "ARXPSI",
        "target": target,
        "total_services": len(inventory),
        "identified_products": identified_products,
        "total_possible_cves": total_cves,
        "inventory": inventory,
        "disclaimer": (
            "Banner-based software identification is indicative. "
            "NVD matches are potential findings, not proof of "
            "vulnerability. Verify vendor advisories and "
            "installed patch levels."
        ),
    }


def display_software_inventory(inventory_data):
    """
    Display detected software and possible CVEs
    using the Rich terminal library.
    """

    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel

    console = Console()

    inventory = inventory_data.get(
        "inventory",
        []
    )

    console.print(
        Panel(
            f"[bold green]Target:[/bold green] "
            f"{inventory_data.get('target', 'Unknown')}\n"
            f"[bold cyan]Total services:[/bold cyan] "
            f"{inventory_data.get('total_services', 0)}\n"
            f"[bold cyan]Identified products:[/bold cyan] "
            f"{inventory_data.get('identified_products', 0)}\n"
            f"[bold yellow]Possible CVE records:[/bold yellow] "
            f"{inventory_data.get('total_possible_cves', 0)}",
            title="ARXPSI SOFTWARE INVENTORY",
            border_style="green"
        )
    )

    if not inventory:

        console.print(
            "[yellow]No open TCP services available "
            "for software fingerprinting.[/yellow]"
        )

        return

    table = Table(
        title="DETECTED SOFTWARE PRODUCTS",
        show_lines=True
    )

    table.add_column("PORT", style="cyan")
    table.add_column("SERVICE", style="yellow")
    table.add_column("PRODUCT", style="green")
    table.add_column("VERSION", style="magenta")
    table.add_column("CATEGORY")
    table.add_column("CONFIDENCE")
    table.add_column("CVE STATUS")

    for item in inventory:

        confidence = item.get(
            "confidence",
            "LOW"
        )

        confidence_color = {
            "HIGH": "green",
            "MEDIUM": "yellow",
            "LOW": "red",
        }.get(confidence, "white")

        table.add_row(
            str(item.get("port", "-")),
            str(item.get("service", "-")),
            str(item.get("product", "-")),
            str(item.get("version") or "Not detected"),
            str(item.get("category", "-")),
            f"[{confidence_color}]{confidence}[/{confidence_color}]",
            str(item.get("cve_lookup_status", "-"))
        )

    console.print(table)

    # Display possible CVE matches.
    for item in inventory:

        cves = item.get(
            "possible_cves",
            []
        )

        if not cves:
            continue

        console.print(
            f"\n[bold cyan]Port {item['port']} - "
            f"{item['product']} {item['version']}[/bold cyan]"
        )

        cve_table = Table(
            title="POSSIBLE NVD VULNERABILITY MATCHES",
            show_lines=True
        )

        cve_table.add_column("CVE ID", style="cyan")
        cve_table.add_column("CVSS", style="yellow")
        cve_table.add_column("SEVERITY")
        cve_table.add_column("MATCH STATUS")
        cve_table.add_column("DESCRIPTION", max_width=55)

        for cve in cves:

            score = cve.get("cvss_score")

            score_text = (
                str(score)
                if score is not None
                else "N/A"
            )

            cve_table.add_row(
                str(cve.get("cve_id", "Unknown")),
                score_text,
                str(cve.get("severity", "Unknown")),
                str(cve.get("match_status", "UNVERIFIED")),
                str(
                    cve.get(
                        "description",
                        "No description available."
                    )
                )[:150]
            )

        console.print(cve_table)

        for cve in cves:

            console.print(
                f"[cyan]{cve.get('cve_id', 'Unknown')}[/cyan] "
                f"{cve.get('url', '')}"
            )

    console.print(
        "\n[dim]Important: Banner fingerprints and NVD "
        "version matches require manual verification. "
        "A potential CVE match does not establish exploitability.[/dim]"
    )
