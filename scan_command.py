
import argparse


def positive_float(value):
    """Validate positive timeout values."""
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Timeout must be a number."
        )

    if not 0 < number <= 60:
        raise argparse.ArgumentTypeError(
            "Timeout must be between 0 and 60 seconds."
        )

    return number


def positive_int(value):
    """Validate positive worker counts."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Workers must be an integer."
        )

    if not 1 <= number <= 500:
        raise argparse.ArgumentTypeError(
            "Workers must be between 1 and 500."
        )

    return number



def validate_scan_inputs(args, parse_ports):
    """Validate command-line scan inputs."""

    if not args.target or not args.target.strip():
        raise ValueError("Target cannot be empty.")

    port_input = args.ports or "1-1000"

    ports = parse_ports(port_input)

    if not ports:
        raise ValueError("At least one valid port is required.")

    if any(
        isinstance(port, bool) or not isinstance(port, int)
        or port < 1 or port > 65535
        for port in ports
    ):
        raise ValueError("Ports must be between 1 and 65535.")

    return ports



def add_scan_arguments(scan_parser):
    """Register advanced scan CLI arguments."""

    scan_parser.add_argument(
        "--target",
        help="Authorized target IP address or domain"
    )

    scan_parser.add_argument(
        "--ports",
        help="Ports to scan, e.g. 22,80,443 or 1-1000"
    )

    scan_parser.add_argument(
        "--protocol",
        choices=["tcp", "udp", "both"],
        help="Scanning protocol"
    )

    scan_parser.add_argument(
        "--timeout",
        type=positive_float,
        help="Connection timeout in seconds"
    )

    scan_parser.add_argument(
        "--workers",
        type=positive_int,
        help="Maximum concurrent scanning workers"
    )


def run_scan_command(
    args,
    *,
    resolve_target,
    display_results,
    console,
    prompt,
    scan_tcp,
    scan_udp,
    parse_ports,
    load_config
):
    """Execute an advanced command-line scan."""

    if not args.target:
        console.print(
            "[red]Target is required for command-line scanning.[/red]"
        )
        return

    try:
        config = load_config()
        scan_config = config["scan"]

        ports = validate_scan_inputs(args, parse_ports)

        target = resolve_target(args.target)

        if not target:
            return

        protocol = (
            args.protocol or scan_config["default_protocol"]
        )

        timeout = (
            args.timeout
            if args.timeout is not None
            else scan_config["timeout"]
        )

        workers = (
            args.workers
            if args.workers is not None
            else scan_config["max_workers"]
        )

        if not target:
            return

        protocol = (
            args.protocol or scan_config["default_protocol"]
        )

        port_input = (
            args.ports or scan_config["default_ports"]
        )

        timeout = (
            args.timeout
            if args.timeout is not None
            else scan_config["timeout"]
        )

        workers = (
            args.workers
            if args.workers is not None
            else scan_config["max_workers"]
        )

        ports = parse_ports(port_input)

    except (ValueError, KeyError, OSError) as error:
        console.print(f"[red]Scan setup failed: {error}[/red]")
        return

    console.print(f"\n[cyan]Target: {target}[/cyan]")
    console.print(f"[cyan]Protocol: {protocol.upper()}[/cyan]")
    console.print(f"[cyan]Ports selected: {len(ports)}[/cyan]")
    console.print(f"[cyan]Timeout: {timeout} seconds[/cyan]")
    console.print(f"[cyan]Workers: {workers}[/cyan]")

    confirmation = prompt.ask(
        "Confirm that you are authorized to scan this target",
        choices=["y", "n"],
        default="n"
    )

    if confirmation != "y":
        console.print("[yellow]Scan cancelled.[/yellow]")
        return

    results = []

    try:
        if protocol in ("tcp", "both"):
            console.print("\n[bold cyan]Starting TCP scan...[/bold cyan]")

            tcp_results = scan_tcp(
                target,
                ports,
                workers=workers,
                timeout=timeout
            )

            results.extend(tcp_results)

        if protocol in ("udp", "both"):
            console.print("\n[bold cyan]Starting UDP scan...[/bold cyan]")

            udp_results = scan_udp(
                target,
                ports,
                workers=workers,
                timeout=timeout
            )

            results.extend(udp_results)

    except (OSError, ValueError) as error:
        console.print(f"[red]Scanning failed: {error}[/red]")
        return

    console.print("\n[bold green]Scanning completed![/bold green]")

    display_results(results, target)
