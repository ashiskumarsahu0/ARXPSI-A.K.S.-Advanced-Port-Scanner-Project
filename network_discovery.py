
import ipaddress
import socket
import psutil


def get_default_interface():
    """Identify the interface used by the default IPv4 route."""

    try:
        connections = psutil.net_connections(kind="inet")

        # Use interface addresses as the available candidates.
        # Gateway-based selection is handled by the route check below.
        import subprocess

        result = subprocess.run(
            ["route", "print", "-4", "0.0.0.0"],
            capture_output=True,
            text=True,
            timeout=5
        )

        output = result.stdout

        for line in output.splitlines():
            parts = line.split()

            if len(parts) >= 5 and parts[0] == "0.0.0.0":
                local_ip = parts[3]
                return local_ip

    except (OSError, subprocess.TimeoutExpired):
        pass

    return None


def discover_networks():
    """Detect active IPv4 network interfaces."""

    detected = []
    default_ip = get_default_interface()

    stats = psutil.net_if_stats()
    addresses = psutil.net_if_addrs()

    for interface, interface_addresses in addresses.items():

        status = stats.get(interface)

        if not status or not status.isup:
            continue

        for address in interface_addresses:

            if address.family != socket.AF_INET:
                continue

            try:
                ip = ipaddress.ip_address(address.address)

                if ip.is_loopback or ip.is_link_local:
                    continue

                network = ipaddress.ip_interface(
                    f"{address.address}/{address.netmask}"
                ).network

                detected.append({
                    "interface": interface,
                    "ip": address.address,
                    "netmask": address.netmask,
                    "network": str(network),
                    "is_default": address.address == default_ip
                })

            except ValueError:
                continue

    detected.sort(
        key=lambda item: not item["is_default"]
    )

    return detected
