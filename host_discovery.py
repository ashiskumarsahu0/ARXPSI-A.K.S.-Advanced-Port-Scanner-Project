
import ipaddress
import socket
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed


def check_host(ip, timeout=1000):
    """Check whether an IPv4 host responds to ping."""

    if platform.system().lower() == "windows":
        command = ["ping", "-n", "1", "-w", str(timeout), str(ip)]
    else:
        command = [
            "ping", "-c", "1", "-W",
            str(max(1, timeout // 1000)), str(ip)
        ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=(timeout / 1000) + 2
        )

        if result.returncode != 0:
            return None

        try:
            hostname = socket.gethostbyaddr(str(ip))[0]
        except (socket.herror, socket.gaierror, OSError):
            hostname = "Unknown"

        return {
            "ip": str(ip),
            "hostname": hostname,
            "status": "UP"
        }

    except (subprocess.TimeoutExpired, OSError):
        return None


def discover_hosts(network, workers=50):
    """Discover responsive hosts in an authorized IPv4 subnet."""

    subnet = ipaddress.ip_network(network, strict=False)

    if subnet.version != 4:
        raise ValueError("Only IPv4 networks are supported.")

    if subnet.num_addresses > 256:
        raise ValueError(
            "Network too large. Maximum supported size is /24."
        )

    discovered = []

    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(check_host, ip)
            for ip in subnet.hosts()
        ]

        for future in as_completed(futures):
            result = future.result()

            if result:
                discovered.append(result)

    discovered.sort(
        key=lambda item: ipaddress.ip_address(item["ip"])
    )

    return discovered
