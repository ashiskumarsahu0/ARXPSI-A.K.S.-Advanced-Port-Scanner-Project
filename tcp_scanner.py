
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed


def scan_tcp_port(target, port, timeout=1.0):
    """Perform a TCP connect scan on one port."""

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)

            result = sock.connect_ex((target, port))

            if result == 0:
                return {
                    "port": port,
                    "protocol": "TCP",
                    "state": "OPEN"
                }

            # Common connection-refused error codes
            if result in (10061, 111):
                state = "CLOSED"
            else:
                state = "FILTERED"

            return {
                "port": port,
                "protocol": "TCP",
                "state": state
            }

    except socket.timeout:
        state = "FILTERED"

    except OSError:
        state = "FILTERED"

    return {
        "port": port,
        "protocol": "TCP",
        "state": state
    }


def scan_tcp(target, ports, workers=50, timeout=1.0):
    """Scan multiple TCP ports concurrently."""

    results = []

    with ThreadPoolExecutor(max_workers=workers) as executor:

        futures = {
            executor.submit(
                scan_tcp_port,
                target,
                port,
                timeout
            ): port
            for port in ports
        }

        for future in as_completed(futures):
            results.append(future.result())

    return sorted(results, key=lambda item: item["port"])
