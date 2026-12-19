
import socket


def scan_udp_port(target, port, timeout=1.5):
    """Perform a basic UDP probe."""

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)

            # Empty UDP datagram; no application payload
            sock.sendto(b"", (target, port))

            try:
                data, address = sock.recvfrom(1024)

                return {
                    "port": port,
                    "protocol": "UDP",
                    "state": "OPEN",
                    "response": len(data)
                }

            except socket.timeout:
                return {
                    "port": port,
                    "protocol": "UDP",
                    "state": "OPEN|FILTERED",
                    "response": 0
                }

            except ConnectionRefusedError:
                return {
                    "port": port,
                    "protocol": "UDP",
                    "state": "CLOSED",
                    "response": 0
                }

    except OSError:
        return {
            "port": port,
            "protocol": "UDP",
            "state": "UNKNOWN",
            "response": 0
        }

from concurrent.futures import ThreadPoolExecutor, as_completed


def scan_udp(target, ports, workers=30, timeout=1.5):
    """Scan multiple UDP ports concurrently."""

    results = []

    with ThreadPoolExecutor(max_workers=workers) as executor:

        futures = {
            executor.submit(
                scan_udp_port,
                target,
                port,
                timeout
            ): port
            for port in ports
        }

        for future in as_completed(futures):
            results.append(future.result())

    return sorted(results, key=lambda item: item["port"])
