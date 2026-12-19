
def parse_ports(port_input):
    """Convert port selections into a sorted list."""

    ports = set()

    try:
        parts = port_input.split(",")

        for part in parts:
            part = part.strip()

            if "-" in part:
                start, end = map(int, part.split("-", 1))

                if start < 1 or end > 65535 or start > end:
                    raise ValueError("Invalid port range")

                if end - start > 10000:
                    raise ValueError("Range too large")

                ports.update(range(start, end + 1))

            else:
                port = int(part)

                if not 1 <= port <= 65535:
                    raise ValueError("Invalid port")

                ports.add(port)

        if not ports:
            raise ValueError("No ports selected")

        if len(ports) > 10000:
            raise ValueError("Too many ports")

        return sorted(ports)

    except ValueError as error:
        raise ValueError(f"Invalid port selection: {error}")