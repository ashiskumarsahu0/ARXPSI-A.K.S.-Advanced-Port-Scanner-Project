
import socket
import ssl


HTTP_PORTS = {80, 8000, 8008, 8080, 8081, 8888, 9000}
HTTPS_PORTS = {443, 8443}

MAX_BANNER_SIZE = 4096


def grab_banner(target, port, timeout=3):
    """
    Grab a service banner from an authorized TCP target.
    Returns the response as text.
    """

    try:
        port = int(port)

        if not 1 <= port <= 65535:
            return "Invalid port"

        with socket.create_connection(
            (target, port),
            timeout=timeout
        ) as sock:

            sock.settimeout(timeout)

            # HTTPS detection
            if port in HTTPS_PORTS:
                context = ssl.create_default_context()

                with context.wrap_socket(
                    sock,
                    server_hostname=target
                ) as tls_sock:

                    request = (
                        f"HEAD / HTTP/1.0\r\n"
                        f"Host: {target}\r\n"
                        f"Connection: close\r\n\r\n"
                    )

                    tls_sock.sendall(request.encode("ascii"))
                    data = tls_sock.recv(MAX_BANNER_SIZE)

            # HTTP detection
            elif port in HTTP_PORTS:
                request = (
                    f"HEAD / HTTP/1.0\r\n"
                    f"Host: {target}\r\n"
                    f"Connection: close\r\n\r\n"
                )

                sock.sendall(request.encode("ascii"))
                data = sock.recv(MAX_BANNER_SIZE)

            # Other TCP services
            else:
                try:
                    data = sock.recv(MAX_BANNER_SIZE)

                    # Some services wait for a client greeting.
                    if not data and port in {21, 25, 110, 143}:
                        data = b"No banner received"

                except socket.timeout:
                    return "Response timeout"

        if not data:
            return "No banner received"

        return data.decode(
            "utf-8",
            errors="replace"
        ).strip()

    except socket.timeout:
        return "Response timeout"

    except ssl.SSLError:
        return "TLS handshake failed"

    except ConnectionRefusedError:
        return "Connection refused"

    except OSError as error:
        return f"Connection error: {error}"

    except (ValueError, TypeError):
        return "Invalid target or port"
