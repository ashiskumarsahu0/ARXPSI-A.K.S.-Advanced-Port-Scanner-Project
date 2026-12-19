from detection.banner_grabber import grab_banner
import socket
import re

# ============================================================
# TCP SERVICE DATABASE
# ============================================================

TCP_SERVICES = {
    # File Transfer
    20: ("FTP-DATA", "File Transfer"),
    21: ("FTP", "File Transfer"),
    22: ("SSH / SFTP", "Remote Access / Secure File Transfer"),
    69: ("TFTP", "File Transfer"),
    115: ("SFTP", "File Transfer"),
    989: ("FTPS-DATA", "Secure File Transfer"),
    990: ("FTPS", "Secure File Transfer"),

    # Remote Access
    23: ("TELNET", "Remote Access"),
    3389: ("RDP", "Remote Desktop"),
    5900: ("VNC", "Remote Desktop"),
    5901: ("VNC-1", "Remote Desktop"),

    # Email
    25: ("SMTP", "Email"),
    110: ("POP3", "Email"),
    143: ("IMAP", "Email"),
    465: ("SMTPS", "Secure Email"),
    587: ("SMTP-SUBMISSION", "Email"),
    993: ("IMAPS", "Secure Email"),
    995: ("POP3S", "Secure Email"),

    # Web Services
    80: ("HTTP", "Web Server"),
    81: ("HTTP-ALT", "Web Server"),
    443: ("HTTPS", "Secure Web Server"),
    8000: ("HTTP-ALT", "Web Server"),
    8008: ("HTTP-ALT", "Web Server"),
    8080: ("HTTP-PROXY", "Web Server"),
    8081: ("HTTP-ALT", "Web Server"),
    8443: ("HTTPS-ALT", "Secure Web Server"),
    8888: ("HTTP-ALT", "Web Server"),
    9000: ("HTTP-ALT", "Web Server"),

    # DNS and Network Services
    53: ("DNS", "Network Service"),
    67: ("DHCP-SERVER", "Network Service"),
    68: ("DHCP-CLIENT", "Network Service"),
    123: ("NTP", "Time Synchronization"),
    135: ("MS-RPC", "Windows Network Service"),
    137: ("NETBIOS-NS", "Windows Network Service"),
    138: ("NETBIOS-DGM", "Windows Network Service"),
    139: ("NETBIOS-SSN", "Windows File Sharing"),
    161: ("SNMP", "Network Monitoring"),
    162: ("SNMP-TRAP", "Network Monitoring"),
    389: ("LDAP", "Directory Service"),
    636: ("LDAPS", "Secure Directory Service"),
    514: ("SYSLOG", "Logging"),
    873: ("RSYNC", "File Synchronization"),
    179: ("BGP", "Routing"),
    520: ("RIP", "Routing"),
    1723: ("PPTP", "VPN"),

    # Windows File Sharing
    445: ("SMB", "File Sharing"),

    # Databases
    1433: ("MSSQL", "Database"),
    1434: ("MSSQL-MONITOR", "Database"),
    1521: ("ORACLE", "Database"),
    1522: ("ORACLE-ALT", "Database"),
    3306: ("MYSQL", "Database"),
    5432: ("POSTGRESQL", "Database"),
    6379: ("REDIS", "Database / Cache"),
    27017: ("MONGODB", "Database"),
    27018: ("MONGODB-SHARD", "Database"),
    9200: ("ELASTICSEARCH", "Search / Database"),
    9300: ("ELASTICSEARCH-NODE", "Search / Database"),
    9042: ("CASSANDRA", "Database"),
    7000: ("CASSANDRA-CLUSTER", "Database"),

    # Directory and Authentication
    88: ("KERBEROS", "Authentication"),
    464: ("KPASSWD", "Authentication"),
    1812: ("RADIUS-AUTH", "Authentication"),
    1813: ("RADIUS-ACCOUNTING", "Authentication"),

    # Messaging
    1883: ("MQTT", "Messaging"),
    8883: ("MQTTS", "Secure Messaging"),
    5672: ("AMQP", "Messaging"),
    5671: ("AMQPS", "Secure Messaging"),
    6667: ("IRC", "Messaging"),

    # VPN and Security
    1194: ("OPENVPN", "VPN"),
    500: ("ISAKMP / IPSEC", "VPN"),
    4500: ("IPSEC-NAT-T", "VPN"),

    # Development and Infrastructure
    2375: ("DOCKER", "Container Management"),
    2376: ("DOCKER-TLS", "Secure Container Management"),
    6443: ("KUBERNETES-API", "Container Orchestration"),
    10250: ("KUBELET", "Container Orchestration"),
    3000: ("DEV-WEB", "Development Server"),
    5000: ("DEV-WEB", "Development Server"),
    9090: ("PROMETHEUS", "Monitoring"),
    3001: ("GRAFANA-ALT", "Monitoring"),
    5601: ("KIBANA", "Security Monitoring"),
    8086: ("INFLUXDB", "Time-Series Database"),

    # Other Services
    7: ("ECHO", "Network Service"),
    9: ("DISCARD", "Network Service"),
    13: ("DAYTIME", "Network Service"),
    37: ("TIME", "Time Service"),
    49: ("TACACS", "Authentication"),
    111: ("RPCBIND", "RPC Service"),
    515: ("LPD", "Printing"),
    631: ("IPP", "Printing"),
    2049: ("NFS", "Network File System"),
    5357: ("WSD", "Windows Network Service"),
}


# ============================================================
# UDP SERVICE DATABASE
# ============================================================

UDP_SERVICES = {
    7: ("ECHO", "Network Service"),
    9: ("DISCARD", "Network Service"),
    37: ("TIME", "Time Service"),
    49: ("TACACS", "Authentication"),
    53: ("DNS", "Network Service"),
    67: ("DHCP-SERVER", "Network Service"),
    68: ("DHCP-CLIENT", "Network Service"),
    69: ("TFTP", "File Transfer"),
    111: ("RPCBIND", "RPC Service"),
    123: ("NTP", "Time Synchronization"),
    135: ("MS-RPC", "Windows Network Service"),
    137: ("NETBIOS-NS", "Windows Network Service"),
    138: ("NETBIOS-DGM", "Windows Network Service"),
    161: ("SNMP", "Network Monitoring"),
    162: ("SNMP-TRAP", "Network Monitoring"),
    177: ("XDMCP", "Remote Display"),
    389: ("CLDAP", "Directory Service"),
    500: ("ISAKMP / IPSEC", "VPN"),
    514: ("SYSLOG", "Logging"),
    520: ("RIP", "Routing"),
    623: ("IPMI", "Hardware Management"),
    1434: ("MSSQL-MONITOR", "Database"),
    1701: ("L2TP", "VPN"),
    1812: ("RADIUS-AUTH", "Authentication"),
    1813: ("RADIUS-ACCOUNTING", "Authentication"),
    1900: ("SSDP", "Network Discovery"),
    2049: ("NFS", "Network File System"),
    4500: ("IPSEC-NAT-T", "VPN"),
    5353: ("MDNS", "Network Discovery"),
    5355: ("LLMNR", "Network Discovery"),
    1194: ("OPENVPN", "VPN"),
    33434: ("TRACEROUTE", "Network Diagnostic"),
}


# ============================================================
# SERVICE VERSION EXTRACTION
# ============================================================

def extract_service_version(banner):
    """
    Extract a possible service version from an observed banner.
    This does not independently verify the installed software.
    """

    if not banner or not isinstance(banner, str):
        return "Not detected"

    patterns = [
        r"OpenSSH[_\s-]*([\d.]+[p\d]*)",
        r"nginx/([\d.]+)",
        r"Apache/([\d.]+)",
        r"Microsoft-IIS/([\d.]+)",
        r"vsFTPd ([\d.]+)",
        r"ProFTPD ([\d.]+)",
        r"Postfix",
        r"Exim ([\d.]+)",
        r"Redis server v=([\d.]+)",
    ]

    for pattern in patterns:
        match = re.search(pattern, banner, re.IGNORECASE)

        if match:
            if match.groups():
                return match.group(1)

            return "Version not advertised"

    return "Not detected"


# ============================================================
# SERVICE DETECTION
# ============================================================

def detect_service(target, port, timeout=2, protocol="tcp"):
    """
    Identify a likely service using its port number.

    This function does not prove that a service is running.
    Banner or protocol detection is needed for stronger evidence.
    """

    protocol = protocol.lower()

    if protocol not in ("tcp", "udp"):
        raise ValueError("Protocol must be TCP or UDP.")

    try:
        port = int(port)
    except (TypeError, ValueError):
        raise ValueError("Port must be a valid integer.")

    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")

    service_database = (
        TCP_SERVICES if protocol == "tcp" else UDP_SERVICES
    )

    service_info = service_database.get(port)

    if service_info:
        service_name, category = service_info
        detection_method = "PORT_MAPPING"
        confidence = "MEDIUM"
    else:
        try:
            service_name = socket.getservbyport(port, protocol)
            category = "Other / Unclassified"
            detection_method = "SYSTEM_SERVICE_DATABASE"
            confidence = "LOW"
        except OSError:
            service_name = "UNKNOWN"
            category = "Unknown"
            detection_method = "NO_MATCH"
            confidence = "LOW"

    return {
        "hostname": str(target),
        "port": port,
        "protocol": protocol.upper(),
        "service": service_name,
        "category": category,
        "version": "Not detected",
        "detection_method": detection_method,
        "confidence": confidence
    }


# ============================================================
# TCP CONNECTION CHECK
# ============================================================

def check_tcp_connection(target, port, timeout=2):
    """
    Check whether a TCP connection can be established.
    Use only on systems you are authorized to test.
    """

    try:
        with socket.create_connection(
            (target, int(port)),
            timeout=timeout
        ):
            return True

    except (OSError, ValueError, TypeError):
        return False


# ============================================================
# GET SERVICE INFORMATION
# ============================================================


def get_service_information(target, port, timeout=2, protocol="tcp"):
    """
    Combine service identification and banner grabbing.
    """

    information = detect_service(
        target,
        port,
        timeout=timeout,
        protocol=protocol
    )

    if protocol.lower() == "tcp":
        information["connection_available"] = check_tcp_connection(
            target,
            port,
            timeout
        )

        if information["connection_available"]:
            banner = grab_banner(
                target,
                port,
                timeout=max(timeout, 3)
            )
        else:
            banner = "Service connection unavailable"

        information["banner"] = banner

        # Extract a possible version from the observed banner.
        if banner and banner not in (
            "No banner received",
            "Response timeout",
            "Connection refused",
            "TLS handshake failed",
            "Service connection unavailable"
        ) and not banner.startswith("Connection error:"):

            information["version"] = extract_service_version(banner)

    else:
        information["connection_available"] = None
        information["banner"] = "UDP banner grabbing not implemented"

    return information
