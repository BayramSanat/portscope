"""Port/service knowledge base: names, presets, probes and risk notes."""

SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    69: "tftp", 80: "http", 81: "http-alt", 88: "kerberos", 110: "pop3",
    111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 179: "bgp", 389: "ldap",
    443: "https", 445: "smb", 465: "smtps", 500: "isakmp", 512: "rexec",
    513: "rlogin", 514: "rsh", 515: "printer", 548: "afp", 554: "rtsp",
    587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware",
    990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1433: "mssql",
    1521: "oracle", 1723: "pptp", 1883: "mqtt", 2049: "nfs", 2375: "docker",
    2376: "docker-tls", 3000: "http-alt", 3128: "squid-proxy", 3306: "mysql",
    3389: "rdp", 5000: "http-alt", 5060: "sip", 5432: "postgresql",
    5601: "kibana", 5900: "vnc", 5985: "winrm", 5986: "winrm-https",
    6379: "redis", 6443: "kubernetes", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9090: "http-alt", 9100: "jetdirect", 9200: "elasticsearch",
    9443: "https-alt", 10000: "webmin", 11211: "memcached", 27017: "mongodb",
}

# The 100 most commonly open TCP ports (nmap-style ordering is not preserved).
TOP_100 = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
    119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
    515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026,
    1027, 1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
    2121, 2717, 3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060,
    5101, 5190, 5357, 5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070,
    8000, 8008, 8009, 8080, 8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152,
    49153, 49154, 49155, 49156, 49157,
]

PRESETS = {
    "top100": TOP_100,
    "common": sorted(SERVICES),
    "web": [80, 81, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9443],
    "db": [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017],
    "windows": [88, 135, 137, 139, 389, 445, 636, 3389, 5985, 5986],
    "lab": [2121, 2222, 2323, 3306, 6379, 8080],  # examples/lab.py
}

HTTP_PORTS = {80, 81, 3000, 5000, 5601, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200, 10000}
TLS_PORTS = {443, 465, 636, 990, 993, 995, 5986, 6443, 8443, 9443}
HTTPS_PORTS = {443, 6443, 8443, 9443}

# (severity, note) shown whenever the port is found open.
PORT_RISKS = {
    21: ("high", "FTP sends credentials in cleartext; check for anonymous login."),
    23: ("high", "Telnet is unencrypted; replace it with SSH."),
    69: ("medium", "TFTP has no authentication at all."),
    80: ("info", "Plain HTTP; traffic can be read or modified in transit. Prefer HTTPS."),
    111: ("medium", "rpcbind can reveal RPC services (NFS, NIS) to attackers."),
    135: ("medium", "MS-RPC is exposed; a common target for enumeration."),
    139: ("medium", "NetBIOS session service exposed; check for null sessions and open shares."),
    161: ("medium", "SNMP often uses default community strings such as 'public'."),
    445: ("high", "SMB is exposed; disable SMBv1 and verify patches (e.g. MS17-010)."),
    512: ("high", "Legacy r-service (rexec) relies on weak trust; disable it."),
    513: ("high", "Legacy r-service (rlogin) relies on weak trust; disable it."),
    514: ("high", "Legacy r-service (rsh) relies on weak trust; disable it."),
    1433: ("medium", "Database port reachable over the network; restrict by firewall."),
    1521: ("medium", "Database port reachable over the network; restrict by firewall."),
    2375: ("critical", "Docker API without TLS gives full control of the host."),
    3306: ("medium", "Database port reachable over the network; restrict by firewall."),
    3389: ("medium", "RDP exposed; enforce NLA, MFA and account lockout."),
    5432: ("medium", "Database port reachable over the network; restrict by firewall."),
    5900: ("medium", "VNC exposed; make sure a strong password is required."),
    5985: ("medium", "WinRM over plain HTTP; prefer 5986 (HTTPS)."),
    6379: ("high", "Redis is frequently deployed without authentication."),
    9200: ("high", "Elasticsearch may expose all indexed data without authentication."),
    11211: ("high", "Memcached can leak cached data and be abused for DDoS amplification."),
    27017: ("high", "MongoDB may accept unauthenticated connections."),
}

# Detected service -> port whose risk note applies when found on a non-standard port.
SERVICE_DEFAULT_PORT = {
    "ftp": 21, "telnet": 23, "smb": 445, "mssql": 1433, "oracle": 1521, "docker": 2375,
    "mysql": 3306, "mariadb": 3306, "rdp": 3389, "postgresql": 5432, "vnc": 5900,
    "redis": 6379, "elasticsearch": 9200, "memcached": 11211, "mongodb": 27017,
}

# ports used for host discovery (tcp ping, works without root)
DISCOVERY_PORTS = [80, 443, 22, 445, 3389, 139, 135, 21, 23, 25, 53, 8080]

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def service_name(port: int) -> str:
    if port in SERVICES:
        return SERVICES[port]
    try:
        import socket
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"
