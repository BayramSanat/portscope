"""Concurrent TCP connect scanner with banner grabbing and basic security checks."""

import os
import re
import socket
import ssl
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import services

MAX_JOBS = 2_000_000
READ_LIMIT = 4096


@dataclass
class Finding:
    severity: str
    message: str


@dataclass
class PortResult:
    port: int
    service: str
    banner: str = ""
    tls: dict = field(default_factory=dict)
    findings: list = field(default_factory=list)


@dataclass
class HostResult:
    ip: str
    hostname: str = ""
    open_ports: list = field(default_factory=list)
    closed: int = 0
    filtered: int = 0


@dataclass
class ScanReport:
    started: str
    duration: float
    ports_scanned: int
    hosts: list

    def findings(self):
        for host in self.hosts:
            for port in host.open_ports:
                for finding in port.findings:
                    yield host, port, finding

    def severity_counts(self) -> dict:
        counts = {s: 0 for s in services.SEVERITY_ORDER}
        for _, _, finding in self.findings():
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts


# ---- low-level helpers ----

def connect(ip: str, port: int, timeout: float):
    """Return (state, socket). state is 'open', 'closed' or 'filtered'."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
        return "open", sock
    except ConnectionRefusedError:
        return "closed", None
    except socket.timeout:
        return "filtered", None
    except OSError:
        return "filtered", None


def _recv(sock, limit: int = READ_LIMIT) -> bytes:
    data = b""
    try:
        while len(data) < limit:
            chunk = sock.recv(limit - len(data))
            if not chunk:
                break
            data += chunk
    except (socket.timeout, OSError):
        pass
    return data


def _http_request(host: str) -> bytes:
    return (
        f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: portscope\r\n"
        "Accept: */*\r\nConnection: close\r\n\r\n"
    ).encode()


def _clean(text: str, limit: int = 120) -> str:
    text = re.sub(r"\s+", " ", text)
    text = "".join(ch for ch in text if ch.isprintable())
    return text.strip()[:limit]


# ---- tls ----

def _tls_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we inspect certificates, we don't trust them
    return ctx


def _decode_cert(der: bytes) -> dict:
    """Decode a DER certificate using only the standard library."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(pem)
        return ssl._ssl._test_decode_cert(path)  # private API, but avoids needing the cryptography package
    except Exception:
        return {}
    finally:
        os.unlink(path)


def tls_details(tls_sock: ssl.SSLSocket) -> tuple:
    info, findings = {}, []
    info["version"] = tls_sock.version() or ""
    cipher = tls_sock.cipher()
    info["cipher"] = cipher[0] if cipher else ""
    if info["version"] in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1"):
        findings.append(Finding("high", f"Outdated protocol {info['version']} negotiated."))

    der = tls_sock.getpeercert(binary_form=True)
    cert = _decode_cert(der) if der else {}
    if cert:
        subject = dict(item[0] for item in cert.get("subject", ()))
        issuer = dict(item[0] for item in cert.get("issuer", ()))
        info["subject"] = subject.get("commonName", "")
        info["issuer"] = issuer.get("organizationName") or issuer.get("commonName", "")
        info["not_after"] = cert.get("notAfter", "")
        alt = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]
        if alt:
            info["san"] = alt[:10]
        if cert.get("subject") == cert.get("issuer"):
            info["self_signed"] = True
            findings.append(Finding("medium", "Self-signed certificate."))
        if info["not_after"]:
            days = int((ssl.cert_time_to_seconds(info["not_after"]) - time.time()) // 86400)
            info["days_left"] = days
            if days < 0:
                findings.append(Finding("high", f"Certificate expired {-days} days ago."))
            elif days < 30:
                findings.append(Finding("medium", f"Certificate expires in {days} days."))
    return info, findings


# ---- banner analysis ----

def analyze_banner(port: int, raw: bytes, tls: bool = False) -> tuple:
    """Return (service_guess or None, banner text, [Finding])."""
    findings = []
    if not raw:
        return None, "", findings
    if len(raw) > 2 and raw[0] == 0xFF and raw[1] in (0xFB, 0xFC, 0xFD, 0xFE):
        # Telnet option negotiation (IAC WILL/WONT/DO/DONT ...)
        text = re.sub(rb"\xff[\xfb-\xfe].", b"", raw).decode("utf-8", "replace")
        lines = [ln for ln in (_clean(x) for x in text.splitlines()) if ln]
        return "telnet", " / ".join(lines)[:120] or "telnet negotiation", findings
    text = raw.decode("utf-8", "replace")

    if text.startswith("HTTP/"):
        head = text.split("\r\n\r\n", 1)[0]
        status = head.splitlines()[0]
        server = re.search(r"^Server:\s*(.+)$", head, re.M | re.I)
        powered = re.search(r"^X-Powered-By:\s*(.+)$", head, re.M | re.I)
        title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        parts = [status.strip()]
        for match in (server, powered):
            if match:
                parts.append(match.group(1).strip())
                if re.search(r"\d+\.\d+", match.group(1)):
                    findings.append(Finding(
                        "low", f"Header discloses software version: {_clean(match.group(1), 60)}"))
        if title and _clean(title.group(1)):
            parts.append(f'"{_clean(title.group(1), 60)}"')
        if tls and not re.search(r"^Strict-Transport-Security:", head, re.M | re.I):
            findings.append(Finding("low", "HTTPS response has no Strict-Transport-Security header."))
        return ("https" if tls else "http"), _clean(" | ".join(parts)), findings

    first = _clean(text.splitlines()[0] if text.splitlines() else text)

    if text.startswith("SSH-"):
        if text.startswith("SSH-1.") and not text.startswith("SSH-1.99"):
            findings.append(Finding("high", "SSH protocol version 1 is insecure."))
        version = re.search(r"OpenSSH_(\d+)\.(\d+)", text)
        if version and (int(version.group(1)), int(version.group(2))) < (7, 8):
            findings.append(Finding(
                "medium", "Old OpenSSH version; may allow username enumeration (CVE-2018-15473)."))
        return "ssh", first, findings

    if text.startswith("+PONG"):
        findings.append(Finding("critical", "Redis answered PING without authentication."))
        return "redis", "Redis (no auth)", findings
    if text.startswith("-NOAUTH") or (text.startswith("-ERR") and port == 6379):
        return "redis", "Redis (authentication required)", findings

    if text.startswith("220"):
        lower = text.lower()
        if "ftp" in lower or port in (21, 2121):
            return "ftp", first, findings
        if "smtp" in lower or port in (25, 465, 587):
            return "smtp", first, findings
        return None, first, findings
    if text.startswith("+OK"):
        return "pop3", first, findings
    if text.startswith("* OK"):
        return "imap", first, findings

    # MySQL / MariaDB greeting: 3-byte length, seq, protocol 10, version\0
    if len(raw) > 5 and raw[4] == 0x0A:
        version = raw[5:].split(b"\0", 1)[0].decode("ascii", "replace")
        if re.match(r"\d+\.\d+", version):
            name = "mariadb" if "maria" in version.lower() else "mysql"
            return name, f"{name} {version}", findings

    return None, first, findings


def grab(sock, port: int, host: str, timeout: float) -> tuple:
    """Talk to an open port. Returns (service_guess, banner, tls_info, findings)."""
    wait = max(0.5, min(timeout * 2, 3.0))
    sock.settimeout(wait)
    tls_info, findings = {}, []
    is_tls = port in services.TLS_PORTS
    conn = sock
    if is_tls:
        try:
            conn = _tls_context().wrap_socket(sock, server_hostname=host or None)
            tls_info, findings = tls_details(conn)
        except (ssl.SSLError, OSError):
            return None, "", {}, []
        except Exception:
            return None, "", {}, []

    if port in services.HTTP_PORTS or port in services.HTTPS_PORTS:
        conn.sendall(_http_request(host))
        raw = _recv(conn)
    elif port == 6379:
        conn.sendall(b"PING\r\n")
        raw = _recv(conn, 64)
    else:
        conn.settimeout(min(wait, 1.0))
        raw = _recv(conn)
        if not raw and not is_tls:
            # Silent service: maybe HTTP on an unusual port.
            try:
                conn.settimeout(wait)
                conn.sendall(_http_request(host))
                raw = _recv(conn)
            except OSError:
                raw = b""

    guess, banner, more = analyze_banner(port, raw, tls=is_tls)
    findings.extend(more)
    if is_tls and not banner and tls_info:
        banner = f"{tls_info.get('version', '')} | CN={tls_info.get('subject', '?')}"
    return guess, banner, tls_info, findings


# ---- scanner ----

def static_findings(port: int, result: PortResult) -> list:
    """Risk notes that depend on the port number or the detected service."""
    risk_port = port
    if port not in services.PORT_RISKS:
        # e.g. FTP on 2121 or Telnet on 2323: use the note of the service's usual port.
        risk_port = services.SERVICE_DEFAULT_PORT.get(result.service, port)
    if risk_port not in services.PORT_RISKS:
        return []
    if result.service == "redis" and result.banner:
        return []  # authentication was verified directly, the generic note adds nothing
    if risk_port == 80 and result.service == "https":
        return []
    sev, note = services.PORT_RISKS[risk_port]
    return [Finding(sev, note)]


class Scanner:
    def __init__(self, ports, timeout=1.0, workers=200, grab_banners=True, on_progress=None):
        self.ports = list(ports)
        self.timeout = timeout
        self.workers = max(1, workers)
        self.grab_banners = grab_banners
        self.on_progress = on_progress

    def _scan_one(self, target, port):
        state, sock = connect(target.ip, port, self.timeout)
        if state != "open":
            return target, port, state, None
        service = services.service_name(port)
        result = PortResult(port=port, service=service)
        try:
            if self.grab_banners:
                guess, banner, tls_info, findings = grab(sock, port, target.name or target.ip, self.timeout)
                if guess:
                    result.service = guess
                result.banner = banner
                result.tls = tls_info
                result.findings.extend(findings)
        except OSError:
            pass
        finally:
            try:
                sock.close()
            except OSError:
                pass
        result.findings[:0] = static_findings(port, result)
        return target, port, "open", result

    def scan(self, targets) -> ScanReport:
        targets = list(targets)
        total = len(targets) * len(self.ports)
        if total > MAX_JOBS:
            raise ValueError(f"scan too large: {total:,} probes (limit {MAX_JOBS:,})")
        hosts = {t.ip: HostResult(ip=t.ip, hostname=t.name) for t in targets}
        started = datetime.now(timezone.utc)
        t0 = time.perf_counter()

        executor = ThreadPoolExecutor(max_workers=min(self.workers, max(1, total)))
        try:
            futures = [executor.submit(self._scan_one, t, p) for t in targets for p in self.ports]
            for done, future in enumerate(as_completed(futures), 1):
                target, _port, state, result = future.result()
                host = hosts[target.ip]
                if state == "open":
                    host.open_ports.append(result)
                elif state == "closed":
                    host.closed += 1
                else:
                    host.filtered += 1
                if self.on_progress:
                    self.on_progress(done, total)
        except KeyboardInterrupt:
            executor.shutdown(wait=False, cancel_futures=True)
            raise
        executor.shutdown()

        for host in hosts.values():
            host.open_ports.sort(key=lambda r: r.port)
            for port in host.open_ports:
                port.findings.sort(key=lambda f: services.SEVERITY_ORDER.index(f.severity))
        return ScanReport(
            started=started.isoformat(timespec="seconds"),
            duration=round(time.perf_counter() - t0, 2),
            ports_scanned=len(self.ports),
            hosts=list(hosts.values()),
        )


def discover(targets, timeout=1.0, workers=200, ports=None):
    """TCP 'ping': a host is up if any probe port answers (open or refused)."""
    ports = ports or services.DISCOVERY_PORTS
    targets = list(targets)
    alive = set()

    def probe(target, port):
        state, sock = connect(target.ip, port, timeout)
        if sock:
            sock.close()
        return target, state

    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = [executor.submit(probe, t, p) for t in targets for p in ports]
        for future in as_completed(futures):
            target, state = future.result()
            if state in ("open", "closed"):
                alive.add(target.ip)
    return [t for t in targets if t.ip in alive]
