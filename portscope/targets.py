"""Parsing of target and port specifications."""

import ipaddress
import socket
from dataclasses import dataclass

from .services import PRESETS

MAX_HOSTS = 65_536


class SpecError(ValueError):
    """Raised when a target or port specification is invalid."""


@dataclass(frozen=True)
class Target:
    ip: str
    name: str = ""

    def label(self) -> str:
        return f"{self.ip} ({self.name})" if self.name and self.name != self.ip else self.ip


def parse_ports(spec: str) -> list:
    """Turn '22,80,443', '1-1024', 'top100', 'web,8000-8100' or 'all' into a sorted port list."""
    ports = set()
    for part in spec.replace(" ", "").split(","):
        if not part:
            continue
        lower = part.lower()
        if lower == "all" or lower == "-":
            ports.update(range(1, 65536))
        elif lower in PRESETS:
            ports.update(PRESETS[lower])
        elif "-" in part:
            start, _, end = part.partition("-")
            try:
                lo, hi = int(start), int(end)
            except ValueError:
                raise SpecError(f"invalid port range: {part!r}") from None
            if lo > hi:
                lo, hi = hi, lo
            _check_port(lo, part)
            _check_port(hi, part)
            ports.update(range(lo, hi + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                presets = ", ".join(sorted(PRESETS))
                raise SpecError(f"invalid port {part!r} (presets: {presets}, all)") from None
            _check_port(port, part)
            ports.add(port)
    if not ports:
        raise SpecError("no ports given")
    return sorted(ports)


def _check_port(port: int, part: str) -> None:
    if not 1 <= port <= 65535:
        raise SpecError(f"port out of range 1-65535: {part!r}")


def expand_targets(specs, resolver=socket.gethostbyname) -> list:
    """Expand IPs, CIDR blocks (10.0.0.0/24), ranges (10.0.0.1-20) and hostnames."""
    seen, result = set(), []
    for spec in specs:
        for target in _expand_one(spec.strip(), resolver):
            if target.ip not in seen:
                seen.add(target.ip)
                result.append(target)
                if len(result) > MAX_HOSTS:
                    raise SpecError(f"too many hosts (limit {MAX_HOSTS})")
    if not result:
        raise SpecError("no targets given")
    return result


def _expand_one(spec: str, resolver):
    if not spec:
        return []
    # CIDR
    if "/" in spec:
        try:
            net = ipaddress.ip_network(spec, strict=False)
        except ValueError:
            raise SpecError(f"invalid network: {spec!r}") from None
        if net.num_addresses > MAX_HOSTS:
            raise SpecError(f"network too large: {spec!r} (limit {MAX_HOSTS} hosts)")
        hosts = list(net.hosts()) or [net.network_address]
        return [Target(str(h)) for h in hosts]
    # Single IP
    try:
        return [Target(str(ipaddress.ip_address(spec)))]
    except ValueError:
        pass
    # Range: 192.168.1.10-20 or 192.168.1.10-192.168.1.20
    if "-" in spec:
        start, _, end = spec.partition("-")
        try:
            first = ipaddress.IPv4Address(start)
            if "." in end:
                last = ipaddress.IPv4Address(end)
            else:
                last = ipaddress.IPv4Address(start.rsplit(".", 1)[0] + "." + end)
        except ValueError:
            first = None
        if first is not None:
            if int(last) < int(first):
                raise SpecError(f"range end is before start: {spec!r}")
            count = int(last) - int(first) + 1
            if count > MAX_HOSTS:
                raise SpecError(f"range too large: {spec!r}")
            return [Target(str(ipaddress.IPv4Address(int(first) + i))) for i in range(count)]
    # Hostname
    try:
        return [Target(resolver(spec), spec)]
    except (OSError, UnicodeError):
        raise SpecError(f"cannot resolve host: {spec!r}") from None
