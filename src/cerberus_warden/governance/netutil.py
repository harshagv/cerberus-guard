"""Small, dependency-free helpers for parsing and classifying network targets."""

from __future__ import annotations

import ipaddress
import re

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# Networks an emulated range may live on. Deliberately excludes link-local
# (169.254/16, fe80::/10), which Python's is_private would accept.
EMULATOR_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "::1/128",
        "fc00::/7",
    )
)

# Hostname suffixes reserved for local / private use (RFC 6761, ICANN .internal).
EMULATOR_SUFFIXES = (".localhost", ".test", ".internal")

# Addresses that are never a legitimate target unless explicitly listed as an
# ip/cidr asset: cloud instance metadata and other link-local services.
SENSITIVE_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n)
    for n in ("169.254.0.0/16", "fe80::/10", "fd00:ec2::/64", "100.100.100.200/32")
)

LOOPBACK_NETWORKS: tuple[IPNetwork, ...] = tuple(
    ipaddress.ip_network(n) for n in ("127.0.0.0/8", "::1/128", "0.0.0.0/32", "::/128")
)


def parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def normalize_hostname(value: str) -> str:
    """Lowercase, strip one trailing dot, and validate. Raises ValueError."""
    host = value.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > 253:
        raise ValueError(f"invalid hostname: {value!r}")
    if not host.isascii():
        # Fail closed on IDN / homoglyph tricks; list the punycode form instead.
        raise ValueError(f"non-ASCII hostname not allowed (use punycode): {value!r}")
    if not all(_LABEL.match(label) for label in host.split(".")):
        raise ValueError(f"invalid hostname: {value!r}")
    return host


def in_networks(ip: IPAddress, networks: tuple[IPNetwork, ...]) -> bool:
    return any(ip.version == n.version and ip in n for n in networks)


def is_emulator_ip(ip: IPAddress) -> bool:
    return in_networks(ip, EMULATOR_NETWORKS)


def is_emulator_hostname(host: str) -> bool:
    """Local-only names. Single-label names (Docker service names) are accepted here
    but must still resolve to an emulator network at action time."""
    return host == "localhost" or host.endswith(EMULATOR_SUFFIXES) or "." not in host


def domain_matches(pattern: str, host: str) -> bool:
    """`example.com` matches only itself; `*.example.com` matches any subdomain
    (one or more labels) but not the apex."""
    if pattern.startswith("*."):
        return host.endswith(pattern[1:]) and host != pattern[2:]
    return host == pattern
