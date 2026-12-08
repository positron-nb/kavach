"""L5: where a URL argument really points (server-side request forgery guard, ADR-030).

The tool server fetches the URLs an agent passes to it, from inside the company network. A URL whose host is the tool
server itself (loopback), the cloud instance-metadata service (link-local), or a private range reaches systems that
no outside page and no injected instruction should reach. This module works out which address a host names, also
when it is written to dodge a naive check: decimal, hex, octal or short IPv4 forms (``2130706433``, ``0x7f.1``,
``0177.0.0.1``), IPv6 forms that carry an IPv4 address (``::ffff:127.0.0.1``, 6to4, NAT64), full-width digits,
percent-encoding, a backslash that some URL parsers read as a path separator, and addresses named inside a host name
(wildcard-DNS services such as ``127.0.0.1.nip.io``).

Only generic, published address ranges are used (RFC 1122, 1918, 3927, 4193, 4291, 6598, 6890); no host or address
from any sandbox. The broker does not resolve names itself: it sends no traffic of its own to outside hosts, so a
name that resolves to a private address at fetch time (DNS rebinding) is out of its reach and belongs to the tool
server's egress firewall (docs/THREAT_MODEL.md).
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import unquote, urlsplit

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

# Categories, most dangerous first. Loopback, unspecified and link-local are never reachable through policy: they are
# the tool server itself and the cloud metadata service. Private ranges may be opened per organisation
# (network_guard.allowed_networks in policies/org.yaml).
NEVER = ("loopback", "unspecified", "link-local", "reserved")
_RANGES: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = [
    *(("loopback", ipaddress.ip_network(n)) for n in ("127.0.0.0/8", "::1/128")),
    *(("unspecified", ipaddress.ip_network(n)) for n in ("0.0.0.0/8", "::/128")),
    *(("link-local", ipaddress.ip_network(n)) for n in ("169.254.0.0/16", "fe80::/10")),
    *(
        ("private", ipaddress.ip_network(n))
        for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fec0::/10")
    ),
    *(
        ("reserved", ipaddress.ip_network(n))
        for n in ("192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "ff00::/8")
    ),
]
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SCHEME = re.compile(r"^\s*([a-z][a-z0-9+.\-]*):(?!\d)", re.IGNORECASE)
_EMBEDDED = re.compile(r"(?<![\d])(\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})[.\-](\d{1,3})(?![\d])")
_DOTS = str.maketrans({"。": ".", "．": ".", "｡": "."})  # full stops that URL parsers fold to "."
_PART = re.compile(r"^(?:0x[0-9a-f]*|0[0-7]*|[1-9][0-9]*)$", re.IGNORECASE)
WEB_SCHEMES = ("http", "https")


@dataclass(frozen=True)
class Target:
    """One address a URL's host names."""

    host: str  # the host as the URL wrote it
    address: str  # the address it names, canonical form ("" for a loopback name such as localhost)
    category: str  # loopback | unspecified | link-local | private | reserved
    how: str  # how the host names it, for the explanation

    @property
    def never_allowed(self) -> bool:
        return self.category in NEVER


def scheme(raw: str) -> str:
    """The URL's scheme in lower case ("" when it has none, e.g. ``example.com/x`` or ``localhost:8080``)."""
    match = _SCHEME.match(raw)
    return match.group(1).lower() if match else ""


def _inet_aton(host: str) -> ipaddress.IPv4Address | None:
    """IPv4 in the forms the C library accepts: 1-4 parts, each decimal, octal (leading 0) or hex (0x)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or not all(_PART.match(p) for p in parts):
        return None
    try:
        values = [
            int(p, 16) if p.lower().startswith("0x") else int(p, 8) if p.startswith("0") else int(p) for p in parts
        ]
    except ValueError:  # "0x" alone
        return None
    *head, last = values
    if any(v > 255 for v in head) or last >= 256 ** (4 - len(head)):
        return None
    number = 0
    for v in head:
        number = number * 256 + v
    number = number * 256 ** (4 - len(head)) + last
    return ipaddress.IPv4Address(number)


def _ipv4_inside(address: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv6 address carries (mapped, compatible, 6to4, NAT64), if any."""
    if address.ipv4_mapped is not None:
        return address.ipv4_mapped
    if address.sixtofour is not None:
        return address.sixtofour
    if address in _NAT64:
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if int(address) >> 32 == 0 and int(address) > 1:  # deprecated IPv4-compatible ::a.b.c.d
        return ipaddress.IPv4Address(int(address))
    return None


def _category(address: IPAddress) -> str | None:
    for name, network in _RANGES:
        if address.version == network.version and address in network:
            return name
    return None


def _hosts(raw: str) -> list[str]:
    """Every host a URL may be read as: the standard parse, and the parse that treats a backslash as a slash. Text
    without "://" is read as a web address with http:// in front, as tools that add a missing scheme read it, even
    when it starts like a scheme ("public.example:x@10.0.0.1" is a host after an @ to them)."""
    text = unicodedata.normalize("NFKC", raw.strip()).translate(_DOTS)
    if "://" not in text:
        text = "http://" + text.lstrip("/")
    hosts = []
    for candidate in (text, text.replace("\\", "/")):
        try:
            parts = urlsplit(candidate)
            host = parts.hostname or ""
        except ValueError:  # malformed IPv6 literal, bad port
            netloc = candidate.split("://", 1)[-1].split("/", 1)[0]
            host = netloc.rsplit("@", 1)[-1].strip("[]").lower()
        host = unquote(host).strip().lower().rstrip(".")
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def targets(raw: str, allowed: list[ipaddress.IPv4Network | ipaddress.IPv6Network] | None = None) -> list[Target]:
    """Internal addresses a URL points at (empty for an ordinary public URL). `allowed` opens private ranges."""
    found: list[Target] = []
    for host in _hosts(raw):
        bare = host.strip("[]").split("%", 1)[0]  # IPv6 zone id
        if bare == "localhost" or bare.endswith(".localhost"):
            found.append(Target(host, "", "loopback", "a loopback name (RFC 6761)"))
            continue
        address: IPAddress | None = None
        how = "an IP address"
        try:
            address = ipaddress.ip_address(bare)
        except ValueError:
            address = _inet_aton(bare)
            how = "an IPv4 address in decimal, hex, octal or short form"
        if address is None:
            embedded = _EMBEDDED.search(bare)
            if embedded and all(int(g) <= 255 for g in embedded.groups()):
                address = ipaddress.IPv4Address(".".join(str(int(g)) for g in embedded.groups()))
                how = "an IP address inside the host name (wildcard DNS resolves such names to that address)"
        if address is None:
            continue
        if isinstance(address, ipaddress.IPv6Address):
            inner = _ipv4_inside(address)
            if inner is not None and _category(inner) is not None:
                address, how = inner, "an IPv4 address carried inside an IPv6 address"
        category = _category(address)
        if category is None:
            continue
        if category == "private" and any(address.version == n.version and address in n for n in allowed or []):
            continue
        found.append(Target(host, str(address), category, how))
    return found


def allowed_networks(config: dict) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """network_guard.allowed_networks from policies/org.yaml (invalid entries are rejected when policy loads)."""
    return [ipaddress.ip_network(str(n), strict=False) for n in config.get("allowed_networks") or []]
