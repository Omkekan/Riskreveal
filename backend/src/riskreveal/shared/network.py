"""Network scope vocabulary shared by configuration and the scanning domain.

Two things live here because both ``config`` (which validates the operator's settings) and
the scanning domain (which enforces them per scan) need them, and neither may import the
other:

* :class:`ScopeError`, raised when a target is not allowed. Its message is safe to show
  to the user.
* The operator allowlist for scanning *public* targets (``SCAN_PUBLIC_ALLOWLIST``): how it
  is parsed and validated, and how it matches a target.

The *decisions* built on top of these (is this address safe to reach? may this user scan
it?) stay in ``domain/scanning``; see ``scope_policy.py`` and ``authorization.py``.

Allowlist rules (fail closed):

* An entry is an exact hostname, a single IP, or a CIDR range. Hostname entries match the
  exact name only, never subdomains.
* Ranges must be no wider than /16 (IPv4) or /48 (IPv6), so a typo such as ``0.0.0.0/0``
  cannot silently open the whole internet.

Pure standard library; imports nothing from the rest of the project.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import Protocol

from riskreveal.shared.errors import ValidationFailedError

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

MIN_IPV4_PREFIX = 16
MIN_IPV6_PREFIX = 48

# One DNS label: 1 to 63 lower-case letters, digits or hyphens, not starting or ending with "-".
# The single definition used for hostname validation everywhere (it was duplicated before).
HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class ScopeError(ValidationFailedError):
    """The target is not allowed. The message is safe to show to the user (HTTP 422)."""

    code = "scope_violation"
    default_message = "That target is not allowed."


class AllowlistTarget(Protocol):
    """The parts of a validated target that the allowlist looks at.

    ``domain.scanning.scope_policy.ValidatedTarget`` satisfies this structurally, so this
    module does not need to import it. Read-only properties, so frozen dataclasses fit.
    """

    @property
    def kind(self) -> str: ...

    @property
    def hostname(self) -> str | None: ...

    @property
    def addresses(self) -> Sequence[str]: ...

    @property
    def scan_args(self) -> Sequence[str]: ...


@dataclass(frozen=True, slots=True)
class ScanAllowlist:
    """Parsed ``SCAN_PUBLIC_ALLOWLIST``."""

    hostnames: frozenset[str]
    networks: tuple[IPNetwork, ...]

    def permits(self, target: AllowlistTarget) -> bool:
        """True if the operator explicitly listed this target."""
        if target.kind == "hostname" and target.hostname in self.hostnames:
            return True
        if target.kind == "cidr":
            wanted = ipaddress.ip_network(target.scan_args[0], strict=False)
            return any(_network_within(wanted, allowed) for allowed in self.networks)
        addresses = [ipaddress.ip_address(text) for text in target.addresses]
        return bool(addresses) and all(
            any(address in network for network in self.networks) for address in addresses
        )


def parse_allowlist(entries: Iterable[str]) -> ScanAllowlist:
    """Parse and validate allowlist entries. Raises ``ValueError`` on a bad one."""
    hostnames: set[str] = set()
    networks: list[IPNetwork] = []
    for raw in entries:
        entry = raw.strip().lower()
        if not entry:
            continue
        parsed = _parse_entry(entry)
        if isinstance(parsed, str):
            hostnames.add(parsed)
        else:
            networks.append(parsed)
    return ScanAllowlist(hostnames=frozenset(hostnames), networks=tuple(networks))


# ---------------------------------------------------------------------------
# Internals
# ---------------------------------------------------------------------------


def _network_within(inner: IPNetwork, outer: IPNetwork) -> bool:
    if isinstance(inner, ipaddress.IPv4Network) and isinstance(outer, ipaddress.IPv4Network):
        return inner.subnet_of(outer)
    if isinstance(inner, ipaddress.IPv6Network) and isinstance(outer, ipaddress.IPv6Network):
        return inner.subnet_of(outer)
    return False


def _parse_entry(entry: str) -> str | IPNetwork:
    if "/" in entry:
        try:
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError as exc:
            raise ValueError(
                f"{entry!r} is not a valid network (use the network address, e.g. 203.0.113.0/24)"
            ) from exc
        minimum = MIN_IPV4_PREFIX if network.version == 4 else MIN_IPV6_PREFIX
        if network.prefixlen < minimum:
            raise ValueError(f"{entry!r} is too wide; the smallest prefix allowed is /{minimum}")
        return network
    try:
        address = ipaddress.ip_address(entry)
    except ValueError:
        return _parse_hostname(entry)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return ipaddress.ip_network(f"{address}/{address.max_prefixlen}")


def _parse_hostname(entry: str) -> str:
    hostname = entry.rstrip(".")
    if not hostname.isascii() or len(hostname) > 253:
        raise ValueError(f"{entry!r} is not a valid hostname")
    labels = hostname.split(".")
    if not all(HOSTNAME_LABEL_RE.match(label) for label in labels) or labels[-1].isdigit():
        raise ValueError(f"{entry!r} is not a valid IP address, network or hostname")
    return hostname
