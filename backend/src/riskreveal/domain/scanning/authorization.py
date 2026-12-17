"""Operator allowlist for scanning *public* targets.

The scope policy (``scope_policy.py``) decides whether an address is *safe to
reach* (no metadata endpoint, no internal ranges unless opted in). It cannot
decide whether the person asking is *allowed* to scan it. Until per-user
ownership verification exists (DNS TXT / HTTP token), this module is the
interim control and it **fails closed**:

* A target whose addresses are all private/loopback is accepted here. The
  scope policy has already refused those unless the operator enabled
  ``SCAN_PRIVATE_RANGES_ALLOWED``, so enabling that flag is the operator's
  explicit decision.
* Any target containing a public address is accepted only if the operator
  listed it in ``SCAN_PUBLIC_ALLOWLIST`` (comma separated): an exact
  hostname, a single IP, or a CIDR range. Hostname entries match the exact
  name only, never subdomains.
* Allowlisted ranges must be no wider than /16 (IPv4) or /48 (IPv6), so a
  typo such as ``0.0.0.0/0`` cannot silently open the whole internet.

Parsing and matching of the allowlist itself live in ``riskreveal.shared.network`` (so
``config`` can validate it without importing this package); this module applies it to a
validated target. Pure standard library.
"""

from __future__ import annotations

import ipaddress

from riskreveal.domain.scanning.scope_policy import ValidatedTarget
from riskreveal.shared.network import ScanAllowlist, ScopeError


def check_authorized(target: ValidatedTarget, *, allowlist: ScanAllowlist) -> None:
    """Raise :class:`ScopeError` unless the target may be scanned."""
    if _is_non_public(target):
        return  # the scope policy already required the operator's private-range opt-in
    if allowlist.permits(target):
        return
    raise ScopeError(
        "This target is public and is not on this server's list of scannable public "
        "targets. Only scan systems you own or have written permission to test; the "
        "server operator must add the target to SCAN_PUBLIC_ALLOWLIST first."
    )


def _is_non_public(target: ValidatedTarget) -> bool:
    if target.kind == "cidr":
        network = ipaddress.ip_network(target.scan_args[0], strict=False)
        return not network.network_address.is_global and not network[-1].is_global
    addresses = [ipaddress.ip_address(text) for text in target.addresses]
    # An empty list must never count as "all private".
    return bool(addresses) and all(not address.is_global for address in addresses)
