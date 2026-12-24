"""The shared kernel's network module works on its own, without any domain class.

``config`` validates the operator's allowlist and the scanning domain enforces it. Both use
``riskreveal.shared.network``, which must therefore not need ``ValidatedTarget``. These tests
use a plain stand-in object to prove the allowlist only relies on the small protocol it declares.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from riskreveal.shared.errors import DomainError
from riskreveal.shared.network import (
    HOSTNAME_LABEL_RE,
    ScanAllowlist,
    ScopeError,
    parse_allowlist,
)


@dataclass(frozen=True)
class FakeTarget:
    """Not a ``ValidatedTarget``: only the attributes the allowlist reads."""

    kind: str
    scan_args: tuple[str, ...]
    addresses: tuple[str, ...] = ()
    hostname: str | None = None


def _allowlist() -> ScanAllowlist:
    return parse_allowlist(["Scan.Example.com", "203.0.113.0/24", "198.51.100.7"])


def test_hostname_must_match_exactly_never_a_subdomain() -> None:
    allowlist = _allowlist()

    listed = FakeTarget("hostname", ("203.0.113.9",), ("203.0.113.9",), "scan.example.com")
    other = FakeTarget("hostname", ("192.0.2.9",), ("192.0.2.9",), "evil.scan.example.com")

    assert allowlist.permits(listed)
    assert not allowlist.permits(other)


def test_single_ip_is_permitted_only_inside_a_listed_network() -> None:
    allowlist = _allowlist()

    assert allowlist.permits(FakeTarget("ip", ("203.0.113.50",), ("203.0.113.50",)))
    assert allowlist.permits(FakeTarget("ip", ("198.51.100.7",), ("198.51.100.7",)))
    assert not allowlist.permits(FakeTarget("ip", ("198.51.100.8",), ("198.51.100.8",)))


def test_a_range_must_fit_inside_a_listed_network() -> None:
    allowlist = _allowlist()

    assert allowlist.permits(FakeTarget("cidr", ("203.0.113.0/25",)))
    assert not allowlist.permits(FakeTarget("cidr", ("203.0.0.0/16",)))


def test_a_target_with_no_known_addresses_is_never_permitted() -> None:
    # Failing closed: "all of zero addresses are listed" must not read as "permitted".
    assert not _allowlist().permits(FakeTarget("ip", (), ()))


@pytest.mark.parametrize("entry", ["0.0.0.0/0", "10.0.0.0/8", "2001:db8::/32"])
def test_overly_wide_ranges_are_rejected(entry: str) -> None:
    with pytest.raises(ValueError, match="too wide"):
        parse_allowlist([entry])


@pytest.mark.parametrize(
    "entry", ["-bad.example.com", "bad..example.com", "has space.com", "1.2.3"]
)
def test_invalid_entries_are_rejected(entry: str) -> None:
    with pytest.raises(ValueError, match="not a valid"):
        parse_allowlist([entry])


def test_blank_entries_are_ignored() -> None:
    parsed = parse_allowlist(["", "  ", "203.0.113.0/24"])

    assert parsed.hostnames == frozenset()
    assert len(parsed.networks) == 1


def test_scope_error_is_a_domain_error_with_a_user_safe_message() -> None:
    error = ScopeError("This target is not allowed.")

    assert isinstance(error, DomainError)
    assert not isinstance(error, ValueError)  # PY-07: domain errors don't masquerade as ValueError
    assert (error.status_code, error.code) == (422, "scope_violation")
    assert str(error) == error.message == "This target is not allowed."


def test_hostname_label_rule_is_defined_once_and_used_by_the_scope_policy() -> None:
    from riskreveal.domain.scanning import scope_policy

    assert scope_policy.HOSTNAME_LABEL_RE is HOSTNAME_LABEL_RE
    assert HOSTNAME_LABEL_RE.match("good-label-1")
    assert not HOSTNAME_LABEL_RE.match("-leading")
    assert not HOSTNAME_LABEL_RE.match("trailing-")
    assert not HOSTNAME_LABEL_RE.match("a" * 64)
