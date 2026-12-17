"""The Nmap engine builds its command from any object with the attributes it needs.

Engines sit below the domain, so they declare small protocols (``NmapTarget``,
``NmapProfile``) instead of importing ``ValidatedTarget`` / ``ScanProfile``. Plain stand-in
objects prove no domain class is required, and the real domain objects still fit.
"""

from __future__ import annotations

from dataclasses import dataclass

from riskreveal.domain.scanning.profiles import PROFILES
from riskreveal.domain.scanning.scope_policy import validate_target
from riskreveal.engines.nmap_engine import build_command


@dataclass(frozen=True)
class FakeProfile:
    name: str = "fake"
    nmap_args: tuple[str, ...] = ("-T3", "--top-ports", "10")
    timeout_seconds: int = 60


@dataclass(frozen=True)
class FakeTarget:
    kind: str
    scan_args: tuple[str, ...]
    host_count: int = 1
    ipv6: bool = False


BASE = ["nmap", "-oX", "-", "--no-stylesheet", "-n", "--open"]


def test_named_or_single_host_skips_ping_discovery() -> None:
    command = build_command("nmap", FakeProfile(), FakeTarget("ip", ("203.0.113.5",)))

    assert command == [*BASE, "-T3", "--top-ports", "10", "-Pn", "203.0.113.5"]


def test_a_range_keeps_host_discovery() -> None:
    command = build_command("nmap", FakeProfile(), FakeTarget("cidr", ("203.0.113.0/30",), 4))

    assert "-Pn" not in command
    assert command[-1] == "203.0.113.0/30"


def test_ipv6_adds_the_flag_before_the_target() -> None:
    command = build_command("nmap", FakeProfile(), FakeTarget("ip", ("2001:db8::5",), ipv6=True))

    assert "-6" in command
    assert command.index("-6") < command.index("2001:db8::5")


def test_real_domain_objects_still_fit_the_protocols() -> None:
    # A real public address: the documentation range 203.0.113.0/24 is (correctly) non-public.
    target = validate_target("8.8.8.8", allow_private=False, resolver=lambda host: ["8.8.8.8"])

    command = build_command("nmap", PROFILES["quick"], target)

    assert command[0] == "nmap"
    assert command[-1] == "8.8.8.8"
    assert "--" not in command[:6]  # options come from the fixed profile only
