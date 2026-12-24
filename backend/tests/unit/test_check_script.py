"""``scripts/check.py`` is the local twin of CI; these tests stop its gate list from drifting.

If a gate is quietly dropped from the script, developers stop seeing failures locally that CI
will still reject (or the reverse). The gate *names* are the contract, so they are asserted.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Iterator
from datetime import date
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check.py"

pytestmark = pytest.mark.skipif(not SCRIPT.is_file(), reason="scripts/check.py not present")


@pytest.fixture(scope="module")
def check() -> Iterator[ModuleType]:
    name = "riskreveal_check_script"
    spec = importlib.util.spec_from_file_location(name, SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look the module up by name while it loads
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.modules.pop(name, None)


REQUIRED_GATES = {
    "ruff lint",
    "ruff format",
    "mypy --strict",
    "bandit",
    "import architecture",
    "duplicate code",
    "dependency audit",
    "tests",
}


def test_every_required_gate_is_present(check: ModuleType) -> None:
    names = {gate.name for gate in check.build_gates(unit_only=False)}

    assert names >= REQUIRED_GATES


def test_fast_mode_only_skips_the_slow_gates(check: ModuleType) -> None:
    slow = {gate.name for gate in check.build_gates(unit_only=False) if gate.slow}

    assert slow == {"dependency audit", "tests"}


def test_unit_only_mode_does_not_need_docker(check: ModuleType) -> None:
    gates = {gate.name: gate for gate in check.build_gates(unit_only=True)}
    full = {gate.name: gate for gate in check.build_gates(unit_only=False)}

    assert not gates["tests"].needs_docker
    assert full["tests"].needs_docker


# ---------------------------------------------------------------------------------------
# audit-ignores.toml: accepted vulnerabilities must carry a reason and an expiry (SEC-81).
# ---------------------------------------------------------------------------------------

TODAY = date(2026, 12, 23)


def _write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "audit-ignores.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_a_missing_ignore_file_means_nothing_is_ignored(check: ModuleType, tmp_path: Path) -> None:
    assert check.load_audit_ignores(tmp_path / "nope.toml", today=TODAY) == ([], [])


def test_an_unexpired_entry_with_a_reason_is_honoured(check: ModuleType, tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        '[[ignore]]\nid = "CVE-2026-1"\nreason = "no fix yet, code path unused"\n'
        "expires = 2027-01-01\n",
    )

    assert check.load_audit_ignores(path, today=TODAY) == (["CVE-2026-1"], [])


def test_an_expired_entry_becomes_a_failure_not_a_silent_pass(
    check: ModuleType, tmp_path: Path
) -> None:
    path = _write(
        tmp_path,
        '[[ignore]]\nid = "CVE-2026-1"\nreason = "was fine"\nexpires = 2026-12-22\n',
    )

    active, problems = check.load_audit_ignores(path, today=TODAY)

    assert active == []
    assert len(problems) == 1
    assert "CVE-2026-1" in problems[0]
    assert "2026-12-22" in problems[0]


def test_the_last_day_of_the_acceptance_still_counts(check: ModuleType, tmp_path: Path) -> None:
    path = _write(tmp_path, '[[ignore]]\nid = "CVE-2026-1"\nreason = "ok"\nexpires = 2026-12-23\n')

    assert check.load_audit_ignores(path, today=TODAY) == (["CVE-2026-1"], [])


@pytest.mark.parametrize(
    "entry",
    [
        'reason = "r"\nexpires = 2027-01-01\n',  # no id
        'id = "CVE-2026-1"\nexpires = 2027-01-01\n',  # no reason
        'id = "CVE-2026-1"\nreason = "   "\nexpires = 2027-01-01\n',  # blank reason
        'id = "CVE-2026-1"\nreason = "r"\n',  # no expiry: would live forever
        'id = "CVE-2026-1"\nreason = "r"\nexpires = "2027-01-01"\n',  # a string, not a date
    ],
)
def test_incomplete_entries_are_rejected(check: ModuleType, tmp_path: Path, entry: str) -> None:
    active, problems = check.load_audit_ignores(
        _write(tmp_path, f"[[ignore]]\n{entry}"), today=TODAY
    )

    assert active == []
    assert problems


def test_the_real_ignore_file_is_valid_today(check: ModuleType) -> None:
    # Guards the file shipped in the repository, including that nothing in it is already stale.
    _, problems = check.load_audit_ignores(check.AUDIT_IGNORES, today=date.today())

    assert problems == []


def test_audit_only_mode_runs_just_the_audit(check: ModuleType) -> None:
    gates = [gate.name for gate in check.build_gates(unit_only=False)]

    assert "dependency audit" in gates  # --audit-only filters on this exact name
