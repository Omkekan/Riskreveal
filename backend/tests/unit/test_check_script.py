"""``scripts/check.py`` is the local twin of CI; these tests stop its gate list from drifting.

If a gate is quietly dropped from the script, developers stop seeing failures locally that CI
will still reject (or the reverse). The gate *names* are the contract, so they are asserted.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Iterator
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
