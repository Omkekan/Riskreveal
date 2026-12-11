"""Run every quality gate, the same way CI does, with one command.

    uv run python scripts/check.py              # everything (needs Docker for integration tests)
    uv run python scripts/check.py --fast       # style, types, security lint, architecture: ~20 s
    uv run python scripts/check.py --unit-only  # also unit tests, but no Docker
    uv run python scripts/check.py --offline    # skip the dependency vulnerability audit

Every gate runs even if an earlier one fails, so one run shows everything that is wrong.
Exit status is 0 only if all gates passed. Nothing here uses a shell (rule SEC-40): each
tool is started from an argument list, from the same virtual environment as this script.

Keep this list in step with ``.github/workflows/ci.yml``; a test checks the main gates exist.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
PYTHON_PATHS = ("src", "tests")


@dataclass(frozen=True, slots=True)
class Gate:
    """One check. ``run`` returns the process exit status (0 = passed) and its output."""

    name: str
    run: Callable[[], tuple[int, str]]
    slow: bool = False  # skipped by --fast
    needs_network: bool = False  # skipped by --offline
    needs_docker: bool = False  # skipped by --unit-only


def _tool(name: str) -> str:
    """Path of a tool installed next to this interpreter (so the right venv is used)."""
    found = shutil.which(name, path=str(Path(sys.executable).parent))
    if found is None:
        raise SystemExit(f"'{name}' is not installed in this environment. Run: uv sync")
    return found


def _exec(command: Sequence[str], cwd: Path = BACKEND) -> tuple[int, str]:
    completed = subprocess.run(  # noqa: S603  # fixed argument list, no shell
        list(command),
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
    )
    return completed.returncode, (completed.stdout + completed.stderr).strip()


def _simple(*command: str) -> Callable[[], tuple[int, str]]:
    return lambda: _exec(command)


def _audit_dependencies() -> tuple[int, str]:
    """Check the *locked* dependencies against known vulnerabilities (needs network)."""
    uv = shutil.which("uv")
    if uv is None:
        return 1, "uv is required to export the lockfile for the audit (https://docs.astral.sh/uv/)"
    code, exported = _exec([uv, "export", "--frozen", "--no-hashes", "--no-emit-project", "-q"])
    if code != 0:
        return code, exported
    with tempfile.TemporaryDirectory() as tmp:
        requirements = Path(tmp) / "requirements.txt"
        requirements.write_text(exported + "\n", encoding="utf-8")
        return _exec(
            [
                _tool("pip-audit"),
                "-r",
                str(requirements),
                "--no-deps",
                "--disable-pip",
                "--progress-spinner",
                "off",
            ]
        )


def build_gates(*, unit_only: bool) -> list[Gate]:
    python = sys.executable
    pytest = [python, "-m", "pytest", "-p", "no:cacheprovider"]
    if unit_only:
        pytest_command = [*pytest, "tests/unit", "--no-cov", "-q"]
    else:
        pytest_command = [*pytest, "--cov-fail-under=90", "-q"]

    return [
        Gate("ruff lint", _simple(_tool("ruff"), "check", *PYTHON_PATHS)),
        Gate("ruff format", _simple(_tool("ruff"), "format", "--check", *PYTHON_PATHS)),
        Gate("mypy --strict", _simple(_tool("mypy"), "src")),
        Gate("bandit", _simple(_tool("bandit"), "-r", "src", "-c", "pyproject.toml", "-q")),
        Gate("import architecture", _simple(_tool("lint-imports"))),
        Gate(
            "duplicate code",
            _simple(
                _tool("pylint"),
                "src/riskreveal",
                "--disable=all",
                "--enable=duplicate-code",
                "--min-similarity-lines=6",
                "--score=n",
            ),
        ),
        Gate("dependency audit", _audit_dependencies, slow=True, needs_network=True),
        Gate(
            "tests",
            _simple(*pytest_command),
            slow=True,
            needs_docker=not unit_only,
        ),
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run all quality gates.")
    parser.add_argument("--fast", action="store_true", help="skip slow gates (audit and tests)")
    parser.add_argument("--unit-only", action="store_true", help="unit tests only, no Docker")
    parser.add_argument("--offline", action="store_true", help="skip gates that need the network")
    args = parser.parse_args(argv)

    failed: list[str] = []
    for gate in build_gates(unit_only=args.unit_only):
        if args.fast and gate.slow:
            print(f"[skip] {gate.name} (--fast)")
            continue
        if args.offline and gate.needs_network:
            print(f"[skip] {gate.name} (--offline)")
            continue
        started = time.perf_counter()
        status, output = gate.run()
        elapsed = time.perf_counter() - started
        if status == 0:
            print(f"[ ok ] {gate.name} ({elapsed:.1f}s)")
        else:
            failed.append(gate.name)
            print(f"[FAIL] {gate.name} ({elapsed:.1f}s)")
            print(output)

    print()
    if failed:
        print(f"{len(failed)} gate(s) failed: {', '.join(failed)}")
        return 1
    print("All gates passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
