"""``.github/dependabot.yml`` keeps the settings GitHub actually accepts and we rely on.

GitHub validates this file itself and, if anything in it is invalid, Dependabot stops creating
updates altogether. Its validator is stricter than the public JSON schema: for example it rejects
``semver-major-days`` for the ``github-actions`` ecosystem. These tests encode what we learned the
hard way, and that every ecosystem sends its pull requests through ``dev`` (not ``main``).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

CONFIG = Path(__file__).resolve().parents[3] / ".github" / "dependabot.yml"

pytestmark = pytest.mark.skipif(not CONFIG.is_file(), reason="repo-level dependabot.yml not found")


def _active_lines() -> list[str]:
    """The file without comments and blank lines (the comments explain why keys are absent)."""
    lines = CONFIG.read_text(encoding="utf-8").splitlines()
    return [line for line in lines if line.strip() and not line.lstrip().startswith("#")]


def test_no_semver_cooldown_keys_are_used() -> None:
    # GitHub: "'semver-major-days' is not supported for the package ecosystem 'github-actions'".
    # It is unverified for uv, so only default-days is used anywhere.
    offenders = [line.strip() for line in _active_lines() if "semver-" in line]

    assert offenders == []


def test_every_ecosystem_targets_dev() -> None:
    lines = _active_lines()
    ecosystems = [line for line in lines if "package-ecosystem:" in line]
    targets = [line for line in lines if re.match(r'\s*target-branch:\s*"?dev"?\s*$', line)]

    assert len(ecosystems) >= 2
    assert len(targets) == len(ecosystems)


def test_minor_and_patch_updates_are_grouped() -> None:
    lines = _active_lines()
    ecosystems = [line for line in lines if "package-ecosystem:" in line]
    groups = [line for line in lines if re.match(r"\s*groups:\s*$", line)]

    assert len(groups) == len(ecosystems)
