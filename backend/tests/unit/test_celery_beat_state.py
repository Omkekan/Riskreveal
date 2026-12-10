"""Celery beat's state file is a pickle, so it must never live in (or be committed to) the repo.

``celerybeat-schedule.*`` used to be committed because Celery writes it into the current
directory by default. Loading a tampered pickle runs attacker code on whoever starts beat
(rules SEC-05, GIT-05). These tests keep the fix in place: the file is written under the
git-ignored ``var/`` directory, that directory is created when beat starts, and the
ignore rules cover both the new location and the old default one.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from celery.utils.imports import symbol_by_name

from riskreveal.tasks.beat_state import (
    BEAT_SCHEDULE_FILE,
    BEAT_SCHEDULER_PATH,
    BEAT_STATE_DIR,
    StatePersistentScheduler,
)
from riskreveal.tasks.celery_app import celery_app

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_beat_state_file_is_configured_under_the_runtime_dir() -> None:
    configured = Path(celery_app.conf.beat_schedule_filename)

    assert configured == BEAT_SCHEDULE_FILE
    assert configured.parent == BEAT_STATE_DIR
    # Relative on purpose: it resolves against the directory beat is started from.
    assert not configured.is_absolute()


def test_celery_is_configured_to_use_our_scheduler() -> None:
    assert celery_app.conf.beat_scheduler == BEAT_SCHEDULER_PATH
    assert symbol_by_name(BEAT_SCHEDULER_PATH) is StatePersistentScheduler


def test_scheduler_creates_the_runtime_dir_before_opening_the_state_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Celery opens the file while constructing the scheduler, so the directory must
    # already exist by then (a start-up signal is too late: that was the first attempt).
    monkeypatch.chdir(tmp_path)
    assert not (tmp_path / BEAT_STATE_DIR).exists()

    scheduler = StatePersistentScheduler(app=celery_app, schedule_filename=str(BEAT_SCHEDULE_FILE))
    scheduler.close()

    assert (tmp_path / BEAT_STATE_DIR).is_dir()
    assert any((tmp_path / BEAT_STATE_DIR).iterdir()), "state file should exist under var/"
    assert not list(tmp_path.glob("celerybeat-schedule*")), "nothing may land beside the code"


def test_scheduler_can_restart_when_the_dir_already_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)

    for _ in range(2):
        StatePersistentScheduler(app=celery_app, schedule_filename=str(BEAT_SCHEDULE_FILE)).close()

    assert (tmp_path / BEAT_STATE_DIR).is_dir()


@pytest.fixture
def gitignore_lines() -> set[str]:
    path = REPO_ROOT / ".gitignore"
    if not path.is_file():  # e.g. tests run from an exported package without the repo root
        pytest.skip("repo-level .gitignore not found")
    return {line.strip() for line in path.read_text(encoding="utf-8").splitlines()}


@pytest.mark.parametrize(
    "pattern",
    [
        "celerybeat-schedule*",  # Celery's default location (the original leak)
        "/backend/var/",  # where we now write it
        "*.pid",
        ".env",
    ],
)
def test_runtime_state_and_secrets_are_gitignored(gitignore_lines: set[str], pattern: str) -> None:
    assert pattern in gitignore_lines


def test_gitignore_does_not_hide_the_reports_source_package(gitignore_lines: set[str]) -> None:
    # A bare ``reports/`` rule would silently ignore src/riskreveal/domain/reports/.
    assert "reports/" not in gitignore_lines
    assert "var/" not in gitignore_lines
