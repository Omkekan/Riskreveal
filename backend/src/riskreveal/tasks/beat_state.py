"""Where Celery beat keeps its bookkeeping, and the scheduler that makes sure it exists.

Beat remembers when each job last ran in a ``shelve`` file, which is a *pickle*: loading
a tampered one runs code as whoever starts beat. By default Celery writes that file into
the current directory, which is how ``celerybeat-schedule.*`` once got committed to git.
We write it under the git-ignored ``var/`` directory instead (rules SEC-05, GIT-05).

Celery opens the file while it is constructing the scheduler, *before* any start-up signal
fires, so the directory has to be created by the scheduler itself.
"""

from __future__ import annotations

from pathlib import Path

from celery.beat import PersistentScheduler

# Relative to the directory beat is started from (``backend/``). Git-ignored.
BEAT_STATE_DIR = Path("var")
BEAT_SCHEDULE_FILE = BEAT_STATE_DIR / "celerybeat-schedule"

# Dotted path in the form Celery's ``beat_scheduler`` setting expects.
BEAT_SCHEDULER_PATH = "riskreveal.tasks.beat_state:StatePersistentScheduler"


class StatePersistentScheduler(PersistentScheduler):  # type: ignore[misc]  # Celery ships no type hints
    """``PersistentScheduler`` that creates the state file's directory first."""

    def setup_schedule(self) -> None:
        Path(self.schedule_filename).parent.mkdir(parents=True, exist_ok=True)
        super().setup_schedule()
