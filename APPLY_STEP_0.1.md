# Apply Step 0.1: Repository hygiene

Run everything from the **repository root** (the folder containing `backend/`, `frontend/`,
`infra/`). Use a branch: `git switch -c feature/step-0-1-repo-hygiene dev`

## 1. Copy the package over your repo

Unzip `step-0.1.zip` on top of the repo, allowing it to overwrite. It adds or replaces:

| File | Kind |
|---|---|
| `.gitignore` | replaced (only change: new "Runtime state" and "Generated output" blocks at the end) |
| `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` | replaced (were `TODO.` stubs) |
| `.github/CODEOWNERS`, `.github/pull_request_template.md` | new |
| `docs/DEVELOPMENT_RULES.md`, `docs/DEVELOPMENT_PLAN.md` | new |
| `backend/src/riskreveal/tasks/beat_state.py` | **new** (scheduler that keeps beat state under `var/`) |
| `backend/src/riskreveal/tasks/celery_app.py` | replaced (adds 2 settings + imports; nothing else changed) |
| `backend/tests/unit/test_celery_beat_state.py` | new (9 tests) |

## 2. Delete the committed pickle files and move the decision record

**Bash / WSL**
```bash
git rm backend/celerybeat-schedule.bak backend/celerybeat-schedule.dat backend/celerybeat-schedule.dir
mkdir -p docs/decisions
git mv docs/decisions_0003-risk-score-weighting-is-a-starting-point.md docs/decisions/0003-risk-score-weighting-is-a-starting-point.md
```

**PowerShell**
```powershell
git rm backend/celerybeat-schedule.bak backend/celerybeat-schedule.dat backend/celerybeat-schedule.dir
New-Item -ItemType Directory -Force docs/decisions | Out-Null
git mv docs/decisions_0003-risk-score-weighting-is-a-starting-point.md docs/decisions/0003-risk-score-weighting-is-a-starting-point.md
```

If a beat process left new `celerybeat-schedule.*` files in `backend/`, delete them as well;
they are now ignored. The old files stay in git **history**; that is harmless once nothing
loads them, but never run beat from a checkout of an untrusted old commit.

## 3. One manual edit in `backend/pyproject.toml`

Find this block (around line 69):

```toml
# NOTE: no [project.scripts] entry yet. backend/src/riskreveal/cli/commands.py
# is still a stub (per the skeleton script) — adding a console-script entry
# point that points at code which doesn't exist yet is exactly the kind of
# "looks fine until someone runs it" bug this project is trying to get away
# from. It gets added back in the batch that actually implements the CLI.
```

Replace the whole comment with:

```toml
[project.scripts]
riskreveal = "riskreveal.cli.commands:app"
```

(Leave `[build-system]` right after it.) Then reinstall so the command exists:
`cd backend && uv sync --extra dev`

## 4. Verify (from `backend/`)

```bash
uv run ruff check src tests
uv run mypy src
uv run pytest tests/unit -q          # expect 695 passed (686 existing + 9 new)
uv run riskreveal --help             # lists load-kev, load-epss, feed-status, ...
```

Beat check (needs `.env` configured; stop with Ctrl+C after a few seconds):

```bash
uv run celery -A riskreveal.tasks.celery_app:celery_app beat --loglevel=INFO
# expect: "db -> var/celerybeat-schedule" and a new backend/var/ folder
git status --short                   # backend/var/ must NOT appear (it is ignored)
```

## 5. Commit

```bash
git add -A
git commit -m "chore: repo hygiene - remove committed beat pickle, keep beat state in var/, add docs"
```

## 6. Do these separately

**a) Format the 21 files that already fail `ruff format --check`** (its own commit, so review stays clean):
```bash
cd backend && uv run ruff format src tests
uv run pytest tests/unit -q          # still 695 passed
git commit -am "style: apply ruff format"
```
This is purely mechanical; I verified `ruff check`, `mypy` and the unit tests are unchanged by it.

**b) GitHub settings (cannot be done in code):**
- Repo **Settings → Code security → Private vulnerability reporting → Enable** (`SECURITY.md` relies on it).
- Check that `@Omkekan` in `.github/CODEOWNERS` is the right account.
- Enable branch protection on `main` and `dev` later, when CI exists (Step 0.2).

**c) Decide a license.** `LICENSE` is still `# TODO: LICENSE`. I did not choose one for you,
because it is a legal decision. The README says "all rights reserved until a license is added".

## Things I changed my mind about while testing (so you are not surprised)

- A first version created `var/` from a Celery start-up signal. A real beat run proved that
  fires too late and beat crashed, so it is now a small scheduler subclass (`beat_state.py`).
- My first `.gitignore` used a bare `reports/`, which would also have hidden your real source
  package `domain/reports/`. It is now anchored to the repo root.
- Plain `uv sync` installs **no** pytest/ruff/mypy because they sit in an "extra". The docs say
  `uv sync --extra dev`. Step 0.2 will move them into a dependency group so plain `uv sync` works.
