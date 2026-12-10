# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project is pre-release, so
everything is under **Unreleased** until the first tagged version.

## [Unreleased]

### Added
- Project documentation: `README.md`, `SECURITY.md`, `CONTRIBUTING.md`.
- `docs/DEVELOPMENT_RULES.md` (security, design, performance and testing rules) and
  `docs/DEVELOPMENT_PLAN.md` (phased roadmap).
- `.github/CODEOWNERS` and a pull request template with the review checklist.
- `riskreveal` console command (`[project.scripts]`), alongside `python -m riskreveal.cli`.
- Regression tests that keep Celery beat state out of the repository.

### Changed
- Celery beat now stores its schedule under the git-ignored `backend/var/` directory
  (`tasks/beat_state.py`) instead of the current working directory.
- `.gitignore` also covers runtime state (`celerybeat-schedule*`, `*.pid`) and generated
  reports.
- The decision record moved to `docs/decisions/0003-risk-score-weighting-is-a-starting-point.md`,
  which is the path the source code already referenced.

### Removed
- Committed `backend/celerybeat-schedule.{bak,dat,dir}`. Celery's schedule file is a pickle
  and must not be stored in version control.

### Security
- Closed the risk of code execution through a tampered, committed beat schedule file.

### Baseline (already in the codebase)
- FastAPI backend with account auth, strict scan-scope policy, Nmap scanning, CVE matching,
  CISA KEV and EPSS feeds, and explainable risk scoring.
