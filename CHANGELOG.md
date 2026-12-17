# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project is pre-release, so
everything is under **Unreleased** until the first tagged version.

## [Unreleased]

### Added
- Shared kernel package `riskreveal/shared/` (`vocab`, `cve_id`, `distro`, `network`): small, standard-library-only building blocks used by several parts of the app, enforced by an import contract.
- Tests showing the Nmap engine and the scan allowlist work with plain stand-in objects (no domain classes needed).
- Project foundation: FastAPI backend, account authentication, Nmap scanning, strict target
  scope enforcement, CVE matching, CISA KEV and EPSS feeds, and explainable risk scoring.
- NVD CVE parsing and matching for exact versions, version ranges and platform requirements.
- Continuous integration (`.github/workflows/ci.yml`): style/types/security/architecture
  gates, tests with a 90 % coverage gate and a real PostgreSQL, a dependency vulnerability
  audit (also weekly), and a `gitleaks` secret scan of the tree and of each pull request's
  commits. GitHub Actions are pinned to commit SHAs.
- `backend/scripts/check.py`: one cross-platform command that runs every CI gate locally.
- Architecture contracts (`import-linter`) that fail on new import cycles or upward imports;
  the 7 existing violations are listed as explicit debt in `pyproject.toml`.
- Complexity limit of 10 (ruff `C901`); `bandit`, `pip-audit`, `radon`, `pylint` (duplicate
  code only) added as development tools.
- `.pre-commit-config.yaml`, `.gitattributes` (LF line endings everywhere), `.gitleaks.toml`
  and Dependabot configuration with a 14-day cooldown.
- Project documentation: `README.md`, `SECURITY.md`, `CONTRIBUTING.md`.
- `docs/DEVELOPMENT_RULES.md` (security, design, performance and testing rules) and
  `docs/DEVELOPMENT_PLAN.md` (phased roadmap).
- `.github/CODEOWNERS` and a pull request template with the review checklist.
- Added the MIT License with strict authorized-use conditions and a liability disclaimer.
- `riskreveal` console command (`[project.scripts]`), alongside `python -m riskreveal.cli`.
- Regression tests that keep Celery beat state out of the repository.

### Fixed
- Prevented Starlette debug mode from returning unhandled exception tracebacks in API
  responses.
- Corrected CVE matching for NVD records with wildcarded update fields.
- Fixed environment-variable matching and parsing for settings such as `CORS_ORIGINS`.

### Changed
- Moved shared definitions into `riskreveal/shared/` so no part of the code has to import its
  neighbour: finding/scan enums (from `domain/findings/enums.py`, `domain/scanning/enums.py`),
  the CVE-id format and distro detection (from `domain/intelligence/`), and `ScopeError` plus the
  scan-allowlist parser (from `domain/scanning/`). Behaviour is unchanged.
- `domain/findings/enrichment.py` is now `domain/intelligence/finding_enrichment.py`; the findings
  repository takes generic `extra_filters`, and the KEV filter is built on the intelligence side.
- The Nmap engine declares small protocols for the target and profile it reads instead of importing
  domain classes.
- Architecture contracts: 10 of the 12 known-debt `ignore_imports` entries are gone (2 remain,
  scheduled for plan steps 1.2 and 1.3).
- All development tools now live in one `[dependency-groups].dev`, so plain `uv sync`
  installs them (previously the test tools sat in an optional extra and were skipped).
- Three functions above the complexity limit and one type-only XML import carry explicit,
  commented `noqa`/`nosec` markers (debt: Steps 0.5, 1.3, 3.1).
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
- Upgraded vulnerable dependencies reported by `pip-audit`: `dnspython`, `semver`, the
  `opentelemetry-*` family and `filelock` (the audit now reports none).
- Closed the risk of code execution through a tampered, committed beat schedule file.
