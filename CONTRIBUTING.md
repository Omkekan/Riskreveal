# Contributing to RiskReveal

Thank you for helping. This project is a security tool, so quality and safety matter more
than speed. The authoritative rules are in
[`docs/DEVELOPMENT_RULES.md`](docs/DEVELOPMENT_RULES.md); this page is the short version.

## Set up

Follow the [Quick start in the README](README.md#quick-start-development). You need Python
3.12+, uv, Docker and Nmap. Install with `uv sync` (it includes the test and lint tools).
Integration tests need Docker running. Optionally enable local hooks:
`cd backend && uv run pre-commit install --install-hooks`.

## Workflow

External contributors must get prior written permission from the repository owner before
starting work or opening a pull request. Request permission by opening an issue describing
the proposed change and wait for explicit approval.

1. Pick a step from [`docs/DEVELOPMENT_PLAN.md`](docs/DEVELOPMENT_PLAN.md) (or open an issue first).
2. Branch from `dev`: `feature/<topic>`, `fix/<topic>` or `security/<topic>`.
3. **Write a failing test first** for a bug; write the acceptance test for a feature.
4. Make the smallest correct change.
5. Run the checks below until they all pass.
6. Open a pull request into `dev` and fill in the checklist.

`main` is releasable and `dev` is the integration branch. Do not push to either directly,
and do not force-push shared branches.

## Checks (run from `backend/`)

```bash
uv run python scripts/check.py --fast        # quick: style, types, security lint, architecture
uv run python scripts/check.py               # everything CI runs (integration tests need Docker)
```

This is exactly what CI runs: `ruff`, `mypy --strict`, `bandit`, import-architecture contracts,
duplicate-code check, dependency audit and the tests (coverage must stay at or above 90 %).
CI additionally runs a `gitleaks` secret scan. A pull request cannot merge until CI is green.

**Architecture contracts** (`[tool.importlinter]` in `pyproject.toml`) forbid new import cycles
and upward imports. Each `ignore_imports` entry there is known debt tied to a plan step; never add
one. If you break a contract, fix the import instead.

## Commits and pull requests

- [Conventional Commits](https://www.conventionalcommits.org): `feat:`, `fix:`,
  `security:`, `refactor:`, `test:`, `docs:`, `chore:`.
- One logical change per commit; aim for pull requests under about 400 changed lines.
- Update docs, `.env.example` and the [changelog](CHANGELOG.md) in the same pull request.

## The rules that matter most

- **All input is hostile**: users, scanned hosts, threat feeds, the queue. Validate with bounds.
- **Every query is scoped to the owner**; another user's id returns `404`.
- **No** `shell=True`, `pickle`, `eval`, or string-built SQL. **No** secrets in git, logs or errors.
- **Bound and stream** large data; never buffer unbounded input in memory.
- **Full type hints** (`mypy --strict`); modules do not import each other in cycles.
- Never claim a check passed unless you ran it.

## Reporting security issues

Do not use public issues. See [SECURITY.md](SECURITY.md).

## Ethics

Contributions must keep RiskReveal a **detection** tool: no exploit payloads, no evasion of
security controls, no destructive checks. Scope enforcement must never be weakened.
