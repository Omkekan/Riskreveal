# RiskReveal

A vulnerability scanner that finds exposed services, matches them against real threat
intelligence, and ranks the results by **actual risk**, not just a severity label.

> **Status: pre-release (v2 rebuild).** The backend core works and is well tested; the
> frontend is a skeleton. See [What works today](#what-works-today). Only scan systems
> you own or have **written permission** to test.

## What it does

1. **Scans** a target with Nmap using fixed, safe profiles (`quick`, `standard`).
2. **Normalizes** the output into assets and findings, attributed to the correct host.
3. **Matches** detected software against CVE data (NVD), flagging back-port risk.
4. **Ranks** each finding using CVSS, CISA KEV (known exploited) and EPSS (exploit
   probability), with a written explanation of the score.

Design principles: secure by default and fail-closed, honest about uncertainty ("no data"
is never reported as "safe"), deterministic detection first, AI assistance later.

## What works today

| Area | State |
|---|---|
| Accounts and auth (register, login, refresh, `/me`) | Working |
| Scan lifecycle with strict target validation (SSRF and scope policy) | Working |
| Nmap engine, XML parsing, findings per host | Working |
| CVE matching, CISA KEV and EPSS feeds, NVD client, risk scoring | Working |
| REST API: `/auth`, `/scans`, `/findings`, `/assets`, `/healthz` | Working |
| CLI maintenance commands (`riskreveal --help`) | Working |
| Nuclei, authenticated scanning (SSH/WinRM), reports, remediation, AI agents | Planned |
| Web frontend | Skeleton only |

The full roadmap is in [`docs/DEVELOPMENT_PLAN.md`](docs/DEVELOPMENT_PLAN.md).

## Quick start (development)

**Prerequisites:** Python 3.12+, [uv](https://docs.astral.sh/uv/), Docker, and
[Nmap](https://nmap.org/download) on your `PATH`. Works on Windows (PowerShell) and
Linux/WSL/macOS. Node.js and pnpm are only needed for the frontend.

### 1. Start PostgreSQL and Redis

```bash
cd infra
cp .env.example .env            # PowerShell: Copy-Item .env.example .env
docker compose up -d
```

This binds PostgreSQL to `127.0.0.1:5433` and Redis to `127.0.0.1:6380` (loopback only).
Set a strong `POSTGRES_PASSWORD` in `infra/.env`.

### 2. Configure the backend

```bash
cd ../backend
cp .env.example .env            # PowerShell: Copy-Item .env.example .env
uv sync
```

This installs the app and every development tool (`pytest`, `ruff`, `mypy`, ...) from the
lockfile. In production images use `uv sync --no-dev`.

Edit `backend/.env`:

- `DATABASE_URL`: the password **must match** `POSTGRES_PASSWORD` from `infra/.env`.
- `JWT_SECRET_KEY`: generate with
  `uv run python -c "import secrets; print(secrets.token_urlsafe(48))"`
- `FERNET_KEY`: generate with
  `uv run python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`

The app **refuses to start** if `JWT_SECRET_KEY`, `FERNET_KEY` or `DATABASE_URL` is missing
or malformed. This is deliberate. Never commit `.env`.

### 3. Create the database tables

```bash
uv run alembic upgrade head
```

### 4. Run the services (separate terminals, from `backend/`)

```bash
# API
uv run uvicorn riskreveal.main:app --reload --host 127.0.0.1 --port 8000

# Worker (executes scans; --pool=solo is required on Windows and fine elsewhere)
uv run celery -A riskreveal.tasks.celery_app:celery_app worker --pool=solo --loglevel=INFO

# Scheduler (optional; refreshes threat feeds periodically). Run only ONE.
uv run celery -A riskreveal.tasks.celery_app:celery_app beat --loglevel=INFO
```

Check it is up: <http://127.0.0.1:8000/healthz>. In development, interactive API docs are at
<http://127.0.0.1:8000/docs> (disabled in production).

### 5. Load threat intelligence

```bash
uv run riskreveal refresh-feeds      # CISA KEV + FIRST EPSS, only if stale
uv run riskreveal feed-status
```

### 6. Allow a scan target

With default settings the scanner refuses **every** target: private ranges and public
addresses are both off. This is intentional (fail-closed). Choose what you are allowed to scan
in `backend/.env`:

```ini
# Your own lab / home network
SCAN_PRIVATE_RANGES_ALLOWED=true

# Specific public ranges you are authorized to test (comma separated CIDRs)
SCAN_PUBLIC_ALLOWLIST=203.0.113.0/24
```

Loopback, link-local, multicast, cloud-metadata and reserved addresses are **never**
scannable, regardless of settings.

## Command-line tools

```text
riskreveal load-kev | load-epss      import threat feeds (optionally from a local file)
riskreveal feed-status               when each feed was last imported
riskreveal refresh-feeds             refresh feeds if stale
riskreveal sync-cves <cpe>           download NVD CVEs for one product
riskreveal match-scan <scan-id>      match a completed scan against stored CVE data
```

`python -m riskreveal.cli ...` is equivalent.

## Running the tests and quality checks

From `backend/`:

```bash
uv run python scripts/check.py --fast         # ~10 s: style, types, security lint, architecture
uv run python scripts/check.py --unit-only    # plus dependency audit and unit tests, no Docker
uv run python scripts/check.py                # everything CI runs (integration tests need Docker)
```

That one command runs: `ruff` (lint and format), `mypy --strict`, `bandit`, the import
architecture contracts, a duplicate-code check, a dependency vulnerability audit, and the
tests with a 90 % coverage gate. Every gate runs even if one fails, so you see all problems
at once. Integration tests start a throwaway PostgreSQL with Testcontainers, so Docker must be
running for the full run.

Optional: run the cheap checks automatically before each commit and push:

```bash
uv run pre-commit install --install-hooks
```

The complete rules are in [`docs/DEVELOPMENT_RULES.md`](docs/DEVELOPMENT_RULES.md).

## Repository layout

```text
backend/    FastAPI app, Celery tasks, scan engines, domain logic, tests
frontend/   Next.js app (skeleton)
infra/      Docker Compose for PostgreSQL and Redis (development)
docs/       Rules, plan, architecture, threat model, decisions (ADRs)
```

Inside `backend/src/riskreveal/`:

```text
api/       HTTP routes (thin)            tasks/    Celery workers and schedule
domain/    use cases and business rules  engines/  adapters for scanning tools
db/        models base, sessions, migrations   core/  security and shared helpers
shared/    dependency-free vocabulary used by all of the above (stdlib only)
```

## Documentation

- [Development rules](docs/DEVELOPMENT_RULES.md): security, design, performance, testing rules
- [Development plan](docs/DEVELOPMENT_PLAN.md): phases and steps
- [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

External contributors must obtain prior written permission before starting work; see
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Responsible use

RiskReveal is for authorized security testing. Scanning systems without permission may be
illegal. The tool enforces scope in code, but you are responsible for having authorization.
It performs detection only: it does not exploit vulnerabilities.

## License

See [`LICENSE`](LICENSE) for the MIT License and its authorized-use conditions.
