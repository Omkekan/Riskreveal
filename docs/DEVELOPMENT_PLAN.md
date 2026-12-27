# RiskReveal v2: Structured Development Plan

**Version:** 1.0 · **Date:** 2026-12-09 · **Baseline:** `dev` branch snapshot, 824 tests, 94 % coverage
**Governed by:** [`DEVELOPMENT_RULES.md`](DEVELOPMENT_RULES.md): every step below must meet its Definition of Done.

Size legend: **S** = under a day · **M** = 1 to 3 days · **L** = 3 to 7 days · **XL** = more than a week.
Status legend: `[ ]` not started · `[~]` in progress · `[x]` done.

---

## 1. Where we are (baseline from the audits)

| Area | State |
|---|---|
| Auth, config, scan lifecycle, scope policy, Nmap engine, normalizer | Built, well tested |
| Intelligence: KEV, EPSS, NVD client, CPE/version matching, risk scorer | Built |
| API: `/auth`, `/scans`, `/findings`, `/assets`, `/healthz` | Built |
| Engines: Nuclei, discovery, script classifier, SSH/WinRM collectors | Stubs |
| Sources: cvelistv5, OSV, Exploit-DB, 4 distro advisories | Stubs |
| Credentials vault, organizations/RBAC, audit log, remediation, reports, dashboard, agents | Stubs |
| Frontend | Skeleton only (all pages are placeholders) |
| Dockerfiles, CI, README/SECURITY/CONTRIBUTING | Stubs or disabled |
| Quality | `ruff` and `mypy --strict` clean; migrations drift-free; bandit clean |

**Known defects to fix first** (from the security and design audits):

| ID | Defect | Rule | Phase step |
|---|---|---|---|
| D1 | Refresh tokens never rotate or revoke; no logout | SEC-11 | 0.6 |
| D2 | `celerybeat-schedule.*` (a pickle) is committed | SEC-05, GIT-05 | 0.1 |
| D3 | NVD `apiKey` sent to an `http://` redirect target before the scheme check | SEC-61 | 0.7 |
| D4 | No per-account login throttling; length-only password policy | SEC-10, SEC-13 | 0.6 |
| D5 | Open registration by default; no audit log; no scan-ownership model | SEC-16, SEC-24, SEC-43 | 0.6, 1.1 |
| D6 | Production config guards miss weak secrets, TLS, Redis auth, open registration | SEC-31 | 0.6 |
| D7 | Hostile banner text stored raw (control and bidi characters) | SEC-51 | 0.7 |
| D8 | `/healthz` leaks service/env and is unthrottled; no TrustedHost, body cap, CSP | SEC-72/73 | 0.6 |
| D9 | Nmap stdout fully buffered before the size check | SEC-44, PERF-02 | 2.1 |
| D10 | Four package-level import cycles | ARCH-02 | 0.3 |
| D11 | Inconsistent error shapes; 16 exceptions with no common root | PY-07, API-03 | 0.4 |
| D12 | Tests need an Nmap binary even with an injected runner; helpers copy-pasted | TEST-02, REUSE-06 | 0.5 |
| D13 | `.env` path resolved relative to the working directory | SEC-30 | 0.8 |
| D14 | 3 transitive CVEs (`dnspython`, `opentelemetry-api`, `semver`), DoS class (CLOSED in 0.2, plus `filelock`) | SEC-81 | 0.2 |

**Complexity debt register** (must not worsen; fix when touched; targets from ARCH-09):

| Function | Now | Target | Step |
|---|---|---|---|
| `host_platform.requirement_platform` | D (22) | table-driven, ≤ 8 | 0.5 |
| `cve_service.ensure_cpe_data` | C (19) | split, ≤ 10 | 3.1 |
| `versions.parse_version` | C (17) | ≤ 10 | 3.1 |
| `matching_service.match_scan` | C (16), 84 lines | split into load/match/persist | 1.3 |
| `nvd._best_cvss` | C (16) | ≤ 10 | 3.1 |
| `scanning/service.py` | 386 lines, two lifecycles | split API-side vs worker-side | 0.5 |

---

## 2. How every step is executed (the loop)

1. **Read** the files to be touched and the relevant rules. State the plan in 3 to 6 lines.
2. **Write the failing test** (bug) or the acceptance test (feature).
3. **Implement the smallest correct change**, following layering (ARCH) and style (PY).
4. **Run the gates**: ruff, mypy, pytest (with coverage), bandit, pip-audit, alembic check, lint-imports.
5. **Self-review** against Appendix A of the rules (security, performance, design).
6. **Update docs**: README / `.env.example` / ADR / threat model / CHANGELOG.
7. **Commit** with a conventional message; open a PR from a `feature/*` branch into `dev`.
8. **Report** honestly: what changed, command output, anything left undone.

Branch and PR size follow GIT-01 to GIT-03. A step that exceeds about 400 changed lines is split.

---

## 3. Phase map

```
Phase 0  Foundation hardening ──► Phase 1  Tenancy, audit, finding lifecycle
                                        │
              ┌─────────────────────────┼───────────────────────────┐
              ▼                         ▼                           ▼
   Phase 2  Engines & accuracy   Phase 3  Intelligence      Track F  Frontend
              │                         │                    (F1 after Phase 0,
              └──────────┬──────────────┘                     F2+ as APIs land)
                         ▼
              Phase 4  Credentials & authenticated scanning
                         ▼
              Phase 5  Risk engine v2
                         ▼
              Phase 6  Remediation, reports, scheduling, dashboards
                         ▼
              Phase 7  AI agents
                         ▼
              Phase 8  Deployment, observability, enterprise features
```

Why this order: Phase 0 removes known defects and puts the gates in place so everything after is
checked automatically. Phase 1 introduces tenancy and the audit log **before** credentials, reports
and agents depend on `owner_id`, because retrofitting tenancy later is the most expensive change.
Engines and intelligence (2, 3) are independent and can proceed in parallel. Credentials (4) need
both. AI agents come last because they consume everything below them.

---

## Phase 0: Foundation hardening

**Goal:** zero known defects of the "must fix before features" class; automated gates guard `dev`.
**Exit:** all of D1 to D14 closed or consciously deferred in an ADR; CI green on every PR; the audit
attack scripts exist as permanent regression tests.

### 0.1 Repository hygiene (S)
- [x] Delete `backend/celerybeat-schedule.{bak,dat,dir}`; ignore `celerybeat-schedule*`, `*.pid`. *(D2)*
- [x] **Root-cause fix:** beat state now written to git-ignored `backend/var/` via `tasks/beat_state.py`. (Found by smoke test: Celery opens the file *before* the `beat_init` signal fires, so a signal-based `mkdir` crashes beat; a scheduler subclass is required.)
- [x] Write real `README.md` (Windows/PowerShell and Linux), `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`.
- [x] Add the rules and this plan under `docs/`; `CODEOWNERS` (GIT-04); PR template with Appendix A.
- [x] Replace the stale "CLI is a stub" comment in `pyproject.toml` with the real `riskreveal` console script.
- [x] Move `docs/decisions_0003-*.md` to `docs/decisions/0003-*.md` (the path `risk_scorer.py` already cites).
- **Done when:** a new contributor can clone, run the quick start and pass the gates using only the README.
- **Still manual (needs the GitHub UI):** enable *Private vulnerability reporting*; choose a `LICENSE`.

### 0.1b Apply the formatter once (S)
- [ ] `uv run ruff format src tests` as its **own commit** (`style: apply ruff format`). 21 existing files fail `ruff format --check` today, so CI in 0.2 would fail on day one. Verified behavior-neutral: unit tests, `ruff check` and `mypy --strict` are unchanged after formatting.
- [ ] Do not mix this with feature changes: it makes review and `git blame` noisy otherwise.

### 0.2 Quality gates and CI (M)
- [x] Consolidated the split dev-dependency lists into one `[dependency-groups].dev`, so plain `uv sync` installs every tool; added `bandit`, `pip-audit`, `import-linter`, `radon`, `pylint` (duplicate-code only). Lockfile regenerated; vulnerable packages upgraded (D14).
- [x] `.github/workflows/ci.yml` with four jobs: **quality** (ruff, format, mypy, bandit, import architecture, duplicate code), **tests** (real PostgreSQL via Testcontainers, 90 % coverage gate), **audit** (`pip-audit`, also weekly) and **secrets** (`gitleaks` pinned and checksum-verified; scans the tree and each PR's commits). Actions pinned to commit SHAs. *(SEC-80..83)*
- [x] `backend/scripts/check.py`: one cross-platform command running the same gates locally (`--fast`, `--unit-only`, `--offline`); a unit test keeps its gate list from drifting.
- [x] `import-linter` contracts encoding the layer diagram. Found **7** existing violations (the audit listed 4 cycles; the contracts also found `intelligence -> scanning` and `config -> domain` reaching `core`/`db` indirectly). All are explicit `ignore_imports` debt entries.
- [x] Ruff complexity rule `C90` enabled at 10; three known offenders carry `# noqa: C901  # debt: ...` markers.
- [x] `.pre-commit-config.yaml` (fast hooks on commit, `mypy` and architecture on push), `.gitattributes` (LF everywhere), `.gitleaks.toml`, `.github/dependabot.yml` (14-day cooldown, SEC-82).
- **Done when:** a PR that introduces a failing gate cannot merge.
- **Still manual (GitHub UI):** after the first CI run, turn on branch protection for `dev` and `main` and mark the four jobs as *required status checks*. Without that, CI reports failures but does not block merging.

### 0.3 Break the import cycles (M)
- [x] New shared kernel `riskreveal/shared/` (a **top-level** package, not `domain/shared/`: the engines and `config` must reach it without depending on the domain, and a package inside `domain/` is part of the domain layer): `vocab.py` (`Severity`, `Confidence`, `FindingSource`, `FindingStatus`, `ScanStatus`), `cve_id.py`, `distro.py`, `network.py` (`ScopeError`, the single hostname-label regex, allowlist parsing). Moved with `git mv`, so history is kept. *(D10)*
- [x] `config.py` imports only `shared.network`; no domain imports.
- [x] The Nmap engine declares `NmapTarget` / `NmapProfile` protocols (in `engines/base.py`) instead of importing domain classes. (Protocols rather than the primitives originally planned: the real `ValidatedTarget`/`ScanProfile` already fit, so no caller or test changed.)
- [x] `findings` no longer imports `intelligence`: `enrichment.py` moved to `intelligence/finding_enrichment.py` (it joins findings with CVE/KEV data, so it belongs on the intelligence side); the KEV filter is built by `intelligence.repository.kev_filter()` and passed to the findings repository as a generic `extra_filters` argument.
- [x] The `_COMPLETED = "completed"` magic string in `matching_service` is now `ScanStatus.COMPLETED`.
- [x] Import contracts: 10 of 12 debt entries deleted; new contracts keep the kernel stdlib-only and make it the bottom layer. **2 entries remain, by design:** `findings.repository -> scanning.models` (Step 1.2: findings get their own tenant key) and `intelligence.matching_service -> scanning.models` (Step 1.3: `match_scan` is split).
- **Tests:** 716 unit tests (698 existing + 18 new); the full suite (836) and migration check pass; the contracts were shown to fail when each old violation is reintroduced.

### 0.4 Unified error model (S/M)
- [x] `DomainError` root with 7 standard kinds in `shared/errors.py` (stdlib only, so even `ScopeError` in the kernel can inherit it); the RFC 9457 handlers live in `core/exceptions.py`. *(D11)* (The plan put the root in `core/`; the kernel is the only place every layer can reach.)
- [x] One handler set for domain errors, validation errors, framework errors (404/405/other), the rate limiter and unhandled exceptions. 13 hand-built `HTTPException`s and the `try/except` translation blocks are gone from the routes and `dependencies.py`.
- [x] Re-parented `ScopeError`, `UnknownProfileError`, the user errors (`EmailAlreadyRegistered`, `InvalidCredentials`, new `InvalidRefreshToken` and `RegistrationDisabled`) and the scan errors (`ScanRejected`, `TooManyActiveScans`, `ScanNotCancellable`). None is a `ValueError` any more.
- [x] OpenAPI documents the problem shape on API routes (FastAPI's own `HTTPValidationError` is gone; `/healthz` stays clean).
- [x] **Deliberate response change** (pre-release, no client yet): the old `{"error", "detail"}` body is replaced by `{"type", "title", "status", "detail", "code"}`; validation failures put the per-field list in `errors` (it used to be `detail`) and `detail` is now always a string.
- **Tests:** +66 unit tests (error contract table with every status and code, every failure kind through a throwaway app, mutation-checked) and +9 integration tests through the real routes. Full suite 929 passed.

### 0.5 Reuse refactor (M)
- [ ] `Page[T]` generic + `paginate()`; move `DbSession` alias to `dependencies.py`. *(REUSE-02/03)*
- [ ] `core/tenancy.py`: `owned(Model, user)` helper replacing the six `get_for_owner`/`list_for_owner` functions. This is the single place tenancy changes in Step 1.2. *(REUSE-04)*
- [ ] `core/text.py`: `clip`, `clean`, plus the sanitizer from 0.7; one hostname regex (already a single definition in `shared/network.py`).
- [ ] Split `scanning/service.py` into `scan_api.py` (create/cancel/list) and `scan_worker.py` (run/persist).
- [ ] Convert `requirement_platform` to a lookup table; `MappingProxyType` for `PROFILES`, `POLICIES`, `BEAT_SCHEDULE`; add `slots=True` to the 22 frozen dataclasses missing it.
- [ ] Make `find_nmap()` injectable so tests are hermetic; move `register_user`, `login`, `make_scan`, fixture paths into `conftest.py`/`factories.py`. *(D12)*
- **Done when:** `pylint duplicate-code` is clean and no function exceeds complexity C.

### 0.6 Authentication and API hardening (L)
- [ ] `refresh_tokens` table (id, user_id, family_id, token-hash, expires_at, revoked_at, replaced_by); rotate on every refresh; reuse revokes the family; `POST /auth/logout` and `POST /auth/logout-all`. *(D1, SEC-11)*
- [ ] JWT `require=[exp,sub,jti,type]`, algorithm pinned. *(SEC-12)*
- [ ] Password blocklist (top common passwords) and per-account failed-login backoff stored in Redis; Redis-backed rate limiter with trusted-proxy handling. *(D4, SEC-13)*
- [ ] Production guards: reject trivial/placeholder secrets (entropy check), compose default DB password, non-TLS CORS, Redis without auth/TLS, DB without TLS, open registration; default `REGISTRATION_ENABLED=false`. *(D5, D6, SEC-16, SEC-31)*
- [ ] `TrustedHostMiddleware`, body-size limit, strict API `Content-Security-Policy`, minimal `/healthz` (no env/service; cheap; throttled), docs disabled in production **and** staging. *(D8)*
- [ ] Add a route-enumeration test that fails on any unauthenticated route not on the allowlist. *(SEC-20)*
- **Tests:** convert `attack1.py`/`attack2.py` from the audit into `tests/security/` (TEST-05), including rotation reuse, lockout, XFF spoofing and production-config rejection.

### 0.7 Outbound and ingestion hardening (S/M)
- [ ] Rewrite `sources/fetch.py`: no auto-redirects; request hook refuses non-HTTPS and cross-origin hops before sending; auth headers never forwarded cross-origin; stream large bodies to a temp file. *(D3, SEC-61/62)*
- [ ] `core/text.sanitize()` strips NUL, C0/C1 control and bidi characters; applied in the normalizer for every banner-derived field. *(D7, SEC-51)*
- [x] ~~Bump `dnspython`, `opentelemetry-api`, `semver`~~ done in Step 0.2 (also `filelock`); `pip-audit` is clean and now runs in CI. *(D14)*
- **Tests:** mock-transport test proving the key is never sent to `http://`; hostile-banner corpus asserting stored values are clean.

### 0.8 Configuration robustness (S)
- [ ] Resolve `.env` relative to the package/repo root, not the working directory. *(D13)*
- [ ] `riskreveal doctor` CLI command: validates config, DB connectivity, Redis, Nmap path/version, feed freshness; prints no secrets.
- **Tests:** settings load identically from `backend/`, `backend/src/` and repo root.

---

## Phase 1: Tenancy, audit and finding lifecycle

**Goal:** a correct data model for multi-user teams and for findings that persist across scans.
**Exit:** organizations with RBAC; an immutable audit trail; findings deduplicated with lifecycle;
risk stored and sortable in SQL.

### 1.1 Audit log (M)
- [ ] `audit_log` table (id, actor, org, action, target_type/id, outcome, ip, request_id, created_at, metadata JSONB without secrets), append-only (no update/delete grants).
- [ ] `audit.record()` service function; wire login/logout/scan/cancel/credential/report/role events. *(SEC-24)*
- [ ] Record scan authorization basis (allowlist entry now; verified-ownership later).
- **Tests:** each sensitive action creates exactly one row; secrets never appear in `metadata`.

### 1.2 Organizations and RBAC (L)
- [ ] `organizations`, `memberships` (role: admin, analyst, viewer, auditor); migration creates a personal org per existing user and re-keys `owner_id` to `org_id`.
- [ ] Change **only** `core/tenancy.py` so every repository switches tenant key in one place. *(payoff of 0.5)*
- [ ] `require_permission()` dependency; role matrix documented; invite/remove member endpoints.
- [ ] Scan-target ownership model: `authorized_targets` per org (domain/CIDR + attestation), replacing the global allowlist for public targets. *(SEC-43)*
- **Tests:** IDOR matrix across orgs and roles; viewer cannot scan; auditor read-only.

### 1.3 Finding lifecycle and asset model (L)
- [ ] Dedup key `(org, asset, port, protocol, vuln_id/check_id)`; upsert with `first_seen`, `last_seen`, `seen_count`; batched `INSERT ... ON CONFLICT`. *(PERF-04)*
- [ ] `FindingStatus` state machine with one transition table: open, in_progress, fixed, accepted_risk, false_positive, reopened. *(ARCH-13)*
- [ ] Auto-**fixed** detection: not seen in a completed scan of the same scope, then `fixed`; seen again, then `reopened`.
- [ ] Asset attributes: criticality (1 to 5), exposure (internet/internal), environment, tags, owner/team.
- [ ] Store `risk_score` and its breakdown on the finding (recomputed after each scan and on feed refresh); add the SQL sort/filter. Split `match_scan` into load/match/persist.
- [ ] Scan diff endpoint: new / fixed / persistent between two scans.
- **Tests:** repeated scans produce no duplicates; lifecycle transitions are enforced; N+1 guard on `/findings`.

---

## Phase 2: Engines and detection accuracy

**Goal:** findings come from real checks, not only banner-version inference, with measured accuracy.
**Exit:** benchmark lab with ground truth; precision and recall reported; Nuclei results normalized.

### 2.1 Engine framework (M)
- [ ] `Engine` and `EngineRequest/EngineResult` protocols in `engines/base.py`; single `NormalizedFinding` and one mapper to the ORM. *(ARCH-12, REUSE-05)*
- [ ] Bounded streaming runner shared by all engines: `Popen`, process-group kill, streaming size cap, timeout, clean env, output to temp file. *(D9, SEC-40/44)*
- [ ] Cooperative cancel: workers poll a cancel flag and kill the process group.
- **Tests:** a fake engine proves the pipeline; oversize output kills the process without buffering (assert peak memory with `tracemalloc`).

### 2.2 Script classifier and safe NSE (M)
- [ ] Add a **fixed, curated** safe NSE script set to the `standard` profile (e.g., `ssl-cert`, `http-title`, `ssh2-enum-algos`, `smb-protocols`); no `vuln`, `brute`, `dos` or `exploit` categories.
- [ ] `script_classifier.py`: map script output to *informational*, *configuration issue* or *vulnerability* with rules; informational output never becomes a finding. *(fixes the v1 "every script output is a finding" defect)*
- [ ] Parse structured script output (TLS versions, weak ciphers, SMB signing) into typed findings.
- **Tests:** fixture XMLs per script; hostile-output corpus; property tests on the parser.

### 2.3 Nuclei engine (L)
- [ ] `nuclei_engine.py`: run with an **allowlisted tag set** (tech-detect, exposure, misconfig, cves with severity filter), JSONL streamed line by line, rate-limited, template version recorded. *(SEC-46)*
- [ ] Template updates are an operator action (pinned version + checksum), not a scan-time download.
- [ ] Normalize to `NormalizedFinding`; map `cve-id`/`cwe`; evidence capped and sanitized.
- **Tests:** recorded JSONL fixtures; no network in tests; intrusive tags rejected.

### 2.4 Discovery (optional) (S/M)
- [ ] Host discovery and fast port sweep for large CIDRs with strict caps and exclusion lists; feed results into the Nmap profile.

### 2.5 Benchmark lab and accuracy harness (M)
- [ ] `infra/lab/docker-compose.lab.yml`: isolated network, loopback only, a mix of vulnerable and patched services; `ground_truth.yaml`.
- [ ] `scripts/benchmark.py` computes precision, recall and misattribution per release; stored under `docs/benchmarks/`. *(TEST-09)*
- **Done when:** a regression in accuracy fails CI's benchmark job (nightly if heavy).

---

## Phase 3: Intelligence completion

**Goal:** accurate CVE data and distro-aware matching with efficient, streaming imports.

### 3.1 Feed framework and refactors (M)
- [ ] `FeedSource` protocol (fetch, parse, import); shared "refresh if stale" policy and `FeedSync` health. *(ARCH-12)*
- [ ] Stream-parse and batched upsert for every feed (`COPY`/`executemany`); peak-memory test on a 400 000-row EPSS fixture. *(PERF-02/04)*
- [ ] Reduce complexity of `ensure_cpe_data`, `parse_version`, `_best_cvss` to ≤ 10.

### 3.2 CVE record sources (M each)
- [ ] `cvelistv5` (CNA + ADP data, version ranges where NVD lags); prefer the richest CVSS version.
- [ ] `exploitdb` CSV and CVE mapping to set `exploit_available` and exploit maturity.
- [ ] `osv` for language ecosystems (used by authenticated inventory in Phase 4).

### 3.3 Distro advisories (L)
- [ ] Ubuntu (USN/OVAL), Debian security tracker, RHEL OVAL, Microsoft MSRC: map *package + version + release* to fixed versions.
- [ ] Back-port aware matching: with an authenticated package list, **resolve** the current "may be back-ported" warning into confirmed or not-vulnerable. *(removes the main false-positive source)*

### 3.4 Admin feed health (S)
- [ ] Authenticated admin endpoint for feed freshness, last error, record counts; alert when a feed is stale beyond policy.

---

## Track F: Frontend (parallel)

**Goal:** a secure, accessible UI that grows with the API.

- [ ] **F1 (after 0.6, L):** `next.config.mjs` (security headers), `middleware.ts` (CSP nonce, auth redirect), BFF route that holds the token in an `HttpOnly` cookie, generated OpenAPI client, login/register/logout, layout shell, error/loading states. *(FE-01..03)*
- [ ] **F2 (after 1.3, L):** scans list/detail with live status; findings table (virtualized, server-side filter/sort), finding detail with evidence rendered as plain text; assets view.
- [ ] **F3 (after 3.x, M):** risk explanation panel, KEV/EPSS badges, scan diff view.
- [ ] **F4 (after 6.x, M):** dashboard widgets, reports page, remediation board.
- [ ] CI: `tsc --noEmit`, ESLint (`jsx-a11y`), `knip`, `pnpm audit`, Playwright + axe smoke tests. *(FE-05/06)*

---

## Phase 4: Credentials and authenticated scanning

**Goal:** confirm vulnerabilities from real package inventories instead of inferring from banners.
**Exit:** secrets stored with envelope encryption; SSH/WinRM collectors that verify host identity.

### 4.1 Credential vault (L)
- [ ] `credentials` domain: envelope encryption (per-record data key wrapped by a master key; key rotation command); org-scoped; never returned by the API; decrypt only in the worker. *(SEC-33)*
- [ ] CRUD with RBAC, audit entries on create/use/delete, "test connection" action.
- **Tests:** ciphertext at rest; secret absent from logs, errors, API and Redis messages; rotation works.

### 4.2 SSH collector (L)
- [ ] Host-key pinning (trust-on-first-use with explicit approval, then verify); **allowlisted read-only commands** (OS release, package manager list, kernel); timeouts and output caps; every command audited. *(SEC-47)*
- [ ] Normalize to an `InstalledPackage` inventory table (asset, name, version, source).

### 4.3 WinRM/Windows collector (M/L)
- [ ] Certificate validation required; read-only queries (installed software, hotfixes/KBs, OS build).

### 4.4 Authenticated matching (M)
- [ ] Join inventory with distro advisories and OSV: findings tagged `confirmed (authenticated)` with fixed-version remediation; unauthenticated findings remain `inferred`.

---

## Phase 5: Risk engine v2

**Goal:** a prioritization score analysts trust, explained and measurable.

- [ ] Inputs: CVSS, KEV, EPSS, exploit maturity, asset criticality, exposure, finding age, authenticated confirmation. (`docs/decisions_0003` weights treated as a starting point.)
- [ ] Persist breakdown; recompute on feed refresh via a bounded batch job (keyset iteration, no full-table load). *(PERF-06)*
- [ ] Tune weights against the benchmark and analyst overrides; document in an ADR with before/after metrics.
- [ ] Expose "why this score" and a per-asset risk rollup.

---

## Phase 6: Remediation, reports, scheduling, dashboards

### 6.1 Remediation (M)
- [ ] Grouped fixes ("upgrade openssl on 14 assets"), tickets with owner/due date/SLA by risk, statuses tied to the finding lifecycle, suppressions/exceptions **with expiry and approver**.

### 6.2 Reports (L)
- [ ] `Report` resource with own status (queued, rendering, ready, failed); renderers as plugins: JSON (streamed), CSV, HTML, DOCX, PDF.
- [ ] PDF via WeasyPrint with a **restricted `url_fetcher`** (no network/file access) and Jinja autoescape; large reports streamed to storage. *(SEC-52)*
- [ ] Storage abstraction (local encrypted dir; S3/MinIO later); signed, expiring download links; retention policy; audit on download.

### 6.3 Scheduling (M)
- [ ] Recurring scans via Celery beat DB scheduler (no pickle file); maintenance/blackout windows; per-org concurrency and quota; stale-scan reaper retained.

### 6.4 Dashboard API (M)
- [ ] Widget endpoints (risk trend, top assets, aging, KEV exposure, SLA breaches) from pre-aggregated queries with indexes and caching (TTL, bounded). *(PERF-05/09)*

---

## Phase 7: AI agents

**Goal:** help analysts verify and prioritize, without ever acting outside deterministic guardrails.
**Gate:** do not start until Phases 2 to 4 pass the benchmark; agents are only as good as the data under them.

### 7.1 Agent framework (L)
- [ ] `AgentRun` table (agent, input hash, output, tokens, latency, model, error); budgets (tokens, time, findings count); result cache; model client injected behind a `Protocol` (fake in tests). *(AI-02/05)*
- [ ] Tool whitelist executed by code (scope-checked, audited); schema-validated outputs; prompt-injection hardening and quoting of scanned data. *(AI-01/03)*

### 7.2 Agents (M each)
- [ ] **Verifier**: confirms a finding by running a whitelisted non-destructive probe and citing evidence; `unverifiable` is valid.
- [ ] **Evidence collector**, **Related finding detector**, **Mitigation advisor** (versions/URLs only from reference data), **Attack-chain analyzer** (graph over assets and findings, e.g. `networkx`).
- [ ] Analyst override feeds an evaluation set; harness gates prompt/model changes. *(AI-07)*

---

## Phase 8: Deployment, observability and enterprise

### 8.1 Containers and compose (L)
- [ ] Dockerfiles for `api`, `worker`, `scanner` (non-root, read-only FS, healthchecks, pinned digests); scanner with `NET_RAW` only, isolated network. *(INFRA-02/03)*
- [ ] Full-stack compose (api, worker, beat, scanner, postgres, redis, frontend); Trivy image scan in CI. *(SEC-83)*

### 8.2 Observability (M)
- [ ] `structlog` JSON logs with correlation ids, Prometheus metrics, optional Sentry with PII scrubbing. *(OBS-01..04, SEC-74)*

### 8.3 Operations (M)
- [ ] Encrypted, restore-tested backups; data retention and purge jobs; runbooks (stuck scans, feed failure, key rotation). *(INFRA-06)*

### 8.4 Enterprise features (L, as needed)
- [ ] MFA (TOTP) and SSO (OIDC); remote scanner agents with mutual TLS; API tokens with scopes; webhooks.

---

## 4. Cross-cutting tracks (continuous)

| Track | What runs continuously |
|---|---|
| Security | Threat model kept current; `pip-audit`/`gitleaks`/`bandit` in CI; periodic dependency review; pen-test before any public exposure |
| Performance | Query-count tests on list endpoints; memory-budget tests on parsers and feeds; `EXPLAIN` evidence for new queries |
| Quality | Coverage gates; mutation or property testing on parsers; benchmark accuracy trend |
| Documentation | ADR per significant decision; README and `.env.example` always accurate |

---

## 5. Risks and mitigations

| Risk | Impact | Mitigation |
|---|---|---|
| Re-keying `owner_id` to `org_id` corrupts or orphans data | High | Single tenancy helper (0.5); migration tested on a restored copy; reversible; backup first |
| Refresh-token rotation locks out legitimate clients on retries | Medium | Short grace window for the immediately previous token; clear `code` in the error; frontend retry logic |
| Distro advisory formats change | Medium | Parsers behind `FeedSource`, fixture tests, feed-health alerts |
| Nuclei template quality or intrusiveness | High | Allowlisted tags, pinned template version, benchmark verification |
| Prompt injection via banners reaches agents | High | AI-01..04; Phase 7 gated behind deterministic verification |
| Scope creep delays Phase 0 | Medium | Phase 0 steps are independently shippable; cut 0.8 before cutting 0.6 |
| Contributor drift from the rules | Medium | CI gates, CODEOWNERS, PR checklist |

---

## 6. Immediate next actions (recommended start)

1. **0.1**: delete the pickle files, fix `.gitignore`, write README/SECURITY/CONTRIBUTING. *(quick, removes D2)*
2. **0.2**: enable CI and the new gates so every later step is checked automatically.
3. **0.3 and 0.4**: break the cycles and unify errors, because everything else builds on them.
4. **0.6**: authentication hardening, the most valuable security work.
5. Begin **F1** in parallel once 0.6 lands.

---

*Update status boxes in the PR that completes each step. Re-baseline this plan at the end of every phase.*
