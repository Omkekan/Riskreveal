# RiskReveal Development Rules

**Version:** 1.0 · **Status:** Active · **Applies to:** every contributor, human or AI assistant
**Scope:** `backend/`, `frontend/`, `infra/`, `docs/`, CI

RiskReveal is a vulnerability scanner. It holds credentials, has network reach into
customer systems, and stores sensitive security data. A bug here is not just a bug: it can
become an attack tool or a data leak. These rules exist so that every change is **secure,
correct, memory-efficient, maintainable and reviewable**.

---

## How to read this document

- **MUST / MUST NOT** = mandatory. A pull request that breaks one is not merged.
- **SHOULD / SHOULD NOT** = default. Deviate only with a written reason in the PR.
- Every rule has an ID (`SEC-07`). Cite the ID in code review: *"violates PERF-03"*.
- **Waivers:** if a MUST truly cannot be met, add a short ADR in `docs/decisions/` and a
  code comment `# waiver: SEC-07, see ADR-0012`. No ADR, no waiver.
- The rules were derived from real findings in this codebase (the v1 review, the `dev`
  branch review and the v2 security audit). Where an incident motivated a rule, it is noted.

---

## Quick reference: the 12 commandments

1. **Verify, never assume.** A claim ("tests pass", "it's safe") needs command output behind it.
2. **Fail closed.** Missing secret, unknown input, unclear permission → refuse, never default open.
3. **All input is hostile**: users, scanned hosts, feeds, Redis, files, even our own database.
4. **Every query is scoped** to the caller's tenant. Foreign ids return `404`.
5. **No shell, no pickle, no eval, no string-built SQL.**
6. **Secrets never appear** in git, logs, URLs, errors, prompts or images.
7. **Bound everything**: size, count, time, depth, memory. Stream; do not buffer.
8. **Thin entry points**, logic in services, pure functions in the core. No import cycles.
9. **Types are mandatory.** `mypy --strict` stays green.
10. **Write the failing test first** for every bug; tests are hermetic and fast.
11. **"Unknown" is not "safe" and not "zero".** Model missing data honestly.
12. **Authorized scanning only.** Detection, never exploitation.

---

## 1. Definition of Done (every pull request)

A change is done only when **all** are true. Paste the evidence in the PR description.

- [ ] Behavior is covered by tests that failed before the change (bugs) or define the feature.
- [ ] `ruff check`, `ruff format --check`, `mypy --strict` pass with zero issues.
- [ ] Full test suite passes; coverage did not drop; security-critical modules stay at ≥ 95 %.
- [ ] `bandit`, `pip-audit`, `gitleaks` report nothing new.
- [ ] `alembic check` shows no drift; new migrations are reversible and tested up/down.
- [ ] `lint-imports` (layer contracts) passes: no new import cycles.
- [ ] New/changed functions have complexity ≤ 10 and length ≤ 50 lines (ARCH-09).
- [ ] The [security checklist](#appendix-a-pull-request-checklist) was walked through.
- [ ] Docs updated in the same PR (README, ADR, threat model, `.env.example`, CHANGELOG).
- [ ] No secrets, personal data, scan results or `.env` files in the diff.

Gate commands (run from `backend/`). One command runs them all, exactly as CI does:

```bash
uv run python scripts/check.py --fast        # ~10 s: style, types, security lint, architecture
uv run python scripts/check.py               # everything (integration tests need Docker)
```

Individually (this is what `check.py` runs):

```bash
uv run ruff check src tests && uv run ruff format --check src tests   # includes complexity <= 10
uv run mypy src
uv run bandit -r src -c pyproject.toml
uv run lint-imports                           # architecture contracts in pyproject.toml
uv run pylint src/riskreveal --disable=all --enable=duplicate-code --min-similarity-lines=6
uv run pytest --cov-fail-under=90             # unit + integration (Docker)
```

CI also runs `pip-audit` over the locked dependencies (weekly as well) and `gitleaks` over
the tree and the commits of every pull request. Migration drift (`alembic check`) is covered
by the migrations test. `uv run radon cc src -n C` is an optional report; the enforced
complexity limit is ruff's `C901` (max 10), with three documented exceptions in the debt
register.

---

## 2. Architecture and design (ARCH)

### Layers and allowed dependency direction

```
 entry points     api/  tasks/  cli/            thin: parse, authorize, call a service, shape the reply
      │
      ▼
 use cases        domain/<context>/service.py   own transactions, orchestrate, enforce rules
      │
      ├──────────► domain/<context>/repository.py     SQL only, never commits
      └──────────► engines/                           adapters to external tools (Nmap, Nuclei, SSH)
      │
      ▼
 infrastructure   db/  core/  config.py
      │
      ▼
 shared kernel    shared/  (enums, CVE-id format, network scope types)   imports NOTHING from the project
```

Arrows point toward what a layer may import. Never import upward or sideways across contexts
(see ARCH-10).

| ID | Rule |
|---|---|
| ARCH-01 | Dependencies flow **down** the diagram only. A lower layer MUST NOT import a higher one. |
| ARCH-02 | **No import cycles** between packages. Enforced by `import-linter` contracts in CI. *(The v2 audit found four cycles: config↔scanning, engines↔scanning, findings↔intelligence, scanning↔findings.)* |
| ARCH-03 | Vocabulary shared by several contexts (`Severity`, `Confidence`, `FindingStatus`, CVE-id format, hostname regex, `ScopeError`) MUST live in the **shared kernel** (`riskreveal/shared/`, a top-level package so that engines and `config` can use it without depending on the domain; stdlib only, enforced by an import contract), not in whichever context defined it first. |
| ARCH-04 | **Entry points are thin.** A route/task/CLI command parses input, authorizes, calls one service function and shapes the reply. No SQL, no business rules, no subprocess calls. |
| ARCH-05 | **Services own the transaction.** Repositories MUST NOT call `commit()`. A service commits once, as its last successful step; on error it rolls back. |
| ARCH-06 | **Pure core, impure shell.** Parsing, matching, scoring and policy decisions are pure functions (no DB, network, clock, filesystem). I/O sits at the edges. |
| ARCH-07 | **Dependency injection by parameter.** Anything non-deterministic (clock, DNS resolver, subprocess runner, HTTP downloader, LLM client) is a parameter with a production default, so tests inject fakes. |
| ARCH-08 | **Engines are adapters.** They take plain primitives (not domain objects), return neutral frozen dataclasses, and never touch the database. AI agents MUST NOT call engines directly; they request whitelisted actions that code executes. |
| ARCH-09 | Size limits: function ≤ 50 lines, cyclomatic complexity ≤ 10, module ≤ 400 lines. Existing offenders are tracked in the debt register (`DEVELOPMENT_PLAN.md`); they MUST NOT get worse. |
| ARCH-10 | A context reads another context's data through that context's **public service/read function**. Direct cross-context joins are allowed only inside a repository and MUST be commented with why. |
| ARCH-11 | Module-level state is limited to constants, settings and the DB engine (`lru_cache`). Mutable module-level dicts/lists are forbidden; use `MappingProxyType`, tuples or `frozenset`. |
| ARCH-12 | Each scan **engine** and each **feed source** implements the project's `Protocol` (`Engine`, `FeedSource`), so adding one is "implement the protocol", not "edit the pipeline". |
| ARCH-13 | State machines (scan status, finding lifecycle) define allowed transitions in **one table** and are changed only through atomic conditional updates. |
| ARCH-14 | Decisions with trade-offs get an ADR in `docs/decisions/NNNN-title.md` (context, decision, consequences). |

---

## 3. Python style and OOP (PY)

| ID | Rule |
|---|---|
| PY-01 | Python ≥ 3.12. Every function has full type hints including the return type. `mypy --strict` MUST pass. |
| PY-02 | No bare `Any`. If unavoidable (third-party JSON), confine it to one function and validate into a typed model immediately. |
| PY-03 | Value objects are `@dataclass(frozen=True, slots=True)`. Mutable dataclasses need a stated reason. |
| PY-04 | Use `StrEnum` for every closed vocabulary. **No magic strings** for statuses, severities, sources or roles; the enum is the only place the literal appears. |
| PY-05 | Prefer **composition and functions** over inheritance. Use `Protocol` for interchangeable implementations (not ABCs). Inheritance is for exceptions, ORM models, Pydantic schemas and enums. |
| PY-06 | Use PEP 695 generics (`def f[T: Base](...)`, `class Page[T]`) for reusable helpers; use `match` for multi-way dispatch instead of `if`/`isinstance` ladders. |
| PY-07 | **One exception root**, `DomainError` (in `shared/errors.py`), carrying `status_code`, a stable `code` and a user-safe message. Every error that can reach an API client subclasses it and declares its own unique `code`; one handler turns it into an RFC 9457 response. Do not subclass `ValueError` for domain errors. Errors that never reach a client (a scan engine failing in the worker, a feed down in the CLI) stay ordinary exceptions. Adding one means adding a row to the contract table in `tests/unit/test_domain_errors.py`, because codes are published API. |
| PY-08 | `except Exception` is allowed only at process boundaries (worker loop, scheduler, broker call) and MUST log with `logger.exception` and have a comment saying why. Never swallow silently. |
| PY-09 | No `assert` for validation (stripped under `-O`), no `print`, no `type: ignore` without a reason on the same line. |
| PY-10 | Public functions have a docstring that explains **why/contract** (inputs trusted? side effects? failure modes), not a restatement of the name. |
| PY-11 | Use `pathlib`, `secrets`, `datetime.now(UTC)` (never naive `utcnow`), `uuid4` primary keys generated in Python. |
| PY-12 | `from __future__ import annotations` in every module, **except** where a framework needs real annotations (slowapi routes, Typer CLI). Those files carry a one-line comment explaining the exception. |
| PY-13 | Imports sorted by `ruff`; no wildcard imports; no imports inside functions except to break a documented optional dependency. |

---

## 4. Reusability (REUSE)

| ID | Rule |
|---|---|
| REUSE-01 | **Rule of three:** copy once if you must; the **third** occurrence is extracted into a shared helper in the same PR. |
| REUSE-02 | Shared helpers live in a known place: HTTP/DI aliases in `dependencies.py`; text/clip/sanitize in `core/text.py`; pagination in `core/pagination.py`; tenant scoping in `core/tenancy.py`; shared vocab in `shared/`. Do not bury a reusable helper as a private function in one service. |
| REUSE-03 | List endpoints use the generic `Page[T]` response and the shared `paginate()` helper; no hand-built page dicts. |
| REUSE-04 | Tenant-scoped reads use the shared **owned-query helper**. Hand-writing `WHERE owner_id = ...` per repository is forbidden (it is the most likely place for an IDOR bug). |
| REUSE-05 | There is **one** mapper from "normalized finding" to the ORM `Finding`. Each new engine produces a `NormalizedFinding`; it does not add its own mapper. |
| REUSE-06 | Test helpers (`register_user`, `login`, `make_scan`, fixture paths, the default password) live in `tests/conftest.py` or `tests/factories.py`, never copied per file. |
| REUSE-07 | `pylint --enable=duplicate-code --min-similarity-lines=6` MUST report nothing in `src/`. |
| REUSE-08 | Do not add a dependency for something the standard library or an existing dependency does. Each new dependency needs a PR note: purpose, license, maintenance status, size, and a `pip-audit` result. |

---

## 5. Security (SEC)

### 5.1 Trust boundaries

Treat as **untrusted**: HTTP requests, scanned-host output (banners, script output, XML),
feed downloads (NVD, KEV, EPSS, OSV), uploaded files, Redis/queue messages, environment
variables, and anything an AI model returns. Validate at the boundary, then pass typed values inward.

| ID | Rule |
|---|---|
| SEC-01 | Every request body is a Pydantic model with `extra="forbid"` and **explicit bounds** (`max_length`, `ge`/`le`, list size caps). No endpoint accepts a raw `dict`. |
| SEC-02 | Every filter/query parameter is typed as an enum, a bounded integer or a regex-validated string. Free text never reaches SQL, the shell or a filename. |
| SEC-03 | **No string-built SQL.** Use SQLAlchemy expressions and bound parameters. `text()` is allowed only with constant strings. |
| SEC-04 | **Forbidden calls:** `eval`, `exec`, `pickle`/`shelve`/`marshal` on non-self-generated data, `yaml.load` (use `safe_load`), `shell=True`, `os.system`, `subprocess` with a string command. |
| SEC-05 | Committed files MUST NOT be deserialized by code that executes them. Celery beat state (`celerybeat-schedule*`) is a pickle: it is gitignored and never committed. |

### 5.2 Authentication and sessions

| ID | Rule |
|---|---|
| SEC-10 | Passwords: Argon2id only, minimum 12 characters, checked against a common-password blocklist, never logged or returned. Hash upgrades happen transparently at login. |
| SEC-11 | Access tokens are short-lived (≤ 15 min). Refresh tokens are **single-use with rotation**; reuse of a rotated token revokes the entire token family. A logout endpoint revokes the family. |
| SEC-12 | JWT decoding MUST **require** `exp`, `sub`, `jti`, `type` explicitly, pin the algorithm, and check `type` (access vs refresh). |
| SEC-13 | Login/refresh/register are rate limited **per IP and per account**, with backoff after repeated failures. Limiter storage is Redis in any multi-process deployment. Forwarded headers are trusted only from configured proxies. |
| SEC-14 | Login failures return one identical response and comparable timing for unknown email, wrong password and disabled account. |
| SEC-15 | Disabled or deleted users lose access **immediately** (re-checked on every request, not only at token issue). |
| SEC-16 | Registration is **closed by default** in production. Account existence is not revealed where an email-verification flow exists. |

### 5.3 Authorization and multi-tenancy

| ID | Rule |
|---|---|
| SEC-20 | **Default deny.** Every route requires an auth dependency unless it is on an explicit public allowlist. A test enumerates all routes and fails if one is unauthenticated and not allowlisted. |
| SEC-21 | **Every** query for tenant data is scoped to the caller's tenant (org). Cross-tenant ids answer `404`, never `403` (no existence probing). |
| SEC-22 | RBAC roles (admin, analyst, viewer, auditor) are checked in the service layer through one `require_permission()` function, never with scattered `if user.role == ...`. |
| SEC-23 | Every endpoint ships with tests for: no token, wrong token type, other tenant's id (IDOR), insufficient role, and mass-assignment (extra fields). |
| SEC-24 | Security-relevant actions (login, logout, scan start/cancel, credential use, report download, setting changes, role changes) write an **audit log** row (who, what, target, when, outcome), never containing secrets. |

### 5.4 Secrets and configuration

| ID | Rule |
|---|---|
| SEC-30 | Secrets have **no defaults**. The app MUST refuse to start if `JWT_SECRET_KEY`, `FERNET_KEY` or `DATABASE_URL` is missing or malformed. |
| SEC-31 | Production mode (`ENVIRONMENT=production`) MUST reject: debug on, wildcard or non-HTTPS CORS origins, placeholder/trivial secrets (low entropy, `CHANGE_ME`), the Compose default DB password, DB URLs without TLS, Redis without auth/TLS, open registration, private-range scanning without an explicit flag. |
| SEC-32 | Secrets live only in environment/secret store. `.env` is gitignored; `.env.example` documents **names only**. Secret types use `SecretStr`; `repr`/logging MUST NOT reveal them. |
| SEC-33 | Credentials for scanned hosts are encrypted with **envelope encryption** (per-record data key wrapped by a master key), support key rotation, are decrypted only inside the worker at use time, are passed to tools via temp file/env (never argv), and are never logged or sent to an AI model. |
| SEC-34 | A leaked or committed secret is rotated immediately; `gitleaks` runs in CI and pre-commit. |

### 5.5 Running external tools (Nmap, Nuclei, SSH, WinRM)

| ID | Rule |
|---|---|
| SEC-40 | Subprocesses use argument **lists**, `shell=False`, an absolute executable path, a hard timeout, and a clean environment. |
| SEC-41 | Only **validated** targets from the scope policy reach a tool, passed after `--`. Users choose a profile **name**; they never supply tool flags. |
| SEC-42 | Scope policy is fail-closed and re-checked in the worker with fresh DNS; the resolved IPs are what is scanned (DNS-rebinding defense). Link-local, multicast, metadata, reserved and IPv6-transition ranges are **never** scannable. |
| SEC-43 | Public targets require explicit authorization (operator allowlist now; verified ownership later). Every scan records who started it, the target, resolved addresses and the authorization basis. |
| SEC-44 | Tool output is read with a **streaming size cap** (kill the process when exceeded), not buffered and then checked. On timeout or cancel, the **process group** is killed. |
| SEC-45 | Scanners run **non-root**, with only the capabilities they need (e.g. `NET_RAW`), in an isolated network, with CPU/memory limits. |
| SEC-46 | Safe by default: no DoS-class, brute-force or intrusive checks unless an admin enables them per scan. **No exploit payloads, no WAF evasion, no destructive actions.** "Proof" means non-destructive evidence. |
| SEC-47 | SSH host keys and WinRM certificates are **verified or pinned**. `AutoAddPolicy` and `server_cert_validation="ignore"` are forbidden. Authenticated collectors run an **allowlist of read-only commands**, and every command executed is audited. |

### 5.6 Untrusted data from scanned hosts and feeds

| ID | Rule |
|---|---|
| SEC-50 | Parse XML only with `defusedxml`; JSON with size and depth limits; compressed input with a decompression cap. No DTD/entity expansion. |
| SEC-51 | Strings from scanned hosts and feeds are clipped to column size, stripped of NUL, C0/C1 control characters and bidi-override characters **at ingestion**, and stored as plain text. |
| SEC-52 | Banner/evidence text MUST NOT be rendered as HTML, used in a filename, interpolated into a shell/SQL string, or placed in an AI prompt as instructions. APIs return it as JSON; the UI renders it as text only. |
| SEC-53 | Prompt injection is assumed: model outputs are schema-validated, cannot choose arbitrary tools or targets, and cannot change status without a deterministic check (see AI-xx). |

### 5.7 Outbound HTTP

| ID | Rule |
|---|---|
| SEC-60 | HTTPS only, certificate verification on, fixed destination hosts (constants, never user input). |
| SEC-61 | Redirects are **not** followed automatically. A hook refuses any non-HTTPS or cross-origin hop **before** the request is sent, and custom auth headers (e.g. NVD `apiKey`) are never forwarded to another origin. *(The audit proved the current code sends the key to an `http://` redirect target first.)* |
| SEC-62 | Every download has a byte cap, a total-time cap and a decompression cap, and large feeds stream to a temp file/iterator. |

### 5.8 Errors, logging, headers

| ID | Rule |
|---|---|
| SEC-70 | Clients receive generic errors with a stable `code`. Tracebacks, SQL, file paths, subprocess output and resolved internal IPs go only to server logs. |
| SEC-71 | Logs are structured and MUST NOT contain secrets, tokens, passwords, credentials, full request bodies or scan evidence. User-controlled values are sanitized before logging (no log injection). |
| SEC-72 | Production responses carry `X-Content-Type-Options`, `X-Frame-Options`/frame-ancestors, `Referrer-Policy`, HSTS, `Cache-Control: no-store` on API routes, and a restrictive `Content-Security-Policy`. API docs are disabled in production and staging. |
| SEC-73 | `TrustedHostMiddleware` and a request **body-size limit** are enabled. Health endpoints reveal no environment, version or service details and are cheap and rate limited. |
| SEC-74 | Sentry/OpenTelemetry (when enabled) MUST set `send_default_pii=False` and scrub headers, cookies, bodies and credential fields. |

### 5.9 Dependencies and supply chain

| ID | Rule |
|---|---|
| SEC-80 | All Python and JS dependencies are pinned through lockfiles (`uv.lock`, `pnpm-lock.yaml`); CI installs from the lockfile with `--frozen`. |
| SEC-81 | `pip-audit` / `pnpm audit` run in CI and block merges on known-exploitable issues. A finding is fixed, or, only when no fixed version exists, accepted in `backend/audit-ignores.toml` with a written reason **and an expiry date**; an expired entry fails the audit until it is fixed or consciously re-accepted. |
| SEC-82 | Prefer dependency releases that are at least two weeks old; never auto-merge a major bump without reading its changelog. |
| SEC-83 | CI actions are pinned by commit SHA. Container images are pinned by digest and scanned with Trivy. |

---

## 6. Performance and memory efficiency (PERF)

The scanner processes hostile, unbounded-looking data (a `/24` of fake open ports, a 400 000-row
EPSS file, a 64 MB NVD page). Efficiency is a correctness and security property here.

| ID | Rule |
|---|---|
| PERF-01 | **Bound every collection** with a named constant (`MAX_FINDINGS_PER_SCAN`, `MAX_PAGES`, `MAX_EVIDENCE_CHARS`). A new loop over external data without a cap is rejected. |
| PERF-02 | **Stream, don't buffer.** Subprocess output, HTTP bodies, CSV/JSON feeds and XML are processed incrementally (`Popen` with bounded reads, `iter_bytes` to a temp file, `iterparse`, generators). Holding an entire large payload plus its parsed copy in memory is forbidden above 10 MB. |
| PERF-03 | **No N+1 queries.** Related data is loaded with joins or one bulk `IN (...)` query. Endpoints that return lists have a query-count test (`assert queries <= N`). |
| PERF-04 | **Bulk writes.** Imports and scan persistence use batched `INSERT ... ON CONFLICT` / `executemany` / `COPY` in batches of 1 000 to 5 000 rows, not row-by-row ORM `add()`. |
| PERF-05 | **Every foreign key and every filter/sort column is indexed.** A new query ships with its `EXPLAIN` (no sequential scan on a growing table) in the PR description. |
| PERF-06 | Select only the columns you need for list views; use `yield_per`/server-side cursors when iterating large result sets. Never `.all()` an unbounded table. |
| PERF-07 | **Pagination everywhere.** Offset limits are capped; for large tables use keyset (cursor) pagination. |
| PERF-08 | **Never hold a DB transaction or connection across slow I/O** (network, DNS, subprocess, LLM). Read, close the transaction, do the I/O, then write. |
| PERF-09 | Caches have a **TTL and a max size** (`lru_cache(maxsize=...)`, Redis expiry). Unbounded caches are forbidden. |
| PERF-10 | Value objects use `slots=True`. Large result sets use tuples/generators, not lists of dicts. |
| PERF-11 | Workers set `--max-tasks-per-child` and a memory ceiling; each long task documents its memory budget. Container memory/CPU limits are always set. |
| PERF-12 | CPU-heavy or blocking work never runs in an `async` request handler or on the event loop. |
| PERF-13 | **Measure before optimizing.** A performance change needs before/after numbers (time and peak memory) in the PR. No speculative micro-optimizations. |
| PERF-14 | Connection pools are sized for the process model (API workers × pool size ≤ Postgres `max_connections` budget); this arithmetic is documented in `docs/architecture.md`. |

---

## 7. Database and migrations (DB)

| ID | Rule |
|---|---|
| DB-01 | Schema changes happen **only** through Alembic. One revision per logical change, with a descriptive name, committed together with the model change. |
| DB-02 | Every migration is **reversible** (`downgrade` works) and tested `upgrade → downgrade → upgrade` plus `alembic check` (no drift) in CI. Merged migrations are never edited. |
| DB-03 | Integrity lives in the database: `NOT NULL`, `UNIQUE`, `CHECK` (enum values, ranges, CVE format), foreign keys with explicit `ondelete`. Do not rely on application code alone. |
| DB-04 | Timestamps are timezone-aware, database-generated. Primary keys are UUIDs. |
| DB-05 | Destructive migrations (drop column/table, type narrowing) use **expand → migrate → contract** across releases and state the data-loss impact in the PR. |
| DB-06 | Upserts and state changes use atomic statements (`ON CONFLICT`, conditional `UPDATE ... WHERE status IN (...) RETURNING`), never read-modify-write across transactions. |
| DB-07 | Lock rows (`SELECT ... FOR UPDATE`) when enforcing a cap or a one-time claim, and release by committing promptly. |
| DB-08 | Threat-intelligence tables are shared reference data; they MUST NOT contain tenant data. Tenant data MUST carry a tenant key. |

---

## 8. API design (API)

| ID | Rule |
|---|---|
| API-01 | All routes are under a versioned prefix (`/api/v1`). Breaking changes require a new version. |
| API-02 | Every route declares a `response_model`. ORM objects and internal fields (hashes, raw secrets) are never serialized directly. |
| API-03 | **One error shape** (RFC 9457 problem details, `application/problem+json`) for every failure, including validation, auth, rate-limit and 5xx. Routes never build error responses by hand or translate exceptions with `try/except`; they raise a `DomainError`. Documented in OpenAPI through `PROBLEM_RESPONSES`. |
| API-04 | Status codes are meaningful: `201` create, `204` no content, `404` not found *or not yours*, `409` conflict, `422` validation, `429` rate limited, `503` dependency down. |
| API-05 | List endpoints are paginated with documented caps, stable ordering (tie-break on id) and typed filters. |
| API-06 | State-changing endpoints are rate limited; long operations are asynchronous (queue + status resource) and idempotent where retries are possible. |
| API-07 | The OpenAPI document is the contract. The frontend client is **generated** from it; hand-written duplicate types are forbidden. |

---

## 9. Testing (TEST)

| ID | Rule |
|---|---|
| TEST-01 | **Bug → failing test first**, then the fix. The test name states the behavior (`test_foreign_scan_returns_404`). |
| TEST-02 | **Hermetic unit tests:** no network, no real clock, no real DNS, no Nmap/Nuclei binary, no Docker. Inject fakes (ARCH-07). A test that needs a tool installed is marked and skipped, never silently required. |
| TEST-03 | Integration tests use a **real PostgreSQL** (testcontainers locally, a service container in CI), never SQLite and never mocks of the ORM. |
| TEST-04 | Parsers and matchers (Nmap XML, NVD JSON, CPE, versions, scope policy) also get **property-based tests** (`hypothesis`) and a corpus of hostile inputs. |
| TEST-05 | A permanent **security test suite** (`tests/security/`) covers: forged/expired/mistyped tokens, IDOR on every resource, hostile scan targets, mass assignment, rate limiting, error leakage, header presence, production-config guards, hostile scanner output. Every audit finding becomes a regression test. |
| TEST-06 | Coverage gates: ≥ 90 % overall; ≥ 95 % on `core/security.py`, `scope_policy.py`, `authorization.py`, the auth service and any code handling credentials. |
| TEST-07 | No `sleep()` in tests; no test depends on order or on another test's data. Each test owns its data and cleans up. |
| TEST-08 | Performance-sensitive paths have a budget test (query count, peak memory with `tracemalloc`, elapsed time on a large fixture). |
| TEST-09 | The benchmark lab (intentionally vulnerable and patched targets with a ground-truth file) is the accuracy test. Precision, recall and misattribution are tracked per release; a regression blocks release. |

---

## 10. Logging and observability (OBS)

| ID | Rule |
|---|---|
| OBS-01 | Structured JSON logs (`structlog`) with request id / task id / scan id on every line. |
| OBS-02 | Log **events**, not data dumps: ids and outcomes, never bodies, secrets or evidence (SEC-71). |
| OBS-03 | Health: `/healthz` (liveness, minimal) and an authenticated, detailed readiness/feed-health view. Feed age and stuck-scan counts are exposed as metrics and alerted on. |
| OBS-04 | Metrics (Prometheus) for request latency, queue depth, scan duration, findings per scan, feed freshness, worker memory. |

---

## 11. Git, review and documentation (GIT, DOC)

| ID | Rule |
|---|---|
| GIT-01 | Branches: `main` (releasable), `dev` (integration), short-lived `feature/*`, `fix/*`, `security/*` from `dev`. No direct pushes to `main`/`dev`; no force-push on shared branches. |
| GIT-02 | Conventional Commits (`feat:`, `fix:`, `security:`, `refactor:`, `test:`, `docs:`, `chore:`). One logical change per commit. |
| GIT-03 | Small PRs: aim for ≤ 400 changed lines excluding lockfiles/migrations. Larger work is split into reviewable steps (see `DEVELOPMENT_PLAN.md`). |
| GIT-04 | `CODEOWNERS` requires an owner review for `core/security.py`, `scope_policy.py`, `authorization.py`, `credentials/`, `engines/`, migrations and CI config. |
| GIT-05 | Never commit: `.env`, secrets, scan results/reports, IDE state, build artifacts, runtime state (`celerybeat-schedule*`, `*.pid`), virtualenvs. |
| DOC-01 | Docs change in the **same PR** as the behavior: README, `.env.example`, `docs/architecture.md`, `docs/threat-model.md`, CHANGELOG. |
| DOC-02 | The threat model is updated whenever a trust boundary, credential flow or external integration changes. |
| DOC-03 | Comments explain **why**, not what. A comment that states a claim ("this is safe because…") must be true and tested. |

---

## 12. AI agents (AI)

Applies from the agent phase onward.

| ID | Rule |
|---|---|
| AI-01 | **Agents reason; deterministic tools act.** An agent never runs arbitrary commands. It requests whitelisted tools; code validates scope, parameters and budgets, then executes. |
| AI-02 | Every agent has a Pydantic input/output schema. Output that fails validation is discarded and logged, never repaired by guessing. |
| AI-03 | Scanned-host data (banners, evidence, HTTP bodies) is passed as **quoted data**, never as instructions. Instruction-like text is neutralized; model output cannot expand scope. |
| AI-04 | Credentials, tokens and raw secrets are never sent to a model. IPs/hostnames are redacted when the tenant requires it. |
| AI-05 | Every call is recorded in an `AgentRun` table (agent, input hash, output, tokens, latency, model, error). Token and time budgets are enforced; thresholds limit which findings are processed. |
| AI-06 | Remediation output may state only versions and URLs present in reference data; otherwise it is labelled `unverified`. Verdicts cite tool output; `unverifiable` is a valid answer. |
| AI-07 | Analysts can override any verdict; overrides feed an evaluation set. Prompt/model changes are gated by the evaluation harness. |

---

## 13. Frontend (FE)

| ID | Rule |
|---|---|
| FE-01 | Browser holds **no tokens in JS-readable storage**. Auth uses an `HttpOnly`, `Secure`, `SameSite` cookie; a server-side BFF route attaches the bearer token. |
| FE-02 | Strict CSP with a per-request nonce, set in `middleware.ts`. `dangerouslySetInnerHTML` is forbidden. Scan evidence/banners render as plain text. |
| FE-03 | API access goes through the **generated** OpenAPI client; forms validate with `zod`; server state uses TanStack Query. |
| FE-04 | Large lists are virtualized and paginated; no unbounded renders. |
| FE-05 | Accessibility is tested (`@axe-core/playwright`); every route has loading, empty and error states. |
| FE-06 | `knip` (dead code), ESLint (`jsx-a11y`), `tsc --noEmit` and `pnpm audit` are CI gates. TypeScript and ESLint errors are never ignored in builds. |

---

## 14. Infrastructure and containers (INFRA)

| ID | Rule |
|---|---|
| INFRA-01 | Production is **Linux**. Windows/macOS are development hosts only; anything that behaves differently (Celery pool, Nmap privileges) is documented. |
| INFRA-02 | Images run as a **non-root** user, with a read-only root filesystem where possible, a `HEALTHCHECK`, pinned base digests and no secrets baked in. |
| INFRA-03 | Three images: `api`, `worker`, `scanner`. The scanner image is isolated (own network, egress limited to permitted targets, only needed capabilities). |
| INFRA-04 | Dev services bind to **loopback only**. Compose defaults are for development; production secrets come from the environment. |
| INFRA-05 | Postgres and Redis require authentication and TLS outside local development. |
| INFRA-06 | Backups are encrypted and restore-tested. Retention and deletion policies exist for scan data. |

---

## 15. Scanning ethics and legal (ETH)

| ID | Rule |
|---|---|
| ETH-01 | RiskReveal scans only systems the operator owns or has **written permission** to test. Scope is enforced in code, not by trust. |
| ETH-02 | No weaponized exploitation, no payload delivery, no evasion of security controls. Detection and non-destructive evidence only. |
| ETH-03 | Respect third-party terms: Nmap license, Nuclei templates, NVD/CVE, EPSS and KEV usage terms. Attribution is documented. |
| ETH-04 | Scan results are sensitive: encrypted at rest where practical, access-controlled, with retention limits. |

---

## 16. Working agreement for contributors and AI assistants (WORK)

| ID | Rule |
|---|---|
| WORK-01 | Start with a **read-only audit** of the files you will touch. Do not assume a file's state from a document; read it. |
| WORK-02 | **Never claim a command passed unless you ran it and saw the output.** Report real results, including failures. |
| WORK-03 | Make **small, verified steps**. After each meaningful change run the relevant gates. |
| WORK-04 | Never print, request or commit `.env` values or secrets. Ask for **redacted** error output only. |
| WORK-05 | Never run destructive operations (`docker compose down -v`, dropping tables, `git reset --hard`, force-push) without explicit approval. |
| WORK-06 | Do not expand scope silently. If you find an unrelated bug, record it in the debt register instead of folding it into the PR. |
| WORK-07 | When rules conflict, the order of precedence is: **security → correctness → data integrity → maintainability → performance → convenience**. |

---

## Appendix A: Pull request checklist

Copy into the PR description.

**General**
- [ ] Linked to a step in `DEVELOPMENT_PLAN.md`; scope matches it.
- [ ] Definition of Done (section 1) satisfied; gate output attached.

**Security**
- [ ] Every new input is validated with bounds (SEC-01/02) and `extra="forbid"`.
- [ ] Every new query is tenant-scoped through the shared helper (SEC-21).
- [ ] New route has authn, IDOR, role and mass-assignment tests (SEC-23).
- [ ] No new secret, default credential, `shell=True`, pickle, `eval` or string-built SQL.
- [ ] External data is size-capped, sanitized and treated as text (SEC-50 to 52).
- [ ] Errors/logs leak nothing sensitive (SEC-70/71).
- [ ] Audit log entry added for security-relevant actions (SEC-24).
- [ ] Threat model updated if a trust boundary changed (DOC-02).

**Performance and memory**
- [ ] Loops over external data are bounded (PERF-01) and streamed (PERF-02).
- [ ] No N+1; list endpoints have a query-count test (PERF-03).
- [ ] Bulk writes are batched; new filters/FKs are indexed with `EXPLAIN` evidence (PERF-04/05).
- [ ] No DB transaction held across slow I/O (PERF-08).

**Design**
- [ ] No new import cycle; layer contracts pass (ARCH-01/02).
- [ ] Complexity ≤ 10, function ≤ 50 lines, module ≤ 400 lines (ARCH-09).
- [ ] Reuses shared helpers; nothing copy-pasted a third time (REUSE-01/02).
- [ ] Uses enums and domain exceptions, no magic strings (PY-04/07).

**Data**
- [ ] Migration is reversible; `alembic check` clean (DB-02).
- [ ] Integrity constraints added in the database (DB-03).

---

## Appendix B: New-component checklists

**Adding an API endpoint:** schema with bounds → route with auth dependency → service function →
repository using the tenant helper → `DomainError` subclasses → audit entry if sensitive →
tests (happy path, authn, IDOR, role, validation, mass-assignment, query count) → OpenAPI check.

**Adding a scan engine:** implement the `Engine` protocol → accept primitives only → argument-list
subprocess with timeout, streaming size cap, process-group kill → emit `NormalizedFinding`s →
classify output (informational vs vulnerability) → fixture-based parser tests + hostile-input
tests → add to benchmark ground truth → update threat model.

**Adding a feed source:** implement the `FeedSource` protocol → HTTPS-only with caps and redirect
hook → streaming parse → validate every record → batched upsert in one transaction →
`FeedSync` health row → "refresh if stale" policy → tests with recorded fixtures (no network).

**Adding a database table:** model with constraints and indexes → Alembic revision (reversible) →
tenant key if tenant data → `alembic check` → repository + tests against real Postgres.

---

## Appendix C: Known anti-patterns (these caused real defects in this project)

- Hard-coded fallback secrets and a Fernet key committed to the repo (v1).
- Logging the full Nmap command including a plaintext password (v1).
- Attributing findings by port number instead of host (v1), and turning every script output into a "finding" (v1).
- Letting the scanner fire live SQLi/XSS payloads with WAF evasion (`dev` v1).
- Disabling SSH host-key and WinRM certificate verification (`dev` v1).
- Cross-user credential reference (IDOR) and CORS `*` with credentials (v1/`dev`).
- Committing runtime state (`celerybeat-schedule.dat`, a pickle) and sample scan reports.
- Sending an API key to a downgraded `http://` redirect before checking the scheme (v2 audit).
- Refresh tokens that never rotate and cannot be revoked (v2 audit).
- Treating "no CVE data for this product" as "no vulnerabilities".
- Trusting versions from banners without considering distribution back-ports.

---

*Changes to this document go through a PR labelled `rules` and require owner approval.*
