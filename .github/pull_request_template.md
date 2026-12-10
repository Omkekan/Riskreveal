## What and why

<!-- One or two sentences. Link the step in docs/DEVELOPMENT_PLAN.md (e.g. "Step 0.3"). -->

## How it was tested

<!-- Paste real command output. A bug fix needs a test that failed before the change. -->

```text
uv run ruff check src tests
uv run mypy src
uv run pytest
```

## Checklist (see docs/DEVELOPMENT_RULES.md, Appendix A)

**General**
- [ ] Scope matches the plan step; one logical change.
- [ ] Docs, `.env.example` and CHANGELOG updated.
- [ ] No secrets, `.env`, scan results or runtime state in the diff.

**Security**
- [ ] New input is validated with bounds (`extra="forbid"`, max lengths, enums).
- [ ] Every new query is scoped to the owner; foreign ids return 404.
- [ ] New routes have tests for no-token, other-user (IDOR) and extra-field requests.
- [ ] No `shell=True`, pickle, `eval`, or string-built SQL; external data is size-capped.
- [ ] Errors and logs leak nothing sensitive.

**Performance and memory**
- [ ] Loops over external data are bounded and streamed; no N+1 queries.
- [ ] Bulk writes are batched; new filter/FK columns are indexed.

**Design**
- [ ] No new import cycle; complexity <= 10; functions <= 50 lines.
- [ ] Reuses shared helpers; enums and domain errors instead of magic strings.

**Data**
- [ ] Migration is reversible and `alembic check` is clean (if the schema changed).
