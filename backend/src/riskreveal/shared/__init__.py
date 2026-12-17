"""Shared kernel: small, dependency-free building blocks used by several parts of the app.

Everything here is plain standard-library Python and imports **nothing** from the rest of
RiskReveal (no domain code, no web framework, no database). That is what lets ``config``,
the scan engines and several domain contexts all use the same vocabulary without importing
each other, which is how import cycles are avoided (rule ARCH-02/ARCH-03). Two contract
checks in ``pyproject.toml`` enforce it.

Put something here only when at least two otherwise-independent parts of the code need it.
"""
