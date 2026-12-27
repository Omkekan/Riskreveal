"""The error hierarchy is a contract with API clients, so it is pinned here.

Clients switch on ``code`` and on the HTTP status, and neither may change by accident. These
tests also enforce the structural rules: every client-facing error derives from
``DomainError`` (PY-07), declares its own unique code, and has a user-safe default message.
"""

from __future__ import annotations

import importlib
import re

import pytest

from riskreveal.domain.scanning.profiles import UnknownProfileError
from riskreveal.domain.scanning.service import (
    ScanNotCancellableError,
    ScanRejectedError,
    TooManyActiveScansError,
)
from riskreveal.domain.users.service import (
    EmailAlreadyRegisteredError,
    InvalidCredentialsError,
    InvalidRefreshTokenError,
    RegistrationDisabledError,
)
from riskreveal.shared.errors import (
    AuthenticationFailedError,
    ConflictError,
    DependencyUnavailableError,
    DomainError,
    NotFoundError,
    PermissionDeniedError,
    RateLimitedError,
    ValidationFailedError,
)
from riskreveal.shared.network import ScopeError

# Modules that define DomainError subclasses. A subclass only exists once its module has
# been imported, so import them all before discovering the hierarchy.
ERROR_MODULES = (
    "riskreveal.shared.errors",
    "riskreveal.shared.network",
    "riskreveal.domain.scanning.profiles",
    "riskreveal.domain.scanning.service",
    "riskreveal.domain.users.service",
)

CODE_PATTERN = re.compile(r"^[a-z][a-z0-9_]*$")


def _all_errors() -> list[type[DomainError]]:
    for module in ERROR_MODULES:
        importlib.import_module(module)
    found: list[type[DomainError]] = []
    pending: list[type[DomainError]] = [DomainError]
    while pending:
        current = pending.pop()
        found.append(current)
        pending.extend(current.__subclasses__())
    return found


ALL_ERRORS = _all_errors()

# (class, HTTP status, code): the client-visible contract. Add a row for every new error.
CONTRACT: list[tuple[type[DomainError], int, str]] = [
    (DomainError, 400, "domain_error"),
    (NotFoundError, 404, "not_found"),
    (ConflictError, 409, "conflict"),
    (ValidationFailedError, 422, "validation_failed"),
    (AuthenticationFailedError, 401, "not_authenticated"),
    (PermissionDeniedError, 403, "permission_denied"),
    (RateLimitedError, 429, "rate_limited"),
    (DependencyUnavailableError, 503, "dependency_unavailable"),
    (ScopeError, 422, "scope_violation"),
    (UnknownProfileError, 422, "unknown_profile"),
    (EmailAlreadyRegisteredError, 409, "email_already_registered"),
    (RegistrationDisabledError, 403, "registration_disabled"),
    (InvalidCredentialsError, 401, "invalid_credentials"),
    (InvalidRefreshTokenError, 401, "invalid_refresh_token"),
    (ScanRejectedError, 403, "scan_rejected"),
    (TooManyActiveScansError, 429, "too_many_active_scans"),
    (ScanNotCancellableError, 409, "scan_not_cancellable"),
]


@pytest.mark.parametrize(
    ("error", "status", "code"), CONTRACT, ids=lambda v: getattr(v, "__name__", v)
)
def test_each_error_keeps_its_published_status_and_code(
    error: type[DomainError], status: int, code: str
) -> None:
    assert (error.status_code, error.code) == (status, code)


def test_the_contract_table_lists_every_error() -> None:
    # Fails when someone adds a DomainError without deciding its public status and code.
    assert {error for error, _, _ in CONTRACT} == set(ALL_ERRORS)


@pytest.mark.parametrize("error", ALL_ERRORS, ids=lambda e: e.__name__)
def test_every_error_is_well_formed(error: type[DomainError]) -> None:
    assert 400 <= error.status_code < 600
    assert CODE_PATTERN.match(error.code), "codes are lower_snake_case"
    assert error.default_message.endswith("."), "messages are full sentences"
    assert not issubclass(error, ValueError), "domain errors must not masquerade as ValueError"


def test_codes_are_unique_so_clients_can_tell_errors_apart() -> None:
    codes = [error.code for error in ALL_ERRORS]

    assert len(codes) == len(set(codes))


def test_a_message_replaces_the_default_and_an_empty_one_does_not() -> None:
    assert NotFoundError("Scan not found.").message == "Scan not found."
    assert str(NotFoundError("Scan not found.")) == "Scan not found."
    assert NotFoundError().message == NotFoundError.default_message
    assert NotFoundError("").message == NotFoundError.default_message


def test_specific_errors_keep_their_catchable_parents() -> None:
    # Existing ``except`` clauses and the "too many" vs "rejected" distinction rely on this.
    assert issubclass(TooManyActiveScansError, ScanRejectedError)
    assert issubclass(InvalidRefreshTokenError, InvalidCredentialsError)
    assert issubclass(ScopeError, ValidationFailedError)
    assert TooManyActiveScansError.status_code != ScanRejectedError.status_code
