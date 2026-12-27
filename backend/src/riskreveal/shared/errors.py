"""The root of every error that can reach an API client, and the standard kinds.

An *expected* failure (the target is not allowed, the email is taken, the scan is already
finished) is a :class:`DomainError`. Each one carries:

* ``status_code``: the HTTP status that best describes it,
* ``code``: a short, stable, machine-readable identifier clients can switch on (it never
  changes once released, unlike the human-readable message), and
* a **message that is safe to show to the user**.

One handler in ``core/exceptions.py`` turns any ``DomainError`` into an RFC 9457 problem
response, so routes no longer translate errors by hand (rules PY-07, API-03).

What is deliberately *not* a ``DomainError``: failures that never reach an HTTP client
(a scan engine crashing in the worker, a threat feed being down in the CLI) and genuine bugs.
Those stay ordinary exceptions; an unexpected one becomes a generic 500 that reveals nothing.

Never put secrets, internal addresses, SQL or file paths in a message: it is shown verbatim.

Pure standard library; imports nothing from the rest of the project.
"""

from __future__ import annotations


class DomainError(Exception):
    """An expected failure with a user-safe message and a stable machine-readable code."""

    status_code: int = 400
    code: str = "domain_error"
    default_message: str = "The request could not be processed."

    def __init__(self, message: str | None = None) -> None:
        self.message = message or self.default_message
        super().__init__(self.message)


class NotFoundError(DomainError):
    """The resource does not exist *or does not belong to the caller* (never reveal which)."""

    status_code = 404
    code = "not_found"
    default_message = "Not found."


class ConflictError(DomainError):
    """The request is valid but clashes with the current state of the resource."""

    status_code = 409
    code = "conflict"
    default_message = "The request conflicts with the current state of the resource."


class ValidationFailedError(DomainError):
    """The input was understood but is not acceptable (business rules, not just its shape)."""

    status_code = 422
    code = "validation_failed"
    default_message = "The request is invalid."


class AuthenticationFailedError(DomainError):
    """The caller is not authenticated, or the credentials presented are not valid."""

    status_code = 401
    code = "not_authenticated"
    default_message = "Not authenticated."


class PermissionDeniedError(DomainError):
    """The caller is known but not allowed to do this."""

    status_code = 403
    code = "permission_denied"
    default_message = "You do not have permission to do that."


class RateLimitedError(DomainError):
    """The caller is doing this too often."""

    status_code = 429
    code = "rate_limited"
    default_message = "Too many requests. Try again later."


class DependencyUnavailableError(DomainError):
    """Something we depend on (queue, database, feed) is down. Retrying later may work."""

    status_code = 503
    code = "dependency_unavailable"
    default_message = "A required service is unavailable. Please try again later."
