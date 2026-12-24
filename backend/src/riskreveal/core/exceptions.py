"""One error format for the whole API: RFC 9457 "problem details" (rules API-03, SEC-70).

Every failure, whether raised by our code (:class:`~riskreveal.shared.errors.DomainError`),
by the framework (unknown URL, wrong method, invalid request body), by the rate limiter, or by
a bug, is answered with the same JSON object and ``Content-Type: application/problem+json``::

    {
      "type":   "urn:riskreveal:problem:scope_violation",
      "title":  "Unprocessable Entity",
      "status": 422,
      "detail": "Private, loopback and other non-public addresses are not allowed ...",
      "code":   "scope_violation"
    }

* ``detail`` is a human-readable sentence that is safe to show a user.
* ``code`` is the stable identifier clients should switch on (``type`` carries the same value).
* Validation failures add ``errors``: one ``{type, loc, msg}`` per field. The submitted value
  is never echoed back (it may be a password) and neither are internal exception objects.
* An unexpected exception becomes a generic 500. Its message and traceback go only to the server
  log, never to the client (outside a developer's own ``DEBUG`` run).

Routes therefore do not translate errors themselves: they call a service and let a
``DomainError`` propagate to :func:`install_exception_handlers`.
"""

from __future__ import annotations

import logging
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from slowapi.errors import RateLimitExceeded
from starlette.exceptions import HTTPException as StarletteHTTPException

from riskreveal.config import get_settings
from riskreveal.shared.errors import DomainError, RateLimitedError

logger = logging.getLogger(__name__)

PROBLEM_MEDIA_TYPE = "application/problem+json"
PROBLEM_TYPE_PREFIX = "urn:riskreveal:problem:"
UNAUTHENTICATED = 401
UNPROCESSABLE = 422

# Codes for errors the framework raises itself; everything else uses ``http_<status>``.
_FRAMEWORK_CODES = {404: "not_found", 405: "method_not_allowed", 401: "not_authenticated"}


class FieldError(BaseModel):
    """One problem with one field of a request."""

    type: str
    loc: list[str | int]
    msg: str


class ProblemDetail(BaseModel):
    """The body of every error response (documented in the OpenAPI schema)."""

    type: str = Field(examples=["urn:riskreveal:problem:not_found"])
    title: str = Field(examples=["Not Found"])
    status: int = Field(examples=[404])
    detail: str = Field(examples=["Scan not found."])
    code: str = Field(examples=["not_found"])
    errors: list[FieldError] | None = Field(
        default=None, description="Present on validation errors: one entry per invalid field."
    )


def problem_response(
    status_code: int,
    code: str,
    detail: str,
    *,
    errors: list[dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    """Build an RFC 9457 response. ``detail`` must already be safe to show to the client."""
    try:
        title = HTTPStatus(status_code).phrase
    except ValueError:
        title = "Error"
    body: dict[str, Any] = {
        "type": f"{PROBLEM_TYPE_PREFIX}{code}",
        "title": title,
        "status": status_code,
        "detail": detail,
        "code": code,
    }
    if errors is not None:
        body["errors"] = errors
    return JSONResponse(
        status_code=status_code, content=body, headers=headers, media_type=PROBLEM_MEDIA_TYPE
    )


def _challenge(status_code: int) -> dict[str, str] | None:
    # RFC 9110: a 401 must say how to authenticate.
    return {"WWW-Authenticate": "Bearer"} if status_code == UNAUTHENTICATED else None


# What every API route may answer, so the generated API client knows the error shape.
# FastAPI always lists a model under ``application/json``; the explicit entry adds the media
# type the server really sends.
PROBLEM_RESPONSES: dict[int | str, dict[str, Any]] = {
    status: {
        "model": ProblemDetail,
        "description": HTTPStatus(status).phrase,
        "content": {PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetail"}}},
    }
    for status in (401, 403, 404, 409, 422, 429, 500, 503)
}


def install_exception_handlers(app: FastAPI) -> None:
    """Route every kind of failure through :func:`problem_response`."""

    @app.exception_handler(DomainError)
    async def _domain_error_handler(request: Request, exc: DomainError) -> JSONResponse:
        return problem_response(
            exc.status_code, exc.code, exc.message, headers=_challenge(exc.status_code)
        )

    @app.exception_handler(RequestValidationError)
    async def _validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        # exc.errors() can hold exception objects (ctx), which JSON cannot encode, and the
        # submitted values (input, e.g. a password). Return neither.
        errors = [
            {"type": err.get("type"), "loc": list(err.get("loc", ())), "msg": err.get("msg")}
            for err in exc.errors()
        ]
        return problem_response(
            UNPROCESSABLE, "validation_error", "The request is invalid.", errors=errors
        )

    @app.exception_handler(RateLimitExceeded)
    async def _rate_limit_handler(request: Request, exc: RateLimitExceeded) -> JSONResponse:
        # Deliberately generic: don't echo the configured limit to the client.
        limited = RateLimitedError()
        return problem_response(limited.status_code, limited.code, limited.message)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        # Errors raised by the framework itself: unknown URL (404), wrong method (405), ...
        code = _FRAMEWORK_CODES.get(exc.status_code, f"http_{exc.status_code}")
        detail = exc.detail if isinstance(exc.detail, str) and exc.detail else code
        headers = dict(exc.headers) if exc.headers else _challenge(exc.status_code)
        return problem_response(exc.status_code, code, detail, headers=headers)

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # Full detail always goes to the server log, where only operators can see it.
        logger.exception("Unhandled exception on %s %s", request.method, request.url.path)
        # settings.debug being True in production is impossible (config.py rejects that
        # combination at startup), so this is only ever more verbose on a developer's machine.
        detail = str(exc) if get_settings().debug else "An unexpected error occurred."
        return problem_response(500, "internal_error", detail)
