"""Every failure, whatever raised it, is answered in the same RFC 9457 shape.

A tiny throwaway app (no database) raises each kind of failure: our own domain errors,
framework errors (unknown URL, wrong method, bad body), the rate limiter, and a bug. The
invariants checked for all of them are the point of ``core/exceptions.py``: one content type,
one set of keys, a stable code, and nothing internal leaking out.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from pydantic import BaseModel, Field
from slowapi import Limiter
from slowapi.util import get_remote_address
from starlette.exceptions import HTTPException as StarletteHTTPException

from riskreveal.core.exceptions import PROBLEM_MEDIA_TYPE, install_exception_handlers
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

SECRET = "hunter2-do-not-leak"
KEYS = {"type", "title", "status", "detail", "code"}
DOMAIN_ERRORS: dict[str, type[DomainError]] = {
    "not_found": NotFoundError,
    "conflict": ConflictError,
    "validation": ValidationFailedError,
    "auth": AuthenticationFailedError,
    "permission": PermissionDeniedError,
    "rate_limited": RateLimitedError,
    "unavailable": DependencyUnavailableError,
}


class Signup(BaseModel):
    email: str = Field(min_length=5)
    password: str = Field(min_length=12)


def build_app() -> FastAPI:
    app = FastAPI()
    install_exception_handlers(app)
    limiter = Limiter(key_func=get_remote_address)
    app.state.limiter = limiter

    @app.get("/raise/{name}")
    def raise_domain_error(name: str) -> None:
        raise DOMAIN_ERRORS[name]("Custom safe message.")

    @app.get("/raise-default/{name}")
    def raise_default(name: str) -> None:
        raise DOMAIN_ERRORS[name]

    @app.get("/boom")
    def boom() -> None:
        raise RuntimeError(f"internal detail: password={SECRET} host=10.0.0.5")

    @app.get("/teapot")
    def teapot() -> None:
        raise StarletteHTTPException(status_code=418, detail="short and stout")

    @app.post("/signup")
    def signup(body: Signup) -> dict[str, str]:
        return {"ok": body.email}

    @app.get("/limited")
    @limiter.limit("1/minute")
    def limited(request: Request) -> dict[str, str]:
        return {"ok": "yes"}

    return app


@pytest.fixture
def client() -> TestClient:
    return TestClient(build_app(), raise_server_exceptions=False)


def assert_problem(response: Any, *, status: int, code: str) -> dict[str, Any]:
    """The invariants that hold for EVERY error response."""
    assert response.status_code == status
    assert response.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    body = response.json()
    assert KEYS <= set(body) <= KEYS | {"errors"}, f"unexpected keys: {sorted(body)}"
    assert body["status"] == status
    assert body["code"] == code
    assert body["type"] == f"urn:riskreveal:problem:{code}"
    assert isinstance(body["detail"], str)
    assert body["detail"]
    assert "error" not in body, "the old {'error': ...} shape is gone"
    assert "Traceback" not in response.text
    assert SECRET not in response.text
    return body  # type: ignore[no-any-return]


@pytest.mark.parametrize("name", sorted(DOMAIN_ERRORS))
def test_each_domain_error_uses_its_own_status_and_code(client: TestClient, name: str) -> None:
    error = DOMAIN_ERRORS[name]

    body = assert_problem(client.get(f"/raise/{name}"), status=error.status_code, code=error.code)

    assert body["detail"] == "Custom safe message."


@pytest.mark.parametrize("name", sorted(DOMAIN_ERRORS))
def test_a_domain_error_without_a_message_uses_its_default(client: TestClient, name: str) -> None:
    error = DOMAIN_ERRORS[name]

    body = assert_problem(
        client.get(f"/raise-default/{name}"), status=error.status_code, code=error.code
    )

    assert body["detail"] == error.default_message


def test_a_401_tells_the_client_how_to_authenticate(client: TestClient) -> None:
    response = client.get("/raise/auth")

    assert response.headers["www-authenticate"] == "Bearer"


def test_only_a_401_carries_the_authentication_challenge(client: TestClient) -> None:
    assert "www-authenticate" not in client.get("/raise/not_found").headers


def test_an_unknown_url_is_a_404_problem(client: TestClient) -> None:
    assert_problem(client.get("/no/such/route"), status=404, code="not_found")


def test_a_wrong_method_is_a_405_problem_that_keeps_the_allow_header(client: TestClient) -> None:
    response = client.delete("/signup")

    assert_problem(response, status=405, code="method_not_allowed")
    assert "POST" in response.headers["allow"]


def test_other_framework_errors_get_a_generic_code_and_keep_their_text(
    client: TestClient,
) -> None:
    body = assert_problem(client.get("/teapot"), status=418, code="http_418")

    assert body["detail"] == "short and stout"


def test_validation_errors_list_each_bad_field(client: TestClient) -> None:
    response = client.post("/signup", json={"email": "a@b.io", "password": "short"})

    body = assert_problem(response, status=422, code="validation_error")

    assert body["detail"] == "The request is invalid."
    assert [error["loc"] for error in body["errors"]] == [["body", "password"]]
    assert set(body["errors"][0]) == {"type", "loc", "msg"}


def test_validation_errors_never_echo_the_submitted_value(client: TestClient) -> None:
    # A rejected password must not come back in the response (or end up in a log or proxy).
    response = client.post("/signup", json={"email": "a@b.io", "password": SECRET[:8]})

    assert response.status_code == 422
    assert SECRET[:8] not in response.text
    assert '"input"' not in response.text


def test_a_malformed_json_body_is_still_a_clean_problem(client: TestClient) -> None:
    response = client.post(
        "/signup", content=b"{not json", headers={"content-type": "application/json"}
    )

    assert_problem(response, status=422, code="validation_error")


def test_the_rate_limiter_answers_with_the_same_shape(client: TestClient) -> None:
    assert client.get("/limited").status_code == 200

    body = assert_problem(client.get("/limited"), status=429, code="rate_limited")

    assert "1/minute" not in body["detail"], "the configured limit is not revealed"


def test_a_bug_becomes_a_generic_500_that_reveals_nothing(client: TestClient) -> None:
    response = client.get("/boom")

    body = assert_problem(response, status=500, code="internal_error")

    assert body["detail"] == "An unexpected error occurred."
    assert "10.0.0.5" not in response.text
    assert "RuntimeError" not in response.text


def test_a_developers_debug_run_may_see_the_message(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Documented, dev-only: config.py refuses to start in production with DEBUG on.
    monkeypatch.setattr(
        "riskreveal.core.exceptions.get_settings", lambda: SimpleNamespace(debug=True)
    )

    response = client.get("/boom")

    assert response.status_code == 500
    assert "internal detail" in response.json()["detail"]


# ---------------------------------------------------------------------------------------
# The generated OpenAPI document is the contract for the frontend client (rule API-07).
# ---------------------------------------------------------------------------------------


@pytest.fixture(scope="module")
def openapi() -> dict[str, Any]:
    from riskreveal.main import create_app

    return create_app().openapi()


def test_openapi_documents_the_problem_shape_for_api_routes(openapi: dict[str, Any]) -> None:
    responses = openapi["paths"]["/api/v1/scans/{scan_id}"]["get"]["responses"]

    for status in ("401", "404", "422", "500"):
        schema = responses[status]["content"][PROBLEM_MEDIA_TYPE]["schema"]
        assert schema == {"$ref": "#/components/schemas/ProblemDetail"}


def test_openapi_has_no_leftover_framework_validation_schema(openapi: dict[str, Any]) -> None:
    # FastAPI's own 422 shape would contradict what the server really sends.
    assert "HTTPValidationError" not in openapi["components"]["schemas"]
    assert "ProblemDetail" in openapi["components"]["schemas"]


def test_non_api_routes_do_not_claim_api_errors(openapi: dict[str, Any]) -> None:
    assert set(openapi["paths"]["/healthz"]["get"]["responses"]) == {"200"}
