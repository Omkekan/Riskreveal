"""Failures through the real routes and services are RFC 9457 problems (Docker required).

The unit tests prove the handler; these prove the application's own errors reach it with the
right status and code, that the messages clients already relied on are unchanged, and that two
different failures cannot be told apart when telling them apart would leak information.
"""

from __future__ import annotations

import uuid
from typing import Any

from fastapi.testclient import TestClient

from riskreveal.core.exceptions import PROBLEM_MEDIA_TYPE
from riskreveal.db.session import get_sessionmaker
from riskreveal.domain.scanning.models import Scan
from riskreveal.shared.vocab import ScanStatus

API = "/api/v1"
PW = "correct-horse-battery"


def _problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
    body: dict[str, Any] = response.json()
    assert body["code"] == code
    assert body["status"] == status
    assert body["type"] == f"urn:riskreveal:problem:{code}"
    return body


def _signup(client: TestClient, email: str) -> dict[str, str]:
    client.post(f"{API}/auth/register", json={"email": email, "password": PW})
    tokens = client.post(f"{API}/auth/login", json={"email": email, "password": PW}).json()
    return {"Authorization": f"Bearer {tokens['access_token']}"}


def _seed_scan(client: TestClient, headers: dict[str, str], status: ScanStatus) -> uuid.UUID:
    owner = uuid.UUID(client.get(f"{API}/auth/me", headers=headers).json()["id"])
    with get_sessionmaker()() as db:
        scan = Scan(owner_id=owner, target="8.8.8.8", profile="quick", status=status)
        db.add(scan)
        db.commit()
        return scan.id


def test_registering_twice_is_a_409_with_a_stable_code(client: TestClient) -> None:
    body = {"email": "dup@example.com", "password": PW}
    assert client.post(f"{API}/auth/register", json=body).status_code == 201

    response = client.post(f"{API}/auth/register", json=body)

    problem = _problem(response, 409, "email_already_registered")
    assert problem["detail"] == "An account with this email already exists."


def test_wrong_password_and_unknown_email_are_indistinguishable(client: TestClient) -> None:
    client.post(f"{API}/auth/register", json={"email": "real@example.com", "password": PW})

    wrong = client.post(
        f"{API}/auth/login", json={"email": "real@example.com", "password": "x" * 12}
    )
    unknown = client.post(f"{API}/auth/login", json={"email": "nobody@example.com", "password": PW})

    assert _problem(wrong, 401, "invalid_credentials") == _problem(
        unknown, 401, "invalid_credentials"
    )
    assert wrong.headers["www-authenticate"] == "Bearer"
    assert wrong.json()["detail"] == "Incorrect email or password."


def test_a_bad_refresh_token_has_its_own_code(client: TestClient) -> None:
    response = client.post(f"{API}/auth/refresh", json={"refresh_token": "not-a-token"})

    problem = _problem(response, 401, "invalid_refresh_token")

    assert problem["detail"] == "Invalid or expired refresh token."
    assert response.headers["www-authenticate"] == "Bearer"


def test_a_missing_token_is_not_authenticated(client: TestClient) -> None:
    response = client.get(f"{API}/scans")

    _problem(response, 401, "not_authenticated")
    assert response.headers["www-authenticate"] == "Bearer"


def test_another_users_scan_looks_exactly_like_one_that_does_not_exist(
    client: TestClient,
) -> None:
    owner = _signup(client, "owner@example.com")
    intruder = _signup(client, "intruder@example.com")
    foreign = _seed_scan(client, owner, ScanStatus.COMPLETED)

    theirs = client.get(f"{API}/scans/{foreign}", headers=intruder)
    missing = client.get(f"{API}/scans/{uuid.uuid4()}", headers=intruder)

    assert _problem(theirs, 404, "not_found") == _problem(missing, 404, "not_found")
    assert client.post(f"{API}/scans/{foreign}/cancel", headers=intruder).status_code == 404


def test_a_forbidden_target_is_a_422_scope_violation(client: TestClient) -> None:
    headers = _signup(client, "scanner@example.com")

    for target in ("127.0.0.1", "169.254.169.254", "10.0.0.5"):
        response = client.post(f"{API}/scans", json={"target": target}, headers=headers)
        problem = _problem(response, 422, "scope_violation")
        assert problem["detail"]  # a sentence the user can act on


def test_cancelling_a_finished_scan_is_a_409(client: TestClient) -> None:
    headers = _signup(client, "canceller@example.com")
    finished = _seed_scan(client, headers, ScanStatus.COMPLETED)

    response = client.post(f"{API}/scans/{finished}/cancel", headers=headers)

    problem = _problem(response, 409, "scan_not_cancellable")
    assert problem["detail"] == "This scan has already finished."


def test_a_rejected_registration_body_lists_fields_and_hides_the_password(
    client: TestClient,
) -> None:
    secret = "tooshort"
    response = client.post(f"{API}/auth/register", json={"email": "a@b.io", "password": secret})

    problem = _problem(response, 422, "validation_error")

    assert any(error["loc"][-1] == "password" for error in problem["errors"])
    assert secret not in response.text


def test_an_unknown_path_is_a_404_problem_not_a_bare_framework_page(client: TestClient) -> None:
    _problem(client.get(f"{API}/definitely-not-a-route"), 404, "not_found")
