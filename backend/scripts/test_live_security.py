import json
import os

from urllib.request import Request, urlopen
from urllib.error import HTTPError


BASE_URL = os.environ.get("E2E_BASE_URL")

if BASE_URL != "http://127.0.0.1:8002/api/v1":
    raise RuntimeError("Unexpected security test endpoint")


def request(path, token=None, payload=None, extra_headers=None):
    headers = {"Accept": "application/json"}

    if token:
        headers["Authorization"] = f"Bearer {token}"

    if extra_headers:
        headers.update(extra_headers)

    data = None

    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")

    req = Request(
        BASE_URL + path,
        headers=headers,
        data=data,
        method="POST" if data is not None else "GET",
    )

    try:
        with urlopen(req, timeout=10) as response:
            return response.status, response.read(), response.headers

    except HTTPError as error:
        return error.code, error.read(), error.headers


def check(name, actual, expected):
    if actual != expected:
        raise AssertionError(
            f"{name}: expected {expected}, got {actual}"
        )

    print(f"[PASS] {name}")


def login(role, email):
    status, body, _ = request(
        f"/auth/{role}/login",
        payload={
            "email": email,
            "password": os.environ["E2E_PASSWORD"],
        },
    )

    check(f"{role} login", status, 200)

    return json.loads(body)["access_token"]


def main():
    device_id = os.environ["E2E_DEVICE_ID"]
    enrollment_id = os.environ["E2E_ENROLLMENT_ID"]

    credential_path = (
        f"/team/devices/{device_id}/credential"
    )

    enrollment_path = (
        f"/team/device-enrollments/{enrollment_id}"
    )

    challenge_path = (
        "/team/device-enrollments/challenges"
    )

    member_token = None
    admin_token = None

    try:
        # Authentication boundaries.

        status, _, _ = request("/auth/member/me")
        check("Missing member token rejected", status, 401)

        status, _, _ = request(
            "/auth/member/me",
            token="invalid-test-token",
        )

        check("Malformed token rejected", status, 401)

        status, _, _ = request(credential_path)
        check("Anonymous credential access rejected", status, 401)

        status, _, _ = request(enrollment_path)
        check("Anonymous enrollment access rejected", status, 401)

        status, _, _ = request(
            challenge_path,
            payload={},
        )

        check("Anonymous enrollment request rejected", status, 401)

        # Valid test sessions.

        member_token = login(
            "member",
            os.environ["E2E_MEMBER_EMAIL"],
        )

        admin_token = login(
            "admin",
            os.environ["E2E_ADMIN_EMAIL"],
        )

        status, _, _ = request(
            "/auth/member/me",
            token=member_token,
        )

        check("Valid member session accepted", status, 200)

        # Role separation.

        status, _, _ = request(
            "/auth/member/me",
            token=admin_token,
        )

        if status not in (401, 403):
            raise AssertionError(
                f"Admin token accepted as member: {status}"
            )

        print("[PASS] Admin token cannot impersonate member")

        # Invalid enrollment request.

        status, _, _ = request(
            challenge_path,
            token=member_token,
            payload={},
        )

        check("Invalid enrollment payload rejected", status, 400)

        # Revoked credential access.

        status, body, _ = request(
            credential_path,
            token=member_token,
        )

        check("Revoked credential retrieval rejected", status, 403)

        if json.loads(body).get("credential_jws"):
            raise AssertionError("Revoked credential leaked")

        print("[PASS] Revoked credential JWS not returned")

        # Public signed snapshots and conditional GET.

        snapshots = [
            ("/offline/trust", "trust_bundle_jws"),
            ("/offline/revocations", "revocation_snapshot_jws"),
            ("/offline/team-directory", "directory_jws"),
        ]

        for path, field in snapshots:
            status, body, headers = request(path)

            check(f"{path} public access", status, 200)

            token = json.loads(body)[field]

            if not isinstance(token, str) or len(token.split(".")) != 3:
                raise AssertionError(
                    f"Invalid compact JWS shape: {path}"
                )

            etag = headers.get("ETag")

            if not etag:
                raise AssertionError(f"Missing ETag: {path}")

            status, body, _ = request(
                path,
                extra_headers={"If-None-Match": etag},
            )

            check(f"{path} conditional GET", status, 304)

            if body:
                raise AssertionError(
                    f"Unexpected 304 response body: {path}"
                )

            status, _, _ = request(
                path,
                extra_headers={
                    "If-None-Match": '"unmatched-security-test"'
                },
            )

            check(f"{path} unmatched ETag", status, 200)

        # Logout invalidates the member session.

        status, _, _ = request(
            "/auth/logout",
            token=member_token,
            payload={},
        )

        check("Member logout", status, 200)

        status, _, _ = request(
            "/auth/member/me",
            token=member_token,
        )

        check("Logged-out access token rejected", status, 401)

        member_token = None

    finally:
        for token in (member_token, admin_token):
            if token:
                request(
                    "/auth/logout",
                    token=token,
                    payload={},
                )

    print("\nSTEP 38C LIVE SECURITY TESTS PASSED")


if __name__ == "__main__":
    main()
