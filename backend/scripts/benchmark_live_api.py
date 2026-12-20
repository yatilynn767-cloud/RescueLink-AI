import json
import math
import os
import statistics
import time

from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


BASE_URL = os.environ.get("E2E_BASE_URL")

if BASE_URL != "http://127.0.0.1:8002/api/v1":
    raise RuntimeError("Unexpected benchmark endpoint")

REQUEST_COUNT = 50
WARMUP_COUNT = 5
TIMEOUT_SECONDS = 10


def request(path, token=None, payload=None):
    headers = {"Accept": "application/json"}

    if token:
        headers["Authorization"] = f"Bearer {token}"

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

    with urlopen(req, timeout=TIMEOUT_SECONDS) as response:
        return response.status, response.read()


def percentile(values, p):
    ordered = sorted(values)
    index = max(0, math.ceil(len(ordered) * p) - 1)
    return ordered[index]


def benchmark(name, path, token=None):
    for _ in range(WARMUP_COUNT):
        status, _ = request(path, token)

        if status != 200:
            raise RuntimeError(f"Warmup failed: {name}")

    timings = []
    errors = 0
    sizes = []

    started = time.perf_counter()

    for _ in range(REQUEST_COUNT):
        start = time.perf_counter()

        try:
            status, body = request(path, token)

            if status != 200:
                errors += 1
                continue

            elapsed = (
                time.perf_counter() - start
            ) * 1000

            timings.append(elapsed)
            sizes.append(len(body))

        except (HTTPError, URLError, TimeoutError):
            errors += 1

    duration = time.perf_counter() - started

    if not timings:
        raise RuntimeError(f"No successful requests: {name}")

    result = {
        "endpoint": name,
        "requests": REQUEST_COUNT,
        "successful": len(timings),
        "errors": errors,
        "error_rate_percent": round(
            errors / REQUEST_COUNT * 100, 2
        ),
        "min_ms": round(min(timings), 2),
        "mean_ms": round(statistics.mean(timings), 2),
        "median_ms": round(statistics.median(timings), 2),
        "p95_ms": round(percentile(timings, 0.95), 2),
        "p99_ms": round(percentile(timings, 0.99), 2),
        "max_ms": round(max(timings), 2),
        "requests_per_second": round(
            len(timings) / duration, 2
        ),
        "average_response_bytes": round(
            statistics.mean(sizes), 2
        ),
    }

    print(json.dumps(result, indent=2))

    return result


def main():
    status, body = request(
        "/auth/member/login",
        payload={
            "email": os.environ["E2E_MEMBER_EMAIL"],
            "password": os.environ["E2E_PASSWORD"],
        },
    )

    assert status == 200

    token = json.loads(body)["access_token"]

    results = []

    try:
        endpoints = [
            ("Member profile", "/auth/member/me", token),
            ("Trust bundle", "/offline/trust", None),
            ("Revocation snapshot", "/offline/revocations", None),
            ("Rescue directory", "/offline/team-directory", None),
        ]

        for name, path, auth in endpoints:
            results.append(benchmark(name, path, auth))

        total_requests = sum(
            item["requests"] for item in results
        )

        total_errors = sum(
            item["errors"] for item in results
        )

        print("\n===== BENCHMARK SUMMARY =====")
        print(f"Measured requests: {total_requests}")
        print(f"Total errors: {total_errors}")

        print(
            f"Overall error rate: "
            f"{total_errors / total_requests * 100:.2f}%"
        )

        if total_errors:
            raise RuntimeError("Benchmark requests failed")

        print("STEP 38A API BENCHMARK PASSED")

    finally:
        request(
            "/auth/logout",
            token=token,
            payload={},
        )


if __name__ == "__main__":
    main()
