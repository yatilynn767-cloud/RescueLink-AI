# RescueLink-AI — Administration API

Version 0.1.0 | Phase 7.2 | 19 December 2026

This guide covers Developer A's current backend. It is based on the exported OpenAPI 3.1.0 specification and the Phase 6 and 7.1 implementation files. Device security, offline credentials, SOS gateway and incident APIs are outside this guide.

## Getting started

Local base URL: `http://127.0.0.1:8000`. API prefix: `/api/v1` (except `/`). Start the server from `backend` with `& ".\.venv\Scripts\python.exe" -m uvicorn app.main:app --reload`. Swagger UI: `/docs`; raw schema: `/openapi.json` in development. Use HTTPS in deployed environments. Send JSON bodies with `Content-Type: application/json`.

Login using the correct admin or member endpoint. Send `Authorization: Bearer <access_token>` for protected endpoints. Keep tokens and passwords private. `expires_in` is in seconds. Refresh returns a new access and refresh token; replace both, serialize refresh requests, and do not reuse old refresh tokens (replay can revoke the session). Logout revokes the session. Admin and member tokens are not interchangeable for role-specific endpoints.

## Access and workflow rules

Super admins can access all application and team scopes. Regional admins must cover every requested township of an application or every team coverage township, including inactive coverage. An empty scope does not grant access. Member lists require access to the parent team. Audit logs are super-admin only. The township list requires an admin token; it is not a scoped team list.

Application submission, application decisions and member creation are enabled only in development/testing; production returns 503 until policies are agreed. Application evidence is not supported yet. Use existing township IDs; duplicate or unknown IDs are rejected. Approval requires nonempty approved coverage that is a subset of requested coverage; rejection requires empty approved coverage. Only pending applications can be decided. Approval creates a team. Decision requests require a UUID `Idempotency-Key`; reuse the same key and identical body for retries, not for new operations. Changed requests or expired keys can return 409. Member creation requires an active team with active coverage, unique email, nonblank display name and password length 12–1024. Member provisioning is not idempotent yet.

## Pagination and search

Application, team and member lists accept optional `limit` (1–100) and `offset` (0–2147483647, default 0). Without limit, all remaining matching records are returned for backward compatibility; clients should always send a limit. `total` counts authorized matching records before pagination. Search is case-insensitive literal substring matching: organization name for applications/teams, display name or email for members. Township filter matches requested coverage for applications and active coverage for teams. Applications sort by submission time descending then ID; teams by organization name then ID; members by display name then ID. Offset pagination is not a stable snapshot under concurrent changes. Audit logs use limit 50 by default (max 100) and offset 0, with exact filters.

Example: `GET /api/v1/admin/team-applications?status=pending&search=Rescue&limit=10&offset=0`. Next page: offset 10. Empty result: `{"items": [], "total": 0}`.

## Errors

Application errors use `{"error":{"code":"FORBIDDEN","message":"..."}}`. Validation errors use `{"detail":[{"type":"validation_error","loc":[],"msg":"Invalid request data"}]}` in the Phase 6 handler. The exported schema still advertises optional `input` and `ctx` fields from FastAPI; the custom handler does not expose these. Do not depend on them. The raw schema also does not enumerate all runtime errors.

| HTTP status | Meaning |
|---|---|
| 400 | Invalid business request |
| 401 | Missing, invalid or expired authentication |
| 403 | Role, scope or team access denied |
| 404 | Resource not found |
| 409 | Duplicate, invalid transition or idempotency conflict |
| 422 | Invalid request format or parameters |
| 429 | Rate limit reached |
| 503 | Database or restricted workflow unavailable |

## Endpoint reference

The following tables reproduce the exported request and response schemas. Empty response schemas mean that OpenAPI does not specify the body structure, not that the body is empty.

### GET `/api/v1/health`

Health Check.

Authentication: No bearer token required.

- **200** — Successful Response: `any`.

### GET `/api/v1/health/db`

Database Health.

Authentication: No bearer token required.

- **200** — Successful Response: `any`.

### POST `/api/v1/auth/admin/login`

Admin Login.

Authentication: No bearer token required.

Request body: `LoginRequest` (required).

- **200** — Successful Response: `TokenResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### POST `/api/v1/auth/member/login`

Member Login.

Authentication: No bearer token required.

Request body: `LoginRequest` (required).

- **200** — Successful Response: `TokenResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### POST `/api/v1/auth/refresh`

Refresh.

Authentication: No bearer token required.

Request body: `RefreshRequest` (required).

- **200** — Successful Response: `TokenResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### POST `/api/v1/auth/logout`

Logout.

Authentication: Bearer token required.

- **200** — Successful Response: `LogoutResponse`.

### GET `/api/v1/auth/admin/me`

Admin Profile.

Authentication: Bearer token required.

- **200** — Successful Response: `any`.

### GET `/api/v1/auth/member/me`

Member Profile.

Authentication: Bearer token required.

- **200** — Successful Response: `any`.

### POST `/api/v1/team-applications`

Create Team Application.

Authentication: No bearer token required.

Request body: `TeamApplicationRequest` (required).

- **201** — Successful Response: `TeamApplicationResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### GET `/api/v1/admin/townships`

Admin Townships.

Authentication: Bearer token required.

- **200** — Successful Response: `TownshipListResponse`.

### GET `/api/v1/admin/team-applications`

Admin Applications.

Authentication: Bearer token required.

| Parameter | Location | Type | Required | Rules |
|---|---|---|---|---|
| `status` | query | string or null | No | enum: ["pending", "approved", "rejected"] |
| `search` | query | string or null | No | minLength: 1; maxLength: 200 |
| `limit` | query | integer or null | No | minimum: 1; maximum: 100 |
| `offset` | query | integer | No | minimum: 0; maximum: 2147483647; default: 0 |
| `township_id` | query | string or null | No | minLength: 1; maxLength: 200 |

- **200** — Successful Response: `ApplicationListResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### GET `/api/v1/admin/team-applications/{application_id}`

Admin Application Detail.

Authentication: Bearer token required.

| Parameter | Location | Type | Required | Rules |
|---|---|---|---|---|
| `application_id` | path | string (uuid) | Yes | — |

- **200** — Successful Response: `ApplicationDetailResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### POST `/api/v1/admin/team-applications/{application_id}/decision`

Admin Application Decision.

Authentication: Bearer token required.

| Parameter | Location | Type | Required | Rules |
|---|---|---|---|---|
| `application_id` | path | string (uuid) | Yes | — |
| `Idempotency-Key` | header | string (uuid) | Yes | — |

Request body: `ApplicationDecisionRequest` (required).

- **200** — Successful Response: `ApplicationDecisionResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### GET `/api/v1/admin/teams`

Admin Teams.

Authentication: Bearer token required.

| Parameter | Location | Type | Required | Rules |
|---|---|---|---|---|
| `access_status` | query | string or null | No | enum: ["active", "suspended", "revoked"] |
| `search` | query | string or null | No | minLength: 1; maxLength: 200 |
| `limit` | query | integer or null | No | minimum: 1; maximum: 100 |
| `offset` | query | integer | No | minimum: 0; maximum: 2147483647; default: 0 |
| `township_id` | query | string or null | No | minLength: 1; maxLength: 200 |

- **200** — Successful Response: `TeamListResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### GET `/api/v1/admin/teams/{team_id}`

Admin Team Detail.

Authentication: Bearer token required.

| Parameter | Location | Type | Required | Rules |
|---|---|---|---|---|
| `team_id` | path | string (uuid) | Yes | — |

- **200** — Successful Response: `TeamResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### GET `/api/v1/admin/teams/{team_id}/members`

Admin Team Members.

Authentication: Bearer token required.

| Parameter | Location | Type | Required | Rules |
|---|---|---|---|---|
| `team_id` | path | string (uuid) | Yes | — |
| `search` | query | string or null | No | minLength: 1; maxLength: 200 |
| `limit` | query | integer or null | No | minimum: 1; maximum: 100 |
| `offset` | query | integer | No | minimum: 0; maximum: 2147483647; default: 0 |
| `is_active` | query | boolean or null | No | — |

- **200** — Successful Response: `MemberListResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### POST `/api/v1/admin/teams/{team_id}/members`

Admin Create Member.

Authentication: Bearer token required.

| Parameter | Location | Type | Required | Rules |
|---|---|---|---|---|
| `team_id` | path | string (uuid) | Yes | — |

Request body: `MemberCreateRequest` (required).

- **201** — Successful Response: `MemberResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### GET `/api/v1/admin/audit-logs`

Admin Audit Logs.

Authentication: Bearer token required.

| Parameter | Location | Type | Required | Rules |
|---|---|---|---|---|
| `action` | query | string or null | No | maxLength: 100 |
| `actor_id` | query | string (uuid) or null | No | — |
| `target_type` | query | string or null | No | maxLength: 50 |
| `target_id` | query | string or null | No | maxLength: 200 |
| `limit` | query | integer | No | minimum: 1; maximum: 100; default: 50 |
| `offset` | query | integer | No | minimum: 0; default: 0 |

- **200** — Successful Response: `AuditLogListResponse`.
- **422** — Validation Error: `HTTPValidationError`.

### GET `/`

Root.

Authentication: No bearer token required.

- **200** — Successful Response: `any`.

## Data models

Required means required by the exported schema. Additional business rules are described above.

### ApplicationDecisionRequest

| Field | Type | Required | Rules |
|---|---|---|---|
| `decision` | string | Yes | enum: ["approved", "rejected"] |
| `approved_township_ids` | array of string | No | maxItems: 100 |
| `reason` | string | Yes | minLength: 1; maxLength: 2000 |

### ApplicationDecisionResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `application_id` | string (uuid) | Yes | — |
| `decision` | string | Yes | enum: ["approved", "rejected"] |
| `team_id` | string (uuid) or null | No | — |
| `reviewed_at_ms` | integer | Yes | — |

### ApplicationDetailResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `application_id` | string (uuid) | Yes | — |
| `organization_name` | string | Yes | — |
| `person_in_charge` | PersonInCharge | Yes | — |
| `requested_township_ids` | array of string | Yes | — |
| `status` | string | Yes | enum: ["pending", "approved", "rejected"] |
| `submitted_at` | string (date-time) | Yes | — |
| `updated_at` | string (date-time) | Yes | — |

### ApplicationListResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `items` | array of ApplicationDetailResponse | Yes | — |
| `total` | integer | Yes | — |

### AuditLogListResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `items` | array of AuditLogResponse | Yes | — |
| `total` | integer | Yes | — |
| `limit` | integer | Yes | — |
| `offset` | integer | Yes | — |

### AuditLogResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `audit_id` | string (uuid) | Yes | — |
| `actor_type` | string | Yes | — |
| `actor_id` | string (uuid) | Yes | — |
| `action` | string | Yes | — |
| `target_type` | string | Yes | — |
| `target_id` | string | Yes | — |
| `reason` | string or null | Yes | — |
| `metadata` | object | Yes | — |
| `created_at` | string (date-time) | Yes | — |

### HTTPValidationError

| Field | Type | Required | Rules |
|---|---|---|---|
| `detail` | array of ValidationError | No | — |

### LoginRequest

| Field | Type | Required | Rules |
|---|---|---|---|
| `email` | string (email) | Yes | — |
| `password` | string | Yes | minLength: 1; maxLength: 1024 |

### LogoutResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `status` | string | No | const: "logged_out"; default: "logged_out" |

### MemberCreateRequest

| Field | Type | Required | Rules |
|---|---|---|---|
| `email` | string (email) | Yes | — |
| `display_name` | string | Yes | minLength: 1; maxLength: 200 |
| `password` | string (password) | Yes | writeOnly: true |
| `role` | string | No | const: "member"; default: "member" |

### MemberListResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `items` | array of MemberResponse | Yes | — |
| `total` | integer | Yes | — |

### MemberResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `member_id` | string (uuid) | Yes | — |
| `team_id` | string (uuid) | Yes | — |
| `email` | string (email) | Yes | — |
| `display_name` | string | Yes | — |
| `role` | string | Yes | — |
| `is_active` | boolean | Yes | — |
| `created_at` | string (date-time) | Yes | — |
| `updated_at` | string (date-time) | Yes | — |

### PersonInCharge

| Field | Type | Required | Rules |
|---|---|---|---|
| `name` | string | Yes | minLength: 1; maxLength: 200 |
| `email` | string (email) | Yes | — |
| `phone` | string | Yes | minLength: 3; maxLength: 50 |

### RefreshRequest

| Field | Type | Required | Rules |
|---|---|---|---|
| `refresh_token` | string | Yes | minLength: 32; maxLength: 256 |

### TeamApplicationRequest

| Field | Type | Required | Rules |
|---|---|---|---|
| `organization_name` | string | Yes | minLength: 1; maxLength: 200 |
| `requested_township_ids` | array of string | Yes | minItems: 1; maxItems: 100 |
| `person_in_charge` | PersonInCharge | Yes | — |

### TeamApplicationResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `application_id` | string (uuid) | Yes | — |
| `status` | string | No | const: "pending"; default: "pending" |

### TeamListResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `items` | array of TeamResponse | Yes | — |
| `total` | integer | Yes | — |

### TeamResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `team_id` | string (uuid) | Yes | — |
| `application_id` | string (uuid) | Yes | — |
| `organization_name` | string | Yes | — |
| `access_status` | string | Yes | enum: ["active", "suspended", "revoked"] |
| `availability` | string | Yes | enum: ["available", "unavailable", "unknown"] |
| `availability_reported_at` | string (date-time) or null | Yes | — |
| `coverage_township_ids` | array of string | Yes | — |
| `resources` | array of any | Yes | — |
| `created_at` | string (date-time) | Yes | — |
| `updated_at` | string (date-time) | Yes | — |

### TokenResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `access_token` | string | Yes | — |
| `refresh_token` | string | Yes | — |
| `token_type` | string | No | const: "bearer"; default: "bearer" |
| `expires_in` | integer | Yes | — |

### TownshipListResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `items` | array of TownshipResponse | Yes | — |
| `total` | integer | Yes | — |

### TownshipResponse

| Field | Type | Required | Rules |
|---|---|---|---|
| `township_id` | string | Yes | — |
| `name` | string | Yes | — |
| `dataset_version` | string | Yes | — |
| `source` | string | Yes | — |

### ValidationError

| Field | Type | Required | Rules |
|---|---|---|---|
| `loc` | array of string or integer | Yes | — |
| `msg` | string | Yes | — |
| `type` | string | Yes | — |
| `input` | any | No | — |
| `ctx` | object | No | — |

## Example requests

All values below are placeholders or synthetic test data. Replace IDs with real development records.

```http
POST /api/v1/auth/admin/login
Content-Type: application/json

{"email":"admin@example.com","password":"<your-password>"}
```

```http
POST /api/v1/team-applications
Content-Type: application/json

{"organization_name":"Example Rescue","requested_township_ids":["<existing-township-id>"],"person_in_charge":{"name":"Example Contact","email":"contact@example.com","phone":"09000000000"}}
```

```http
POST /api/v1/admin/team-applications/<application-id>/decision
Authorization: Bearer <access_token>
Idempotency-Key: <new-uuid>
Content-Type: application/json

{"decision":"approved","approved_township_ids":["<existing-township-id>"],"reason":"Development test approval"}
```

```http
POST /api/v1/admin/teams/<team-id>/members
Authorization: Bearer <access_token>
Content-Type: application/json

{"email":"member@example.com","display_name":"Example Member","password":"<unique-password-at-least-12-characters>","role":"member"}
```

## Maintenance and limitations

Regenerate openapi.json after API changes and review this guide against the implementation. This guide covers administrative routes; see server-spec.md for SOS intake and broader integration contracts. Runtime response schemas for root, health and profile routes are unspecified in the export. Production evidence, provisioning policy, distributed rate limiting and device security integration remain pending. Do not treat this development guide as production approval.
