# RescueLink-AI — Backend Integration Contract

Version: 0.1.0
Status: Proposed — Pending Developer and Team Leader Review
Baseline commit: 4183e0f

## 1. Purpose

This document defines the internal integration boundaries between Backend Developer A and Backend Developer B.

The backend is a single FastAPI application using a shared PostgreSQL database.

The existing credential-spec.md remains the authoritative external compatibility contract. This document must not override its credential formats, cryptographic algorithms, API requirements, or security policies.

All Python interfaces below are proposed until reviewed by both developers.

## 2. Developer Ownership

### Developer A — Foundation and Administration

- FastAPI application initialization
- Configuration and dependency management
- Database engine and session management
- SQLAlchemy declarative base
- Alembic migration coordination
- Admin and member authentication
- Role-based authorization
- Administrator township scopes
- Organization applications
- Organization approval and rejection
- Rescue team and member management
- Township coverage
- Shared audit logging
- Shared idempotency
- Shared API error handling
- Administration tests
- Backend integration

### Developer B — Device Security and Credentials

- Device identity validation
- Cryptographic utilities
- Enrollment challenges
- Signing and exchange proof verification
- Device enrollment and approval
- Credential issuance and renewal
- Issuer key management
- Trust bundle publication
- Revocation and team suspension
- Signed revocation snapshots
- Signed team directory
- Credential security tests
- Flutter-compatible test fixtures

### Joint Responsibilities

- Database schema compatibility
- Transaction boundaries
- Security policy review
- Dependency compatibility
- Integration testing
- API documentation
- Mobile compatibility
- Pull request review

## 3. Repository and Branches

Shared repository:

https://github.com/yatilynn767-cloud/RescueLink-AI

Original upstream repository:

https://github.com/SwanThuta/RescueLink-AI

Branches:

| Branch | Purpose |
|---|---|
| feature/backend-credentials | Shared integration |
| feature/backend-foundation | Developer A |
| feature/backend-device-security | Developer B |

Both developers must submit their work through pull requests targeting the shared integration branch.

Do not push directly to the original main branch.

## 4. Module Ownership

Developer A owns:

- backend/app/main.py
- backend/app/core/config.py
- backend/app/core/security.py
- backend/app/core/permissions.py
- backend/app/core/errors.py
- backend/app/db/base.py
- backend/app/db/session.py
- backend/app/api/dependencies.py
- backend/app/api/v1/router.py
- backend/app/api/v1/auth.py
- backend/app/api/v1/applications.py
- backend/app/api/v1/admin.py
- backend/app/api/v1/members.py
- backend/app/services/authorization.py
- backend/app/services/audit.py
- backend/app/services/idempotency.py
- backend/pyproject.toml
- backend/alembic.ini

Developer B owns:

- backend/app/crypto/encoding.py
- backend/app/crypto/identity.py
- backend/app/crypto/jws.py
- backend/app/crypto/enrollment_proof.py
- backend/app/crypto/key_provider.py
- backend/app/api/v1/enrollment.py
- backend/app/api/v1/credentials.py
- backend/app/api/v1/offline.py
- backend/app/api/v1/device_admin.py
- backend/app/services/enrollment.py
- backend/app/services/credentials.py
- backend/app/services/revocation.py
- backend/app/services/snapshots.py
- backend/app/tasks/publish_snapshots.py
- backend/tests/fixtures/

The device_admin.py module separates Developer B's administrative endpoints from Developer A's admin.py module.

Both developers use separate files inside models, schemas, repositories, services, and tests.

Shared files must be modified through coordination.

## 5. Database Foundation

Developer A provides the shared SQLAlchemy declarative base.

Proposed import:

`from app.db.base import Base`

All ORM models must inherit from this Base.

Developer A provides the database session dependency.

Proposed signature:

`get_db() -> Iterator[Session]`

Proposed import:

`from app.db.session import get_db`

The initial implementation will use synchronous SQLAlchemy sessions.

Each request receives its own session.

Sessions must be closed after use.

No developer may create an independent production database engine or declarative base.

## 6. Database Ownership

### Developer A

- admin_users
- admin_township_scopes
- townships
- team_applications
- application_townships
- rescue_teams
- team_verification_reviews
- team_coverage
- team_members
- auth_sessions
- audit_logs
- idempotency_records

### Developer B

- rescue_devices
- device_enrollment_challenges
- device_enrollments
- issuer_keys
- device_credentials
- revocations
- signed_snapshots

The exact columns and constraints must follow the reviewed database design.

Developer B must reference Developer A's existing team, member, and administrator records.

Do not create duplicate user or team tables.

## 7. Shared Data Types

Use the following proposed internal conventions:

| Data | Python type |
|---|---|
| Team ID | UUID |
| Member ID | UUID |
| Administrator ID | UUID |
| Credential ID | UUID |
| Enrollment ID | UUID |
| Challenge ID | UUID |
| Device ID | str |
| Township ID | str |
| Issuer key ID | str |
| Raw public key | bytes |
| UTC timestamp in milliseconds | int |
| Signed compact JWS | str |

UUID values must be serialized as strings at API boundaries.

Device IDs must follow the credential specification.

Township IDs are case-sensitive and must come from the approved dataset.

Do not invent production township identifiers.

## 8. Authentication Interfaces

Developer A provides:

`get_current_admin(...) -> AdminPrincipal`

`get_current_member(...) -> MemberPrincipal`

These are FastAPI dependencies that validate the supplied authentication token and current account state.

Proposed AdminPrincipal fields:

- admin_id: UUID
- role: str

Proposed MemberPrincipal fields:

- member_id: UUID
- team_id: UUID
- role: str

Principal objects are authenticated server-side identities.

Never construct authenticated principals directly from untrusted request body fields.

Inactive or revoked accounts must be rejected.

Developer B must not implement a separate authentication system.

## 9. Authorization Interfaces

Developer A provides the following proposed service functions.

`require_active_team(db: Session, team_id: UUID) -> None`

Rejects missing, suspended, or revoked teams.

`require_team_membership(db: Session, member_id: UUID, team_id: UUID) -> None`

Verifies current active membership.

`get_approved_township_ids(db: Session, team_id: UUID) -> tuple[str, ...]`

Returns the team's current approved coverage.

`require_admin_scope(db: Session, admin: AdminPrincipal, township_ids: Sequence[str]) -> None`

Verifies that the administrator is authorized for the requested coverage.

Until cross-region authorization is agreed, operations outside the administrator's confirmed scope must be rejected.

Authorization must be checked again within sensitive write transactions.

Do not rely exclusively on cached authentication claims.

## 10. Device Security Interfaces

Developer B provides:

`require_active_device(db: Session, team_id: UUID, device_id: str) -> None`

Verifies current device ownership and active status.

`require_eligible_credential(db: Session, credential_id: UUID, team_id: UUID, device_id: str, now_ms: int) -> None`

Verifies credential ownership, validity, current authorization, and relevant revocation state.

`revoke_target(db: Session, admin: AdminPrincipal, target_type: str, target_id: str, reason: str) -> RevocationResult`

Records an authorized revocation and coordinates signed snapshot publication.

`set_team_access(db: Session, admin: AdminPrincipal, team_id: UUID, action: str, reason: str) -> TeamAccessResult`

Coordinates team suspension or reinstatement, credential eligibility, audit records, and revocation snapshot publication.

Result types must contain the information required by credential-spec.md.

Permanent revocations must not be removed by reinstatement.

Member deactivation, team coverage changes, and other authorization changes affecting existing credentials must be coordinated with Developer B.

## 11. Cryptographic Interfaces

Developer B owns the following proposed pure utility functions:

`encode_base64url(data: bytes) -> str`

`decode_base64url(value: str, expected_length: int | None = None) -> bytes`

`calculate_device_id(signing_public_key: bytes, exchange_public_key: bytes) -> str`

`verify_signing_proof(public_key: bytes, transcript: bytes, signature: bytes) -> bool`

`verify_exchange_proof(server_private_key, device_public_key: bytes, nonce: bytes, transcript: bytes, proof: bytes) -> bool`

`sign_compact_jws(header: dict, payload: dict, signing_key) -> str`

`verify_compact_jws(token: str, trusted_key, expected_type: str) -> dict`

These utilities must implement the exact encoding, transcript, algorithm, and validation requirements of credential-spec.md.

Low-level signature verification alone does not establish credential authorization.

Credential verification must also enforce claims, issuer key purpose, validity, device identity, permissions, coverage, and revocation requirements.

Production signing keys must be obtained through a reviewed key-provider abstraction.

## 12. Shared Error Handling

Developer A provides a shared APIError exception and FastAPI exception handler.

Proposed constructor:

`APIError(code: str, message: str, status_code: int)`

Response format:

```json
{
  "error": {
    "code": "DEVICE_REVOKED",
    "message": "The device is revoked."
  }
}
```

| Error code | HTTP status |
|---|---|
| INVALID_REQUEST | 400 |
| UNAUTHENTICATED | 401 |
| FORBIDDEN | 403 |
| DEVICE_REVOKED | 403 |
| NOT_FOUND | 404 |
| IDEMPOTENCY_CONFLICT | 409 |
| INVALID_TRANSITION | 409 |
| CHALLENGE_EXPIRED | 410 |
| RATE_LIMITED | 429 |

Additional error codes require coordination.

Do not expose stack traces, passwords, tokens, private keys, or database connection details.

## 13. Shared Audit Logging

Developer A provides the proposed interface:

`record_audit(db: Session, *, actor_type: str, actor_id: UUID, action: str, target_type: str, target_id: str, reason: str | None = None, metadata: dict | None = None) -> None`

Audit records must participate in the relevant database transaction.

Required audited operations include:

- Organization approval and rejection
- Member authorization changes
- Device approval and rejection
- Credential issuance and renewal
- Credential revocation
- Device revocation
- Issuer key revocation
- Team suspension and reinstatement
- Signed snapshot publication

Audit metadata must exclude secret key material and unnecessary personal information.

## 14. Shared Idempotency

Developer A provides the common idempotency mechanism.

Mutating operations requiring idempotency must follow credential-spec.md.

The proposed idempotency identity consists of:

- Authenticated actor type
- Authenticated actor ID
- Operation identifier
- Idempotency-Key

The request fingerprint must include relevant request data and resource identifiers.

An identical authorized retry returns the stored result.

Reuse of the same key with a different request returns HTTP 409.

Concurrent duplicate requests must not create duplicate records.

Database uniqueness constraints and transaction coordination must enforce this behavior.

Persist the successful operation and its idempotency result atomically.

Enrollment challenge retries must additionally follow the specific proof and challenge rules in credential-spec.md.

## 15. Transaction Rules

The outer application service owns the transaction boundary.

Repository functions may query, add, update, and flush records.

Repository functions must not independently commit business transactions.

Sensitive operations must coordinate:

1. Current authentication and authorization.
2. Required database locks or concurrency controls.
3. State validation.
4. Business record updates.
5. Audit records.
6. Idempotency results.
7. Required credential or snapshot persistence.
8. Transaction commit.

Rollback on failure.

Credential issuance must not succeed before the exact issued JWS is persisted.

Revocation publication must not be reported as successful before the corresponding signed snapshot is persisted.

If asynchronous publication is introduced, durable job state and explicit pending/failure semantics must be reviewed first.

## 16. API Router Integration

All external API endpoints use /api/v1.

Developer A owns the root API router.

Developer B exports APIRouter objects from the assigned API modules.

Developer A registers these routers during integration.

Do not register duplicate paths.

Device approval and revocation endpoints belong to Developer B even when their URLs contain /admin.

All protected endpoints use Developer A's authentication and authorization dependencies.

Public signed offline endpoints must not expose private administrative data.

## 17. Database Migration Rules

Use one Alembic migration environment.

Developer A coordinates the shared migration history.

Developer B may prepare migrations for assigned tables after the shared foundation migration is available.

Before merging:

- Confirm foreign key dependencies.
- Confirm migration revision ordering.
- Resolve multiple heads through reviewed migration changes.
- Test upgrades against a clean development database.
- Verify existing data is preserved.
- Review downgrade behavior where supported.

Do not modify already-applied shared migrations without agreement.

Do not reset another developer's database.

## 18. Dependency Management

The proposed common stack includes:

- Python 3.13
- FastAPI
- Uvicorn
- SQLAlchemy
- Psycopg
- Alembic
- Pydantic
- Pydantic Settings
- Cryptography
- Argon2
- Pytest
- HTTPX

Developer A maintains the shared dependency configuration.

Exact versions must be selected and verified before integration.

Developer B must coordinate new dependency requirements with Developer A.

Each developer uses a separate local virtual environment and local database.

## 19. Secrets and Configuration

Use environment-based configuration.

Never commit:

- .env files
- Database passwords
- Authentication secrets
- Private signing keys
- Real organization evidence
- Virtual environments

Provide non-secret configuration examples in .env.example.

Use generated test-only keys for cryptographic fixtures.

The root authority private key must remain separate from the online API.

## 20. Parallel Development

Developer A initially implements:

- Shared application structure
- Configuration
- Database foundation
- Authentication dependencies
- Authorization interfaces
- Audit and error handling

Developer B initially implements:

- Base64URL utilities
- Device identity validation
- Enrollment proof verification
- Compact JWS utilities
- Independent cryptographic tests

Developer B may use isolated test doubles while shared services are unavailable.

Test doubles must never become production authorization bypasses.

Integrate database-dependent credential services after the shared database foundation is published.

## 21. Integration Acceptance Criteria

The combined backend must demonstrate:

1. Organization registration and approval.
2. Authorized member authentication.
3. Valid device enrollment challenge.
4. Successful verification of both key ownership proofs.
5. Administrative device approval.
6. Signed credential issuance and retrieval.
7. Correct credential renewal.
8. Rejection of unauthorized enrollment.
9. Rejection of expired or invalid proofs.
10. Idempotent handling of duplicate requests.
11. Device and credential revocation.
12. Team suspension and reinstatement.
13. Signed trust and revocation record retrieval.
14. Signed team directory retrieval.
15. Consistent authorization across both modules.
16. Persistence after backend restart.
17. Correct rollback after failed transactions.
18. Flutter-compatible cryptographic fixtures.
19. Passing automated tests.
20. No committed secrets.

## 22. Pending Decisions

The following remain subject to review:

- Final authentication token format and lifetime
- Member provisioning policy
- Administrator cross-region authorization
- Exact database constraints
- Device renewal approval policy
- Credential overlap policy
- Credential invalidation after membership or coverage changes
- Issuer private key storage
- Snapshot publication mechanism
- Township dataset and identifiers
- Dependency versions
- Production deployment configuration

Do not silently convert these proposals into approved production policies.

## 23. Current Status

The shared credential specification and proposed backend design are available.

The developer branches have been published.

Developer B's repository invitation is pending.

PostgreSQL is installed on Developer A's machine, but PostGIS extension activation remains unresolved.

The backend implementation has not yet started.

This document defines proposed integration interfaces only. It does not indicate that these interfaces have already been implemented or tested.