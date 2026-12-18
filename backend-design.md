# RescueLink AI — Backend Implementation Design

**Version:** 0.1.0

**Status:** Proposed — Pending Team Review

**Phase:** P1 — Backend Credentials and Rescue Team Authorization

**Branch:** `feature/backend-credentials`

**Base commit:** `28aed0d`

**Shared contract:** [credential-spec.md](credential-spec.md)

## 1. Purpose

This document defines the proposed backend implementation for rescue organization registration, administrator approval, device enrollment, credential issuance, renewal, revocation and offline trust synchronization.

The backend must support the shared credential contract without introducing a mandatory internet connection for citizen SOS creation.

The shared `credential-spec.md` remains the reference for mobile integration. This document supplements it with backend-specific implementation details.

Where this document introduces new database fields, internal services, authentication mechanisms or administrative policies, those details remain proposed until reviewed.

## 2. Scope

### 2.1 In Scope

- FastAPI backend foundation.
- PostgreSQL database and migrations.
- PostGIS integration for township data where required.
- Administrator authentication and authorization.
- Rescue organization applications.
- Organization approval and rejection.
- Rescue team member account management.
- Device enrollment and approval.
- Ed25519 and X25519 proof of possession.
- Compact JWS credential issuance.
- Credential renewal.
- Credential and device revocation.
- Team suspension and reinstatement.
- Signed issuer trust bundles.
- Signed revocation snapshots.
- Signed verified rescue team directories.
- API documentation.
- Audit logging.
- Backend security and integration testing.

### 2.2 Out of Scope

- Online SOS delivery.
- Gateway uploads.
- Central rescue map.
- Central incident management.
- Firebase Cloud Messaging.
- Administrator website frontend, unless separately assigned.
- Mobile application implementation.
- GPS-to-township matching implementation.
- Temporary local coordinator credential issuance.

## 3. Backend Architecture

```text
Administrator Website
         |
         | HTTPS / Authenticated API
         |
         v
+----------------------------------+
|          FastAPI Backend         |
|                                  |
| Authentication & Authorization   |
| Organization Approval Service    |
| Member Management Service        |
| Device Enrollment Service        |
| Credential Signing Service       |
| Revocation Service               |
| Trust & Directory Service        |
| Audit Service                    |
+----------------------------------+
         |                 |
         v                 v
 PostgreSQL/PostGIS    Protected
                      Key Storage
         ^
         |
   Backend Services

Flutter Mobile Application
         |
         | HTTPS / Signed Records
         v
FastAPI Credential & Trust APIs
```

The mobile application communicates directly with other phones through its existing offline relay system.

The backend is responsible for authorization records and signed trust information. It is not required for creating and locally saving a citizen SOS.

## 4. Proposed Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python |
| API framework | FastAPI |
| ASGI server | Uvicorn |
| Database | PostgreSQL |
| Geospatial extension | PostGIS |
| ORM | SQLAlchemy |
| Database driver | Psycopg |
| Database migrations | Alembic |
| Request validation | Pydantic |
| Configuration | Pydantic Settings |
| Cryptographic operations | Python cryptography |
| Credential format | Compact JWS |
| Credential signature | Ed25519 |
| Enrollment key exchange | X25519 |
| Enrollment key derivation | HKDF-SHA-256 |
| Enrollment exchange proof | HMAC-SHA-256 |
| Password hashing | Argon2id |
| API testing | Pytest and HTTPX |
| API documentation | OpenAPI and Swagger UI |
| Version control | Git and GitHub |
| Development IDE | Visual Studio Code |

Exact package versions must be selected after verifying the development environment and compatibility.

The selected JWS implementation must support the fully specified JOSE algorithm identifier `Ed25519` required by the shared contract.

## 5. Proposed Project Structure

```text
RescueLink-AI/
|
|-- mobile/
|
|-- backend/
|   |-- app/
|   |   |-- __init__.py
|   |   |-- main.py
|   |   |
|   |   |-- api/
|   |   |   |-- dependencies.py
|   |   |   |-- v1/
|   |   |       |-- router.py
|   |   |       |-- auth.py
|   |   |       |-- applications.py
|   |   |       |-- admin.py
|   |   |       |-- members.py
|   |   |       |-- enrollment.py
|   |   |       |-- credentials.py
|   |   |       |-- offline.py
|   |   |
|   |   |-- core/
|   |   |   |-- config.py
|   |   |   |-- security.py
|   |   |   |-- permissions.py
|   |   |   |-- errors.py
|   |   |
|   |   |-- db/
|   |   |   |-- base.py
|   |   |   |-- session.py
|   |   |
|   |   |-- models/
|   |   |-- schemas/
|   |   |-- repositories/
|   |   |-- services/
|   |   |-- crypto/
|   |   |   |-- identity.py
|   |   |   |-- encoding.py
|   |   |   |-- jws.py
|   |   |   |-- enrollment_proof.py
|   |   |   |-- key_provider.py
|   |   |
|   |   |-- tasks/
|   |       |-- publish_snapshots.py
|   |
|   |-- alembic/
|   |-- tests/
|   |   |-- unit/
|   |   |-- integration/
|   |   |-- fixtures/
|   |
|   |-- scripts/
|   |-- alembic.ini
|   |-- pyproject.toml
|   |-- .env.example
|   |-- README.md
|
|-- credential-spec.md
|-- backend-design.md
|-- design.md
|-- spec.md
|-- readme.md
|-- todo.md
|-- agent.md
|-- .gitignore
```

The structure is proposed and may be refined during implementation.

Do not move or modify the existing mobile application without coordination.

## 6. Database Design

### 6.1 General Conventions

- Use PostgreSQL UUID columns for server-generated identifiers.
- Use timezone-aware PostgreSQL timestamps for database records.
- Convert contract timestamps to integer UTC milliseconds at the API boundary.
- Use foreign keys and database constraints.
- Use transactions for security-sensitive state changes.
- Preserve historical approval and credential records.
- Do not store plaintext passwords.
- Do not store issuer private keys in ordinary database tables.
- Use the existing 64-character lowercase hexadecimal device fingerprint.
- Treat township identifiers as case-sensitive strings.
- Use Alembic for version-controlled migrations.

The following schema is preliminary. Exact SQL types, indexes, retention periods and constraints must be reviewed before migration implementation.

### 6.2 `admin_users`

Purpose: Store administrator accounts.

| Column | Proposed type | Constraint |
|---|---|---|
| admin_id | UUID | Primary key |
| email | VARCHAR | Unique, not null |
| password_hash | TEXT | Not null |
| display_name | VARCHAR | Not null |
| role | VARCHAR | Valid admin role |
| is_active | BOOLEAN | Not null |
| created_at | TIMESTAMPTZ | Not null |
| updated_at | TIMESTAMPTZ | Not null |

Proposed roles:

- `super_admin`
- `regional_admin`

The role model requires project leader approval.

### 6.3 `townships`

Purpose: Store authoritative township identifiers and boundary information.

| Column | Proposed type | Constraint |
|---|---|---|
| township_id | TEXT | Primary key |
| name | TEXT | Not null |
| boundary | PostGIS geometry | Validated dataset |
| dataset_version | TEXT | Not null |
| source | TEXT | Not null |
| updated_at | TIMESTAMPTZ | Not null |

The geometry type, coordinate reference system and historical boundary storage must follow the township team's dataset contract.

Do not invent township IDs.

### 6.4 `admin_township_scopes`

Purpose: Restrict regional administrators to authorized townships.

| Column | Proposed type | Constraint |
|---|---|---|
| admin_id | UUID | FK to admin_users |
| township_id | TEXT | FK to townships |
| granted_at | TIMESTAMPTZ | Not null |
| granted_by | UUID | FK to admin_users |

Composite primary key: `admin_id`, `township_id`.

### 6.5 `team_applications`

Purpose: Store submitted rescue organization applications independently of approved organizations.

| Column | Proposed type | Constraint |
|---|---|---|
| application_id | UUID | Primary key |
| organization_name | TEXT | Not null |
| contact_person | TEXT | Not null |
| contact_email | TEXT | Validated |
| contact_phone | TEXT | Validated |
| status | VARCHAR | Valid application state |
| submitted_at | TIMESTAMPTZ | Not null |
| updated_at | TIMESTAMPTZ | Not null |

Proposed application states:

- `pending`
- `approved`
- `rejected`

A request-for-information workflow may be added if approved by the project leader.

Supporting evidence must be stored privately with appropriate access controls. The evidence upload format and retention policy require separate approval.

### 6.6 `application_townships`

Purpose: Store requested township coverage.

| Column | Proposed type | Constraint |
|---|---|---|
| application_id | UUID | FK to team_applications |
| township_id | TEXT | FK to townships |

Composite primary key: `application_id`, `township_id`.

### 6.7 `rescue_teams`

Purpose: Store approved rescue organizations.

| Column | Proposed type | Constraint |
|---|---|---|
| team_id | UUID | Primary key |
| application_id | UUID | Unique FK to team_applications |
| organization_name | TEXT | Not null |
| access_status | VARCHAR | Valid team state |
| availability | VARCHAR | Valid availability state |
| availability_reported_at | TIMESTAMPTZ | Nullable |
| resources | JSONB | Validated array |
| created_at | TIMESTAMPTZ | Not null |
| updated_at | TIMESTAMPTZ | Not null |

Proposed access states:

- `active`
- `suspended`
- `revoked`

Availability states follow the shared contract:

- `available`
- `unavailable`
- `unknown`

Availability must not replace authorization checks.

### 6.8 `team_verification_reviews`

Purpose: Preserve administrator decisions.

| Column | Proposed type | Constraint |
|---|---|---|
| review_id | UUID | Primary key |
| application_id | UUID | FK to team_applications |
| admin_id | UUID | FK to admin_users |
| decision | VARCHAR | Valid decision |
| reason | TEXT | Not null |
| reviewed_at | TIMESTAMPTZ | Not null |

Approved coverage must be recorded as part of the review history.

### 6.9 `team_coverage`

Purpose: Store approved organization coverage.

| Column | Proposed type | Constraint |
|---|---|---|
| team_id | UUID | FK to rescue_teams |
| township_id | TEXT | FK to townships |
| approved_by | UUID | FK to admin_users |
| approved_at | TIMESTAMPTZ | Not null |
| is_active | BOOLEAN | Not null |

Composite primary key: `team_id`, `township_id`.

### 6.10 `team_members`

Purpose: Store authorized rescue team member accounts.

| Column | Proposed type | Constraint |
|---|---|---|
| member_id | UUID | Primary key |
| team_id | UUID | FK to rescue_teams |
| email | TEXT | Unique under proposed account model |
| password_hash | TEXT | Not null |
| display_name | TEXT | Not null |
| role | VARCHAR | Valid member role |
| is_active | BOOLEAN | Not null |
| created_at | TIMESTAMPTZ | Not null |
| updated_at | TIMESTAMPTZ | Not null |

The initial model assumes one organization per member account.

Multiple-organization membership and account invitation procedures require team approval.

### 6.11 `auth_sessions`

Purpose: Support authenticated administrator and member sessions.

Proposed fields:

- `session_id`
- `admin_id`, nullable foreign key
- `member_id`, nullable foreign key
- `refresh_token_hash`
- `created_at`
- `expires_at`
- `revoked_at`

Exactly one account reference must be present.

Never store plaintext refresh tokens.

### 6.12 `rescue_devices`

Purpose: Store approved rescue device identities.

| Column | Proposed type | Constraint |
|---|---|---|
| device_id | VARCHAR(64) | Primary key |
| team_id | UUID | FK to rescue_teams |
| member_id | UUID | FK to team_members |
| signing_public_key | BYTEA | Exactly 32 bytes |
| exchange_public_key | BYTEA | Exactly 32 bytes |
| device_status | VARCHAR | Valid device state |
| enrolled_at | TIMESTAMPTZ | Not null |
| updated_at | TIMESTAMPTZ | Not null |

Proposed device states:

- `active`
- `revoked`

A permanently revoked fingerprint must not be silently enrolled again.

### 6.13 `device_enrollment_challenges`

Purpose: Store short-lived enrollment and renewal challenges.

Proposed fields:

- `challenge_id` — UUID primary key.
- `member_id` — foreign key.
- `team_id` — foreign key.
- `device_id` — expected fingerprint.
- `signing_public_key` — 32 bytes.
- `exchange_public_key` — 32 bytes.
- `nonce` — 32 random bytes.
- `server_x25519_public_key` — 32 bytes.
- `ephemeral_key_reference` — protected key reference.
- `purpose` — `enroll` or `renew`.
- `created_at`.
- `expires_at`.
- `consumed_at`.

The ephemeral private key must be protected and discarded after successful completion or expiry.

A consumed challenge must not authorize another enrollment.

Persist sufficient request identity and result information to support the safe retry behavior required by the shared contract.

### 6.14 `device_enrollments`

Purpose: Store verified device enrollment requests awaiting approval.

Proposed fields:

- `enrollment_id` — UUID primary key.
- `challenge_id` — unique foreign key.
- `team_id` — foreign key.
- `member_id` — foreign key.
- `device_id`.
- `signing_public_key`.
- `exchange_public_key`.
- `purpose`.
- `status`.
- `requested_at`.
- `decided_at`.
- `decided_by` — administrator foreign key.
- `decision_reason`.

Enrollment states:

- `pending`
- `approved`
- `rejected`

Renewal approval rules must be confirmed with the project leader.

### 6.15 `issuer_keys`

Purpose: Store public issuer metadata and protected signing-key references.

Proposed fields:

- `kid` — primary key.
- `purpose` — `credential`, `revocation` or `directory`.
- `public_key` — raw 32-byte Ed25519 key.
- `private_key_reference` — protected storage reference.
- `key_status`.
- `not_before`.
- `expires_at`.
- `created_at`.
- `retired_at`.

The root private key must remain separate from the running API.

Do not store raw private signing keys in this table.

### 6.16 `device_credentials`

Purpose: Preserve each issued credential.

| Column | Proposed type | Constraint |
|---|---|---|
| credential_id | UUID | Primary key |
| device_id | VARCHAR(64) | FK to rescue_devices |
| enrollment_id | UUID | FK to device_enrollments |
| issuer_kid | TEXT | FK to issuer_keys |
| credential_jws | TEXT | Exact issued compact token |
| claims | JSONB | Validated claims |
| issued_at | TIMESTAMPTZ | Not null |
| not_before | TIMESTAMPTZ | Not null |
| expires_at | TIMESTAMPTZ | Not null |

Persist the exact issued compact JWS rather than regenerating it for repeated download requests.

Renewal creates a new credential ID.

Previous credentials remain available for audit and verification history.

### 6.17 `revocations`

Purpose: Record permanent revocation decisions.

Proposed fields:

- `revocation_id` — UUID primary key.
- `target_type` — `credential`, `device`, `issuer_key` or `team`.
- `credential_id` — nullable foreign key.
- `device_id` — nullable foreign key.
- `issuer_kid` — nullable foreign key.
- `team_id` — nullable foreign key.
- `admin_id` — foreign key.
- `reason`.
- `effective_at`.

Enforce that exactly one target reference matches the target type.

Permanent revocation records must not be deleted to reinstate an account or organization.

Team suspension and reinstatement are separate access-state operations.

### 6.18 `signed_snapshots`

Purpose: Store published trust, revocation and directory snapshots.

Proposed fields:

- `snapshot_type`.
- `version`.
- `signed_jws`.
- `content_hash`.
- `signing_kid`.
- `issued_at`.
- `expires_at`.
- `published_at`.

Composite primary key: `snapshot_type`, `version`.

Requirements:

- Versions increase monotonically for each snapshot type.
- Published snapshot content is immutable.
- Store the exact signed compact JWS.
- Do not regenerate different content under an existing version.
- Publish a new version when required by the shared contract.
- Retain sufficient historical records for auditing and recovery.

### 6.19 `idempotency_records`

Purpose: Prevent duplicate effects caused by request retries.

Proposed fields:

- `record_id`.
- `actor_type`.
- `actor_id`.
- `operation`.
- `idempotency_key`.
- `request_hash`.
- `response_status`.
- `response_body`.
- `created_at`.
- `expires_at`.

Enforce uniqueness across actor, operation and idempotency key.

The same key with a different request body must return a conflict.

Sensitive response information must be protected.

### 6.20 `audit_logs`

Purpose: Record security-sensitive operations.

Proposed fields:

- `audit_id`.
- `actor_type`.
- `actor_id`.
- `action`.
- `target_type`.
- `target_id`.
- `reason`.
- `metadata`.
- `created_at`.

Audit records must not contain passwords, private keys, bearer tokens or unnecessary private information.

Audit history must be protected against unauthorized modification.

## 7. Database Relationships

```text
admin_users
    |--< admin_township_scopes >-- townships
    |--< team_verification_reviews
    |--< revocations

team_applications
    |--< application_townships >-- townships
    |--< team_verification_reviews
    |--- rescue_teams

rescue_teams
    |--< team_coverage >-- townships
    |--< team_members
    |--< rescue_devices

team_members
    |--< device_enrollment_challenges
    |--< device_enrollments
    |--< rescue_devices

device_enrollment_challenges
    |--- device_enrollments

rescue_devices
    |--< device_credentials

issuer_keys
    |--< device_credentials
```

`|--<` represents a one-to-many relationship.

Database constraints and service-level authorization must ensure that member, device, enrollment and credential records belong to the correct organization.

## 8. Administrator Authentication and Authorization

### 8.1 Authentication

Proposed authentication design:

- Email and password login.
- Argon2id password hashing.
- Short-lived bearer access tokens.
- Rotating refresh tokens.
- Server-side session revocation.
- Rate limiting for authentication attempts.
- Generic login failure responses.

The final access token format, token lifetimes and session policies require review.

The credential-signing keys must not be reused for authentication tokens.

### 8.2 Administrator Roles

| Operation | Super Admin | Regional Admin |
|---|---|---|
| Create administrators | Allowed | Denied |
| Assign administrator scope | Allowed | Denied |
| Review applications | System-wide | Assigned scope |
| Approve coverage | System-wide | Assigned scope |
| Approve devices | System-wide | Authorized scope |
| Revoke device credentials | System-wide | Authorized scope |
| Suspend rescue teams | Proposed allowed | Policy pending |
| Revoke issuer keys | Restricted privileged operation | Denied |
| View audit records | Authorized records | Assigned scope |

This matrix is proposed.

Cross-region applications and teams covering multiple administrative scopes require an agreed authorization policy.

### 8.3 Initial Administrator

Create the first Super Admin through a protected backend setup command.

Do not provide an unrestricted public administrator registration endpoint.

## 9. Rescue Organization Registration

The applicant submits:

- Organization name.
- Requested township IDs.
- Person-in-charge information.
- Supporting evidence as required by the approved policy.

The backend must:

1. Validate the request.
2. Validate requested township IDs.
3. Apply submission rate limits.
4. Store the application and requested coverage.
5. Set the initial state to `pending`.
6. Return the application ID and status.

An application must not automatically create an approved rescue organization.

Duplicate application handling and applicant identity verification require an agreed policy.

## 10. Organization Approval and Rejection

### 10.1 Approval

Within a database transaction:

1. Authenticate the administrator.
2. Verify the administrator's scope.
3. Lock and retrieve the pending application.
4. Validate approved township coverage.
5. Record the approval decision.
6. Create the approved rescue organization.
7. Create approved coverage records.
8. Update the application state.
9. Record the audit event.
10. Persist the idempotent result.

An approved organization does not automatically authorize every member or device.

### 10.2 Rejection

Within a database transaction:

1. Authenticate the administrator.
2. Verify the administrator's scope.
3. Validate the application state.
4. Record the rejection reason.
5. Update the application state.
6. Record the audit event.
7. Persist the result.

Rejected applications cannot issue device credentials.

## 11. Member Account Management

Only authorized members of approved rescue organizations may request device enrollment.

The proposed member management service supports:

- Member invitation or account creation.
- Password setup.
- Member authentication.
- Account activation.
- Account disabling.
- Organization membership validation.
- Session revocation.

The account creation and invitation process requires team approval.

Disabling a member must prevent unauthorized future enrollment and renewal. The treatment of existing devices must follow the approved revocation policy.

## 12. Device Enrollment

Implement the enrollment proof exactly as specified in Section 4 of `credential-spec.md`.

### 12.1 Challenge Creation

The backend must:

- Authenticate the member.
- Check team membership and current team authorization.
- Decode both public keys.
- Validate key lengths and formats.
- Recalculate the device fingerprint.
- Validate the enrollment purpose.
- Generate a unique challenge ID.
- Generate a random 32-byte nonce.
- Generate an ephemeral X25519 key pair.
- Bind the challenge to the authenticated requester and device.
- Set the proposed five-minute expiry.

### 12.2 Enrollment Transcript

Construct the exact ASCII transcript with LF separators and no trailing LF.

```text
rescuelink:device-enrollment:v1
<challenge_id>
<team_id>
<device_id>
<nonce>
<server_x25519_public_key>
```

### 12.3 Signing Proof

Verify the Ed25519 signature over the exact transcript bytes using the device signing public key.

### 12.4 Exchange Proof

- Calculate the X25519 shared secret.
- Reject invalid or all-zero shared secrets.
- Derive 32 bytes using HKDF-SHA-256.
- Use the decoded nonce as salt.
- Use ASCII `rescuelink:enrollment-exchange:v1` as HKDF info.
- Calculate HMAC-SHA-256 over the same transcript.
- Compare the received proof in constant time.

### 12.5 Completion

- Reject expired, modified or unauthorized challenges.
- Prevent concurrent duplicate challenge consumption.
- Persist the verified enrollment request.
- Return its pending or approved state.
- Return the persisted result for an authorized identical retry.
- Discard ephemeral private key material.

### 12.6 Device Approval

Before credential issuance, verify:

- Organization authorization.
- Member authorization.
- Successful enrollment proof.
- Administrator scope.
- Device eligibility.
- Approved township coverage.
- Current issuer key eligibility.

Persist device approval and credential issuance atomically.

## 13. Credential Signing

### 13.1 Compact JWS Format

Use the shared contract's Compact JWS format.

```text
BASE64URL(protected_header).
BASE64URL(payload).
BASE64URL(signature)
```

The actual token contains no line breaks.

The signing input is:

```text
BASE64URL(protected_header) + "." + BASE64URL(payload)
```

Sign the exact ASCII signing input using Ed25519.

### 13.2 Protected Header

```json
{
  "alg": "Ed25519",
  "kid": "credential-2027-01",
  "typ": "rescuelink-rescue-credential+jws"
}
```

The key identifier above is illustrative.

### 13.3 Credential Claims

The backend must use the exact claim names defined by the shared contract:

- `schema_version`
- `issuer`
- `credential_id`
- `team_id`
- `organization_name`
- `device_id`
- `device_public_keys`
- `coverage_township_ids`
- `permissions`
- `issued_at_ms`
- `not_before_ms`
- `expires_at_ms`

The issuer value is `rescuelink-authority`.

The public key object uses `s` and `x`.

### 13.4 Permissions

Use the shared permission identifiers:

- `sos:receive`
- `sos:acknowledge`
- `sos:on_the_way`
- `sos:rescued`

Derive claims and permissions from authoritative backend records.

Do not accept arbitrary organization names, coverage or permissions from enrollment requests.

### 13.5 Device Fingerprint

```text
SHA-256(raw_ed25519_public_key || raw_x25519_public_key)
```

Encode the result as 64 lowercase hexadecimal characters.

This must match the existing Flutter identity implementation.

### 13.6 Issuance Rules

- Use a unique credential UUID.
- Use unpadded base64url encoding.
- Use a valid operational credential-signing key.
- Apply the agreed credential lifetime.
- Do not issue beyond applicable issuer key validity.
- Persist the exact compact token.
- Prevent duplicate issuance caused by retries.
- Reject issuance for suspended or revoked organizations and devices.

## 14. Issuer Trust and Key Management

### 14.1 Key Hierarchy

```text
Offline Root Signing Key
         |
         v
Root-Signed Trust Bundle
         |
         |-- Credential Signing Public Key
         |-- Revocation Signing Public Key
         |-- Directory Signing Public Key
```

The mobile application receives the trusted root public key through an approved distribution mechanism.

The root private key must remain separate from the running API.

### 14.2 Operational Keys

Use separate operational keys for:

- Credential issuance.
- Revocation snapshot signing.
- Directory snapshot signing.

Production private keys must use protected secret storage.

Development and testing must use separate test keys.

### 14.3 Trust Bundle

Use the shared token type:

```text
rescuelink-trust+jws
```

The bundle must contain the exact fields required by the shared contract.

The backend publishes the exact root-signed bundle and its version.

The API must not generate or replace the trusted root automatically.

### 14.4 Rotation

- Introduce new operational keys through a newer root-signed bundle.
- Maintain approved overlap for existing credentials.
- Stop using retired keys for new signatures.
- Publish compromised key revocations.
- Preserve required historical public keys.
- Prevent unauthorized trust bundle replacement.

Root replacement requires a separately reviewed process.

## 15. Credential Renewal and Revocation

### 15.1 Renewal

Renewal uses the shared enrollment challenge flow with `purpose: renew`.

The backend must:

- Recheck organization and member authorization.
- Verify fresh proof of possession.
- Confirm device eligibility.
- Recheck approved coverage.
- Generate a new credential ID.
- Preserve the existing device ID when keys are unchanged.
- Persist the exact new credential.

The policy for overlapping old and renewed credentials requires team agreement.

### 15.2 Revocation Targets

Support the shared revocation target types:

- Credential.
- Device.
- Issuer key.
- Team.

Device revocation blocks all credentials associated with the revoked fingerprint.

### 15.3 Team Suspension

- Block protected online operations.
- Block new credential issuance and renewal.
- Revoke outstanding team credentials.
- Publish the suspended team in the revocation snapshot.
- Record the administrator, reason and effective time.

### 15.4 Team Reinstatement

- Require an authorized administrator.
- Preserve historical revocation records.
- Remove the suspension through a newer signed snapshot.
- Require fresh credentials for eligible devices.

Permanent revocations must remain effective.

## 16. Signed Offline Records

### 16.1 Trust Bundle

API response:

```json
{
  "trust_bundle_jws": "<compact JWS>"
}
```

### 16.2 Revocation Snapshot

Token type:

```text
rescuelink-revocations+jws
```

Required claims follow the shared specification:

- `schema_version`
- `issuer`
- `version`
- `issued_at_ms`
- `expires_at_ms`
- `revoked_credentials`
- `revoked_devices`
- `revoked_issuer_kids`
- `revoked_teams`
- `suspended_teams`

API response:

```json
{
  "revocation_snapshot_jws": "<compact JWS>"
}
```

Publish a full snapshot rather than a delta for v1.

### 16.3 Verified Team Directory

Token type:

```text
rescuelink-team-directory+jws
```

The directory contains:

- Schema version.
- Issuer.
- Monotonic directory version.
- Issue and expiration timestamps.
- Boundary dataset version.
- Approved teams.
- Organization names.
- Approved township coverage.
- Optional resources.
- Availability and reporting timestamp.
- Active devices and their signed credentials.

API response:

```json
{
  "directory_jws": "<compact JWS>"
}
```

Do not expose private contact information or submitted identity evidence.

### 16.4 Snapshot Publication

The publication service must:

- Generate consistent snapshots from authoritative records.
- Allocate versions safely under concurrent requests.
- Sign using the correct key purpose.
- Persist exact signed content.
- Publish new revocation snapshots immediately following relevant access changes.
- Publish required periodic refreshes.
- Support ETag and If-None-Match.
- Prevent stale or conflicting snapshot versions.

The proposed implementation uses durable publication jobs or equivalent transactional coordination so a committed revocation cannot be silently lost after a publication failure.

The API must not report successful snapshot publication until the required signed snapshot has been persisted.

### 16.5 Proposed Timing Policy

| Parameter | Proposed value |
|---|---|
| Credential lifetime | Maximum 7 days |
| Enrollment challenge | 5 minutes |
| Refresh target | Every 24 hours |
| Revocation snapshot validity | Maximum 7 days |
| Trust bundle validity | Maximum 90 days |
| Availability freshness | 24 hours |
| Clock tolerance | Up to 5 minutes without extending expiry |

These values follow the shared specification and remain pending team approval.

## 17. API Contract

All routes are relative to `/api/v1`.

### 17.1 Shared Integration Endpoints

| Method | Endpoint |
|---|---|
| POST | `/team-applications` |
| POST | `/admin/team-applications/{application_id}/decision` |
| POST | `/team/device-enrollments/challenges` |
| POST | `/team/device-enrollments/{challenge_id}/complete` |
| POST | `/admin/device-enrollments/{enrollment_id}/decision` |
| GET | `/team/device-enrollments/{enrollment_id}` |
| GET | `/team/devices/{device_id}/credential` |
| POST | `/admin/revocations` |
| POST | `/admin/teams/{team_id}/access` |
| GET | `/offline/trust` |
| GET | `/offline/revocations` |
| GET | `/offline/team-directory` |

Preserve the request and response shapes defined by `credential-spec.md`.

### 17.2 Additional Proposed Backend Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/auth/login` | Account authentication |
| POST | `/auth/refresh` | Session refresh |
| POST | `/auth/logout` | Session termination |
| GET | `/admin/team-applications` | Application review queue |
| GET | `/admin/team-applications/{application_id}` | Application details |
| GET | `/admin/teams` | Authorized team list |
| GET | `/admin/teams/{team_id}` | Team details |
| GET | `/admin/device-enrollments` | Enrollment review queue |
| GET | `/admin/device-enrollments/{enrollment_id}` | Enrollment details |
| GET | `/admin/audit-logs` | Authorized audit records |
| GET | `/townships` | Versioned township reference data |

These additional routes are backend proposals, not approved shared API requirements.

Member invitation and account-management endpoints will be finalized after the account workflow is agreed.

### 17.3 Organization Decision Request

```json
{
  "decision": "approved",
  "approved_township_ids": [
    "TOWNSHIP_ID_PLACEHOLDER"
  ],
  "reason": "Organization and coverage verified."
}
```

Township IDs must come from the authoritative dataset.

### 17.4 Enrollment Completion Request

```json
{
  "signing_proof": "<64 signature bytes, base64url>",
  "exchange_proof": "<32 HMAC bytes, base64url>"
}
```

Pending response:

```json
{
  "enrollment_id": "68b3bacf-fe12-46c0-a296-26ccd2af2597",
  "status": "pending",
  "credential_jws": null
}
```

An approved enrollment returns `status: approved` and the issued compact credential.

### 17.5 Error Responses

```json
{
  "error": {
    "code": "DEVICE_REVOKED",
    "message": "Device approval has been revoked"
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

FastAPI validation and application errors should be mapped consistently to the agreed error contract.

Do not expose internal stack traces in production responses.

### 17.6 Idempotency

Mutating approval, issuance and revocation operations must support the shared `Idempotency-Key` UUID header.

Scope stored results to the authenticated actor and operation.

Return the original result for an identical authorized retry.

Return HTTP 409 when the same key is reused with a different request body.

## 18. Security Requirements

### Authentication and Authorization

- Use HTTPS in production.
- Hash passwords securely.
- Validate authentication on protected endpoints.
- Recheck current account and organization authorization.
- Enforce administrator scope on reads and writes.
- Apply authentication and enrollment rate limits.
- Prevent unauthorized resource access.

### Cryptographic Security

- Use maintained cryptographic libraries.
- Do not implement cryptographic primitives manually.
- Require exact JWS algorithm and token type.
- Reject unknown issuer keys.
- Reject duplicate JSON keys.
- Validate public key lengths and types.
- Prevent enrollment challenge replay.
- Use cryptographically secure random values.
- Separate operational signing keys by purpose.
- Keep private keys outside Git.
- Never upload mobile private keys.

### Database Security

- Use parameterized database operations.
- Use database constraints and transactions.
- Protect private application evidence.
- Restrict database privileges.
- Prevent concurrent duplicate approvals and issuance.
- Maintain tested backup and recovery procedures.

### Operational Security

- Separate development and production configuration.
- Protect environment secrets.
- Disable debug error responses in production.
- Sanitize application logs.
- Record security-sensitive administrative actions.
- Review dependencies for security issues.
- Monitor failed authentication and enrollment attempts.

## 19. Audit Logging

Record the following operations:

- Administrator login and account changes.
- Administrator scope changes.
- Organization approval and rejection.
- Member activation and disabling.
- Device enrollment decisions.
- Credential issuance and renewal.
- Credential, device, team and issuer-key revocation.
- Team suspension and reinstatement.
- Trust bundle publication.
- Revocation snapshot publication.
- Directory publication.
- Security-sensitive authorization failures.

Audit records must include the actor, action, affected identifier and timestamp.

Include a reason where required.

## 20. Testing Strategy

### 20.1 Unit Tests

- Base64url encoding and decoding.
- Device fingerprint calculation.
- Public key validation.
- Ed25519 signing and verification.
- Compact JWS parsing.
- Duplicate JSON key rejection.
- Enrollment transcript construction.
- X25519 shared secret validation.
- HKDF derivation.
- HMAC verification.
- Timestamp conversion.
- Credential expiry.
- Permission checks.
- Administrator scope validation.

### 20.2 Database Integration Tests

- Application creation.
- Application approval and rejection.
- Foreign key constraints.
- Unique identifiers.
- Invalid state transitions.
- Transaction rollback.
- Concurrent approval requests.
- Concurrent challenge consumption.
- Duplicate credential issuance prevention.
- Monotonic snapshot version allocation.
- Audit persistence.
- Idempotency record handling.

### 20.3 API Acceptance Tests

| ID | Scenario | Expected result |
|---|---|---|
| BE-01 | Valid application submission | Pending application created |
| BE-02 | Invalid township ID | Request rejected |
| BE-03 | Authorized administrator approval | Approved team created |
| BE-04 | Administrator outside assigned scope | Access denied |
| BE-05 | Application rejection | No approved team created |
| BE-06 | Duplicate approval retry | Original result returned |
| BE-07 | Unauthorized member enrollment | Access denied |
| BE-08 | Valid dual-key proof | Enrollment request accepted |
| BE-09 | Invalid Ed25519 proof | Enrollment rejected |
| BE-10 | Invalid X25519 proof | Enrollment rejected |
| BE-11 | Expired challenge | Request rejected |
| BE-12 | Unauthorized challenge replay | Request rejected |
| BE-13 | Identical authorized completion retry | Existing result returned |
| BE-14 | Device approval | Signed credential issued |
| BE-15 | Modified credential | Verification fails |
| BE-16 | Unknown issuer key | Verification fails |
| BE-17 | Incorrect JWS algorithm | Verification fails |
| BE-18 | Valid renewal | New credential ID issued |
| BE-19 | Suspended team renewal | Access denied |
| BE-20 | Revoke one rescue device | Other eligible devices remain authorized |
| BE-21 | Team suspension | Outstanding credentials revoked |
| BE-22 | Team reinstatement | Fresh credentials required |
| BE-23 | Signed trust bundle download | Exact published token returned |
| BE-24 | Signed revocation snapshot download | Latest published token returned |
| BE-25 | Signed directory download | Valid public directory returned |
| BE-26 | Unauthenticated public trust request | Public signed records available |
| BE-27 | Unauthorized private record request | Access denied |
| BE-28 | Idempotency key with different body | HTTP 409 |
| BE-29 | Snapshot publication failure | Failure recoverable without losing revocation |
| BE-30 | Backend restart | Persisted records remain available |

### 20.4 Cross-Language Integration Tests

Prepare shared Python and Flutter test fixtures containing:

- Public test root key.
- Signed test trust bundle.
- Operational issuer public keys.
- Exact Compact JWS credentials.
- Expected decoded claims.
- Valid enrollment transcript.
- Valid signing proof.
- Valid exchange proof.
- Invalid proof variants.
- Signed revocation snapshot.
- Signed directory snapshot.
- Burmese organization names.
- Expired and revoked credential examples.

Both implementations must verify the same test fixtures successfully.

Use test keys only.

### 20.5 Mobile Integration Acceptance

Coordinate with the mobile developer to verify:

- Offline SOS creation without an account.
- Credential verification without internet.
- Verification with an empty cached directory.
- Direct rescue-device authentication.
- Multi-hop credential and SOS relay.
- Revocation synchronization.
- Expired credential handling.
- Snapshot rollback rejection.
- Original SOS ID preservation.
- Authorized rescue status updates.
- Existing P0 offline functionality.

These tests require mobile implementation and physical-device testing.

No tests in this document have been executed yet.

## 21. Development Environment

Proposed development environment:

- Windows.
- Visual Studio Code.
- Git.
- Python virtual environment.
- Local PostgreSQL database.
- PostGIS extension where needed.
- FastAPI development server.
- Swagger UI.
- Pytest.

Verify installed software versions before installing dependencies.

The backend must have an independent Python environment and must not require Android Studio to run.

### Proposed Environment Variables

```dotenv
APP_ENV=development
APP_HOST=127.0.0.1
APP_PORT=8000
DATABASE_URL=
AUTH_KEY_REFERENCE=
CREDENTIAL_KEY_REFERENCE=
REVOCATION_KEY_REFERENCE=
DIRECTORY_KEY_REFERENCE=
TRUST_BUNDLE_PATH=
```

These variable names are proposed.

Do not place real passwords or private keys in `.env.example`.

The actual `.env` file must remain outside version control.

## 22. Deployment Requirements

Before production deployment:

- Configure HTTPS.
- Configure protected key storage.
- Configure database credentials and access restrictions.
- Apply reviewed database migrations.
- Establish backup and recovery procedures.
- Configure trusted root distribution.
- Configure operational key rotation.
- Configure durable snapshot publication.
- Configure monitoring and security logging.
- Disable development-only settings.
- Complete backend and mobile acceptance tests.

Hosting provider, domain name, production API base URL and deployment architecture remain pending.

## 23. Implementation Roadmap

### Phase A — Environment and Foundation

- Verify Python installation.
- Verify PostgreSQL installation.
- Verify PostGIS availability.
- Create backend folder structure.
- Create Python virtual environment.
- Select compatible dependency versions.
- Configure environment variables.
- Update `.gitignore` safely.
- Create FastAPI application.
- Implement health endpoint.
- Verify local server startup.

### Phase B — Database

- Configure SQLAlchemy and PostgreSQL connection.
- Configure Alembic.
- Implement reviewed database models.
- Add constraints and indexes.
- Create initial migrations.
- Verify database connectivity.
- Test migrations.

### Phase C — Authentication and Administration

- Implement password hashing.
- Implement authentication and session management.
- Implement administrator roles and scope checks.
- Implement protected initial administrator setup.
- Implement organization applications.
- Implement approval and rejection.
- Implement authorized member management.

### Phase D — Enrollment and Credentials

- Implement device fingerprint calculation.
- Implement enrollment challenge generation.
- Implement dual-key proof verification.
- Implement device approval.
- Implement Compact JWS signing.
- Implement credential retrieval.
- Implement renewal.
- Prepare shared cryptographic test fixtures.

### Phase E — Trust and Revocation

- Implement issuer key provider.
- Implement trust bundle publication.
- Implement credential and device revocation.
- Implement team suspension and reinstatement.
- Implement signed revocation snapshots.
- Implement signed team directories.
- Implement periodic publication and retry handling.

### Phase F — Testing and Integration

- Run unit tests.
- Run database integration tests.
- Run API acceptance tests.
- Verify Python and Flutter fixtures.
- Coordinate mobile integration.
- Test offline verification.
- Fix identified issues.
- Prepare implementation documentation.
- Submit a reviewed pull request.

## 24. Pending Decisions

### Project Leader

- [ ] Confirm P1 implementation authorization.
- [ ] Confirm administrator role model.
- [ ] Confirm regional administrator permissions.
- [ ] Confirm cross-region approval policy.
- [ ] Confirm member account creation workflow.
- [ ] Confirm organization evidence requirements.
- [ ] Confirm renewal approval policy.
- [ ] Confirm production hosting and deployment ownership.

### Backend and Mobile Developers

- [ ] Approve shared Compact JWS contract.
- [ ] Confirm API request and response schemas.
- [ ] Confirm API authentication and base URL.
- [ ] Confirm credential validity.
- [ ] Confirm credential replacement and overlap policy.
- [ ] Confirm revocation freshness limits.
- [ ] Confirm issuer trust distribution and rotation.
- [ ] Confirm shared test fixtures.
- [ ] Confirm snapshot size and synchronization requirements.
- [ ] Confirm offline message version and assignment binding.

### GPS and Township Developer

- [ ] Provide authoritative township ID format.
- [ ] Provide GeoJSON property names.
- [ ] Provide township boundary dataset.
- [ ] Provide dataset version.
- [ ] Confirm geometry type and coordinate reference system.
- [ ] Confirm boundary update handling.

### Backend Developer

- [ ] Verify environment and dependency versions.
- [ ] Finalize database constraints.
- [ ] Finalize session management.
- [ ] Finalize protected key storage implementation.
- [ ] Finalize durable snapshot publication design.
- [ ] Finalize API validation and error mapping.
- [ ] Prepare migrations and automated tests.

## 25. Git and Integration Rules

- Work on `feature/backend-credentials`.
- Preserve the shared `credential-spec.md`.
- Do not modify mobile source code without coordination.
- Do not commit `.env`, private keys, passwords or virtual environments.
- Push development changes to the developer's fork.
- Fetch upstream updates before integration.
- Review conflicts instead of overwriting other developers' changes.
- Keep commits focused and descriptive.
- Submit pull requests for team review.
- Do not merge unreviewed security-sensitive changes.
- Update project documentation after approved scope changes.

## 26. References

- [Shared credential specification](credential-spec.md)
- [Product specification](spec.md)
- [Application design](design.md)
- [Project milestones](todo.md)
- [Project agent instructions](agent.md)
- [Existing mobile identity implementation](mobile/lib/relay_protocol.dart)
- RFC 7515 — JSON Web Signature
- RFC 9864 — Fully Specified Algorithms for JOSE and COSE
- RFC 7748 — Elliptic Curves for Security
- RFC 5869 — HKDF

## 27. Current Implementation Status

| Component | Status |
|---|---|
| Requirements review | Completed |
| Selected mobile source compatibility review | Completed |
| Shared credential specification review | Completed |
| Shared contract approval | Pending |
| Git fork and branch preparation | Completed |
| Backend design | Draft |
| Environment setup | Not started |
| Database implementation | Not started |
| Backend API implementation | Not started |
| Credential implementation | Not started |
| Backend testing | Not started |
| Mobile integration testing | Not started |
| Production deployment | Not started |

This document is a proposed backend implementation design. It does not represent an implemented or production-ready backend.