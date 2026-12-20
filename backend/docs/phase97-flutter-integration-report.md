# RescueLink AI - Phase 9.7 Flutter Backend Integration

Date: 2026-12-20
Branch: feature/backend-system-integration
Status: Local validation passed; remote CI pending.

## 1. Scope

This phase integrates the administration and device
security backend with Flutter service-layer components.

The existing offline relay protocol remains compatible.
No database schema changes were introduced in this phase.

## 2. Implemented Components

### Authentication

- Rescue team member login
- Access and refresh token management
- Refresh token rotation
- Authenticated API requests
- Session logout
- Secure token storage abstraction

### Device Enrollment

- Ed25519 signing identity
- X25519 key exchange
- SHA-256 device fingerprint
- HKDF-SHA256 key derivation
- HMAC-SHA256 exchange proof
- Enrollment challenge validation
- Enrollment status retrieval
- Credential download and renewal
- Existing relay identity adapter

### Offline Security

- Strict JSON parsing
- Compact JWS validation
- Ed25519 signature verification
- Root-pinned trust verification
- Operational issuer validation
- Credential permission validation
- Township coverage validation
- Credential and issuer expiry checks
- Device, credential, issuer and team revocation
- Suspended team rejection
- Snapshot version rollback detection
- Permanent revocation preservation

### Snapshot Synchronization

- Trust bundle download
- Revocation snapshot download
- Rescue team directory download
- ETag conditional requests
- HTTP 304 handling
- Verified batch persistence
- Storage read-back verification
- In-memory fail-closed storage protection
- Pending snapshot rollback protection
- Directory candidate verification

## 3. Flutter Source Files

Located under mobile/lib/backend:

- api_client.dart
- auth_service.dart
- token_storage.dart
- enrollment_crypto.dart
- enrollment_models.dart
- enrollment_service.dart
- relay_identity_adapter.dart
- strict_json.dart
- jws_verifier.dart
- security_verifier.dart
- directory_verifier.dart
- snapshot_storage.dart
- persistent_security_manager.dart
- snapshot_download_service.dart
- snapshot_sync_manager.dart

The existing relay_protocol.dart exposes the raw
enrollment key exchange operation without changing
the existing relay encryption protocol.

## 4. Live Integration Validation

The Flutter service layer was tested against a local
Docker-based FastAPI and PostgreSQL/PostGIS environment.

Validated scenarios:

- Member authentication and token refresh
- Device enrollment and administrative approval
- Credential retrieval and signature verification
- Signed trust and revocation synchronization
- Rescue team directory matching
- Conditional snapshot downloads
- Credential revocation enforcement
- Credential renewal
- Simulated transport failure and recovery
- Unauthorized request rejection
- Logout and session invalidation

Test credentials and operational keys are development
only and must never be used in production.

## 5. Performance Baseline

Initial local API benchmark:

- 50 measured requests per endpoint
- 200 total measured requests
- 200 successful responses
- Zero measured request failures

Endpoint mean latency:

- Member profile: 15.98 ms
- Trust bundle: 11.47 ms
- Revocation snapshot: 22.18 ms
- Team directory: 24.76 ms

Overall mean latency: approximately 18.60 ms.

Initial Windows Flutter cryptography benchmark:

- Identity generation: 2.940 ms
- Ed25519 signing: 3.453 ms
- Ed25519 verification: 3.183 ms
- X25519 key exchange: 0.932 ms
- Complete enrollment proof: 10.008 ms

These are development-machine baseline measurements.
They are not production throughput guarantees or
Android-device performance measurements.

## 6. Security Hardening

Additional hardening includes:

- Malformed JWS payload rejection
- Issuer key validity interval checks
- Empty directory coverage rejection
- Directory candidate cryptographic revalidation
- Storage failure authorization blocking
- Pending revocation rollback rejection
- Storage read-back mismatch detection
- Synchronization recovery validation

## 7. Local Testing

From the mobile directory:

    flutter pub get
    flutter analyze
    flutter test

From the backend directory:

    python -m compileall -q app scripts
    python -m pip check

Live integration and benchmark scripts require a
separately provisioned disposable test environment.

Live API scripts:

    python scripts/test_live_security.py
    python scripts/benchmark_live_api.py

Live Flutter tests require RESCUELINK_LIVE_E2E=1.
Crypto benchmarks require RESCUELINK_BENCHMARK=1.

These opt-in tests must not target production services.

## 8. Integration Rules

- Use HTTPS outside explicitly enabled local testing.
- Never upload device private keys.
- Never authorize using an unverified credential.
- Use a trusted, independently provisioned root key.
- Verify credentials at the point of authorization.
- Use one coordinated security manager per authority.
- Do not bypass revocation or expiration checks.
- Do not treat directory availability as authorization.
- Do not automatically retry ambiguous write requests.
- Keep development secrets outside version control.

## 9. Outstanding Limitations

- Actual Android secure storage validation is pending.
- Application UI and relay authorization wiring are pending.
- Hardware-backed rollback protection is not implemented.
- Cross-instance and cross-isolate locking is pending.
- In-memory storage failure protection does not survive
  application process termination.
- Persistent enrollment retry recovery is pending.
- Production root provisioning and key rotation are pending.
- Dedicated signed issuer-validity negative tests remain pending.
- Expired or corrupted cache recovery needs further validation.
- Full backend lock-order consistency requires further review.
- Large directory performance and concurrent load are untested.
- Network recovery testing uses simulated transport failure.
- Restart tests use reconstructed managers and test storage,
  not actual Android process restart.
- Integration with Gateway, Online SOS and Central Database
  modules remains dependent on their source availability.

## 10. Readiness

The Flutter backend service layer has passed local
development validation.

This phase is suitable for coordinated team integration
review after remote CI verification.

It does not establish production readiness, full mobile
application integration, or complete system security.

Production deployment remains subject to the existing
backend production safeguards and team security review.
