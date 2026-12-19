# RescueLink AI - Flutter Backend Integration Guide

Date: 2026-12-20
Backend version: 0.1.0
Status: Backend integration tested; Flutter verification pending.

## 1. Integration resources

- API specification: docs/openapi.json
- Crypto fixtures: tests/fixtures/crypto_vectors.json
- Python reference tests: tests/unit/test_crypto_vectors.py
- Shared contract: ../credential-spec.md

The shared credential specification remains a proposed v1 contract.

## 2. Development server

Local integration URL:

http://127.0.0.1:8002/api/v1

Android emulator, when host forwarding is available:

http://10.0.2.2:8002/api/v1

Physical devices require an explicitly configured development
network endpoint. Do not expose the current test server publicly.

Production must use HTTPS.

## 3. Member authentication

POST /auth/member/login

Request:

{
  "email": "member@example.com",
  "password": "<password>"
}

Response fields:

- access_token
- refresh_token
- token_type
- expires_in

Protected requests require:

Authorization: Bearer <access_token>

POST /auth/refresh accepts refresh_token.
Replace stored tokens after successful refresh.
Serialize refresh requests to avoid token replay conflicts.

GET /auth/member/me returns authenticated member information.

Store tokens using protected device storage.
Never log passwords, tokens or private keys.

## 4. Device identity

Generate or reuse protected device key pairs:

- Ed25519 signing key
- X25519 exchange key

Public keys must be raw 32-byte values.

device_id = SHA256(raw_ed25519_public_key || raw_x25519_public_key)

Encode device_id as 64 lowercase hexadecimal characters.
Encode public keys using unpadded Base64URL.

Private keys must never be uploaded.

## 5. Device enrollment

POST /team/device-enrollments/challenges

Request fields:

- team_id
- device_id
- device_public_keys.s
- device_public_keys.x
- purpose: enroll or renew

The response provides the challenge ID, nonce,
server exchange public key and expiry.

Build the exact ASCII transcript:

rescuelink:device-enrollment:v1
<challenge_id>
<team_id>
<device_id>
<nonce>
<server_x25519_public_key>

Use LF separators and no trailing LF.

Generate signing_proof using Ed25519.

Generate exchange_proof using:

1. X25519 shared secret.
2. Reject invalid or all-zero shared secrets.
3. HKDF-SHA256 with 32-byte output.
4. Salt: decoded nonce.
5. Info: rescuelink:enrollment-exchange:v1
6. HMAC-SHA256 over the exact transcript.

Encode both proofs as unpadded Base64URL.

POST /team/device-enrollments/{challenge_id}/complete

Request:

{
  "signing_proof": "<encoded signature>",
  "exchange_proof": "<encoded HMAC>"
}

Retain the enrollment ID for status polling.

GET /team/device-enrollments/{enrollment_id}

After administrator approval, download and verify
the issued credential.

GET /team/devices/{device_id}/credential

Renewal uses a fresh challenge with purpose renew.

## 6. Public offline endpoints

GET /offline/trust
GET /offline/revocations
GET /offline/team-directory

Response fields:

- trust_bundle_jws
- revocation_snapshot_jws
- directory_jws

These endpoints do not require member authentication.

Support ETag and If-None-Match.

HTTP 304 does not extend signed expiry.

A 503 response indicates verification data is unavailable.
Do not bypass verification.

## 7. JWS verification

Expected algorithm: Ed25519

Expected token types:

- rescuelink-trust+jws
- rescuelink-rescue-credential+jws
- rescuelink-revocations+jws
- rescuelink-team-directory+jws

Verify the original compact header.payload bytes.
Do not decode and reserialize JSON before verification.

Reject:

- Unknown algorithms or token types.
- Unknown or unauthorized signing keys.
- Invalid signatures.
- Duplicate JSON keys.
- Unsupported security-critical headers.
- Invalid key lengths.
- Expired credentials or snapshots.
- Revoked devices, credentials, teams or issuer keys.
- Suspended teams.
- Snapshot rollback or conflicting versions.
- Incorrect device identity or township coverage.

Trust bundles must be verified against a pinned root key.
A credential cannot introduce a new trusted root.

Verify issuer-key purpose and validity.

Missing or stale verification data must result in
verification pending, not automatic authorization.

## 8. Error handling

Runtime error format:

{
  "error": {
    "code": "<stable error code>",
    "message": "<message>"
  }
}

Handle authentication failure, forbidden access,
invalid requests, conflicts, expired challenges,
rate limits and temporary service unavailability.

The generated OpenAPI document may not describe
every custom runtime error or response header.

Use UUID Idempotency-Key headers for administrator
approval, issuance and revocation operations.

Retry identical operations safely.
Do not blindly retry permanent authorization failures.

## 9. Cross-language fixture testing

Use tests/fixtures/crypto_vectors.json unchanged.

Existing fixture checks:

- Device fingerprint.
- Exact enrollment transcript.
- Valid and invalid signing proofs.
- Valid and invalid exchange proofs.
- Signed credential verification.
- Credential identity binding.
- Burmese Unicode payload.

Use a fixed verification time within the fixture validity
period for time-dependent tests.

Additional fixtures required:

- Full X25519 key agreement.
- Root-signed trust bundle.
- Signed revocation snapshot.
- Signed team directory.
- Expiry, rollback and tampered-token scenarios.

All fixture keys and intermediate secrets are test-only.
Never use them as production credentials.

## 10. Mobile acceptance checklist

- [ ] Member login and refresh.
- [ ] Protected token and key storage.
- [ ] Python-Dart fingerprint compatibility.
- [ ] Python-Dart enrollment proof compatibility.
- [ ] Device enrollment and approval.
- [ ] Credential download and renewal.
- [ ] Root-pinned trust verification.
- [ ] Offline credential verification.
- [ ] Revocation and suspension enforcement.
- [ ] Snapshot expiry and rollback rejection.
- [ ] ETag revalidation.
- [ ] Township coverage validation.
- [ ] Offline peer proof verification.
- [ ] Signed SOS assignment and status verification.
- [ ] Direct and multi-hop offline device testing.

## 11. Remaining coordination

- Persistent backend signing-key management.
- Regional administrator authorization policy.
- Production trust-root provisioning.
- Credential and snapshot lifetime approval.
- Township dataset version agreement.
- Offline wire format and chunking agreement.
- Actual Flutter interoperability tests.

Do not remove the production startup safety guard
until production security requirements are satisfied.


## 12. Additional offline interoperability fixtures

Fixture: tests/fixtures/offline_vectors.json

Generator: scripts/generate_offline_vectors.py

Reference tests: tests/unit/test_offline_vectors.py

The fixture includes:

- Bidirectional X25519 key agreement.
- HKDF-SHA256 and HMAC-SHA256 enrollment proofs.
- Root-signed trust bundle.
- Signed rescue credential.
- Signed revocation snapshots.
- Signed team directory with embedded credential.
- Tampered signatures.
- Credential and trust expiry boundaries.
- Signed trust-bundle rollback scenario.

Use verification_time_ms from the fixture for valid cases.
Use the supplied negative-case timestamps for expiry tests.

All private keys and secrets in this fixture are synthetic,
publicly known test values. Never use them in production.

Python reference verification does not establish actual
Dart or Flutter interoperability.

