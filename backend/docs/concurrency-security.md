# Backend Concurrency and Security Validation

## Scope

Phase 9.6 development and integration validation.

Branch: feature/backend-system-integration

This milestone extends persistent key management with
transaction failure handling and concurrent request validation.

## Key Storage Security

- Distinguish encrypted key authentication failures from
  missing or expired ephemeral keys.
- Return a generic HTTP 500 response for stored key
  authentication failures.
- Prevent unrelated expired key cleanup inside enrollment
  business transactions.
- Preserve existing enrollment and credential contracts.

## Transaction Atomicity

Validated scenarios reported successful during local testing:

- Issuer key generation rollback.
- Issuer key retirement rollback.
- Successful issuer key generation and retirement.
- Retry after failed issuer key generation.
- Enrollment challenge creation rollback.
- Enrollment challenge completion rollback.
- Preservation of encrypted keys after failed completion.
- Corrupted encrypted key handling without challenge consumption.

## Concurrent Requests

Validated scenarios:

- Four concurrent completions of the same challenge.
- Exactly one enrollment for the completed challenge.
- Rejection of modified proof replay.
- Four concurrent approvals with the same idempotency key.
- Four concurrent approvals with distinct idempotency keys.
- Exactly one device and credential in tested approval scenarios.
- Rejection of conflicting idempotency requests.
- Independent verification of the resulting credential signature.

## Publication Recovery

Validated scenarios:

- Durable publication job recovery after publication failure.
- Persistent signing provider usage.
- Concurrent recovery using two independent worker instances.
- One completed publication job in the tested scenario.
- Signed snapshot verification.
- Recovery audit and duplicate prevention.

Worker concurrency was tested within one Python process.
This does not establish independent process crash recovery.

## Database Locking

Existing mechanisms include:

- PostgreSQL row-level locks.
- Transaction-level advisory locks.
- Unique database constraints.
- Publication job selection using SKIP LOCKED.

The tested concurrency scenarios passed.

A complete system-wide lock ordering guarantee has not
been established.

## CI Validation

The Backend CI workflow includes:

- Dependency and container security checks.
- Database migration and preservation checks.
- Full backend regression in memory mode.
- Isolated credential lifecycle tests.
- Persistent key management tests.
- Persistent enrollment concurrency tests.
- Distinct idempotency concurrency tests.
- Persistent publication recovery tests.

Each dedicated lifecycle test uses an isolated test database.

Remote CI status must be confirmed after pushing the changes.

## Remaining Security Work

- Team suspension and enrollment authorization race.
- Concurrent enrollment using different challenges.
- Concurrent approval versus rejection.
- Cross-device and cross-team concurrency.
- Database lock timeout and deadlock recovery.
- Ambiguous commit outcomes after connection loss.
- Independent publication worker process restart.
- Scheduled expired ephemeral key cleanup.
- Signing key storage failure classification.
- Database outage handling.
- Container recreation and disaster recovery.
- Master encryption key rotation and secure backup.
- Production secret management and deployment approval.

## Compatibility

No database migration or public request format changes
are introduced by this milestone.

Migration head: e91b52da630f

Production startup restrictions remain enabled.

## Release Status

Development integration validation only.

The implementation is not yet approved for production.
