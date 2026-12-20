# Persistent Key Management

## Implementation Status

Phase 9.5 - Persistent key management.
Phase 9.6 - Additional concurrency and security validation.

## Architecture

- PostgreSQL encrypted_private_keys table.
- AES-256-GCM authenticated encryption.
- Random 12-byte nonce per encryption.
- Authenticated key metadata through AAD.
- Persistent Ed25519 signing keys.
- Persistent X25519 ephemeral enrollment keys.
- Transaction-bound key storage for enrollment and issuer management.
- Configurable memory and persistent storage modes.
- Shared signing provider for API and publication worker.

## Configuration

RESCUELINK_KEY_STORAGE_MODE supports:

- memory: default development and regression mode.
- persistent: encrypted PostgreSQL key storage.

Persistent mode requires RESCUELINK_KEY_ENCRYPTION_KEY,
an unpadded Base64URL-encoded 32-byte master key.

The encryption key must be stored separately from the database.
Never commit encryption keys or private signing keys.

All processes accessing the same encrypted key database must
use the same master encryption key.

## Database Migration

Revision: e91b52da630f

Previous revision: d82a41c9e705

New table: encrypted_private_keys

Existing database records are preserved during migration.

Downgrading this migration removes stored encrypted keys.
Do not downgrade a database containing required key material.

## Local Validation

The following validations were reported successful:

- Encryption and authentication tests.
- Persistent provider integration tests.
- Transaction commit and rollback tests.
- Python process restart recovery.
- Docker container stop/start recovery.
- PostgreSQL stop/start recovery.
- Persistent credential lifecycle.
- Credential renewal and revocation.
- Full backend regression in memory mode.
- Foundation migration data preservation.
- Alembic schema consistency.

## Security Requirements

- Root authority private keys remain offline.
- Never regenerate missing issuer keys silently.
- Never fall back to memory mode after persistent storage failure.
- Existing in-memory private keys cannot be recovered automatically.
- Preserve the master key securely across process restarts.
- Production startup restrictions remain enabled.

## Remaining Validation and Limitations

- Ambiguous transaction commit outcomes after connection loss.
- Remaining cross-operation concurrency and lock ordering tests.
- Actual publication worker restart recovery.
- Container recreation and disaster recovery testing.
- Signing key failure classification and scheduled ephemeral key cleanup.
- Master key rotation and secure backup procedures.
- Production secret management and deployment approval.
- Confirm remote CI results for the latest security changes.

Persistent key management is not yet approved for production.

## Compatibility

Existing API endpoints, credential formats, enrollment proof
transcripts and offline verification contracts remain unchanged.

## Integration

This implementation extends the combined backend foundation
and device security modules without replacing their public
API contracts.


## Phase 9.6 Security Validation

See [Concurrency and Security Validation](concurrency-security.md)
for tested scenarios, CI coverage and outstanding security work.
