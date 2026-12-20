# RescueLink AI
# Assignment Integration Contract
# Phase 9.8 - Step 45F

## 1. Status

Status: Proposed for integration review.

This document defines the integration boundary between
the existing online SOS intake, spatial resolution,
secure rescue matching and future authoritative
assignment workflows.

This document does not implement or authorize
production assignment.

## 2. Reviewed Source Baseline

- Integration branch: feature/backend-cross-module-integration
- Integration commit: cc5d6f3
- Online SOS branch: 7226486
- Rescue matching branch: 76e9aff
- Backend system integration branch: dc45b7d
- Upstream main: 627a152

The reviewed source includes online SOS intake and
assignment status fields.

A complete authoritative assignment service and API
were not identified in the reviewed file inventory.

## 3. Module Ownership

### Existing integration implementation

- Backend foundation.
- Administration and authentication.
- Device identity and credential security.
- Revocation and trust verification.
- Canonical database integration.
- GIS import and spatial resolution.
- Secure rescue candidate matching.

### Proposed leader-owned workflows

- Online SOS intake.
- Authoritative assignment.
- Assignment handoff and reassignment.
- Incident access and rescue status workflows.

Final ownership of assignment-related components
requires explicit team confirmation.

No leader-owned implementation is modified by this
contract.

## 4. Canonical Database

Reuse the existing PostgreSQL and PostGIS database.

Relevant existing tables include:

- sos_incidents
- incident_events
- townships
- rescue_teams
- team_coverage
- team_members
- rescue_devices
- device_credentials
- issuer_keys
- revocations
- signed_snapshots
- audit_logs
- idempotency_records

Do not create duplicate rescue team, device,
credential or incident tables.

Do not execute the standalone rescue matching
SQL migration against the canonical database.

Any additional assignment persistence requires
an approved Alembic migration.

## 5. Assignment Data Contract

An authoritative assignment should identify:

- assignment_id
- sos_id
- team_id
- resolved_township_id
- boundary_dataset_version
- assignment_status
- assignment_reason
- assigned_at
- assignment_authority
- assignment_revision

Device and credential verification evidence should
identify the relevant:

- device_id
- credential_id
- issuer_kid
- verified_at

These are proposed logical fields, not an approved
database schema or public API payload.

The final representation of eligible recipients
and verification evidence requires agreement.

Use existing identifier conventions.

Do not introduce incompatible identifier formats.

## 6. Matching Input

Read the authoritative stored SOS incident.

Use:

- Stored latitude and longitude.
- Explicit approved boundary dataset version.
- Validated required assistance category.
- Server-controlled verification time.

Do not trust a client-reported township identifier
as authoritative spatial resolution.

Preserve the original reported location and signed
event data.

Store authoritative resolution separately if
additional persistence is approved.

## 7. Matching Output

Reuse RescueMatchingService.

The matching result contains:

- status
- dataset_version
- township_id
- candidates
- pending_reason

Each candidate contains:

- team_id
- organization_name
- availability
- device_ids

Matching results are advisory.

They are not assignment authorizations, access
tokens or permission grants.

The current service is restricted to the testing
environment and rescuelink_test database.

Do not remove these guards without approved
production readiness work.

## 8. Assignment Eligibility

Before assignment, independently revalidate:

- Incident state and assignment revision.
- Requesting principal authorization.
- Active team access status.
- Approved application status.
- Active approved township coverage.
- Resource compatibility.
- Availability under the approved policy.
- Active team membership.
- Active device status.
- Device public key fingerprint.
- Latest credential identity and signed claims.
- Credential signature and required permissions.
- Credential not-before and expiration timestamps.
- Root-signed trust bundle.
- Issuer purpose, validity and status.
- Effective team, device, credential and issuer
  revocations.

Do not fall back to older invalidated credentials.

Do not use unsigned demo directory records.

## 9. Confirmed Concurrency Risk

Step 45E demonstrated that an in-flight matching
request can return a device revoked after its
credential verification.

Fresh matching correctly excluded the revoked device.

This is a time-of-check to time-of-use race.

A fresh verification alone does not eliminate
the race between verification and assignment commit.

## 10. Proposed Transaction Strategy

For the initial correctness-first integration,
evaluate a shared transaction-level PostgreSQL
advisory lock for assignment eligibility changes.

This is a proposed mechanism, not an implemented
or approved locking protocol.

The lock must be acquired before relevant
eligibility reads, row locks or mutations.

All participating transactions must follow the
same global lock acquisition order.

Relevant writers include:

- Authoritative assignment and reassignment.
- Team suspension, revocation and reinstatement.
- Membership activation and deactivation.
- Coverage changes.
- Resource and availability changes.
- Device enrollment, approval and revocation.
- Credential issuance, renewal and revocation.
- Issuer key status changes.
- Trust bundle publication.
- Authoritative GIS dataset activation or changes.

Any additional eligibility writer must participate
in the same concurrency protocol.

A lock used only by assignment is insufficient.

Review existing idempotency, authentication,
enrollment, revocation and publication lock
ordering before adopting the mechanism.

Do not acquire a new shared lock after acquiring
conflicting existing row locks.

A global lock may reduce throughput and must be
benchmarked before production use.

A finer-grained locking design or serializable
transaction strategy may be adopted after review.

Any alternative must demonstrate equivalent
correctness for concurrent eligibility changes.

## 11. Proposed Assignment Transaction Flow

1. Validate request shape and authenticate caller.
2. Begin a fresh database transaction.
3. Acquire the agreed concurrency protection.
4. Revalidate caller authorization.
5. Apply the agreed idempotency protocol.
6. Lock the authoritative incident row.
7. Verify current incident state and revision.
8. Resolve the stored incident location.
9. Recompute eligible matching candidates.
10. Select a candidate using the approved policy.
11. Revalidate selected team and recipient devices.
12. Recheck time-dependent credential validity.
13. Persist authoritative assignment.
14. Update incident assignment status.
15. Persist assignment event and audit record.
16. Persist delivery intent if required.
17. Commit atomically.
18. Return the committed assignment result.

Do not publish notifications before successful
database commit.

Do not perform irreversible external operations
inside a retriable database transaction.

The exact order must be reconciled with existing
lock and idempotency contracts before implementation.

## 12. Transaction Failure Handling

On validation failure:

- Do not create an authoritative assignment.
- Do not expose incident data to rejected recipients.
- Preserve the original SOS incident.
- Roll back partial assignment mutations.

On deadlock, serialization failure or lock timeout:

- Roll back the complete transaction.
- Retry only under a bounded approved policy.
- Use a fresh transaction and fresh eligibility reads.
- Preserve idempotency semantics.

Do not retry indefinitely.

Do not report an assignment as committed before
the database transaction succeeds.

## 13. Assignment Lifecycle

Reuse existing assignment status values:

- unassigned
- assigned
- handoff_pending
- closed

Proposed transitions:

unassigned -> assigned
assigned -> handoff_pending
handoff_pending -> assigned
assigned -> closed
handoff_pending -> closed

Reopening, cancellation and transitions back to
unassigned require explicit policy agreement.

Assignment state must remain separate from rescue
status and transport delivery status.

Do not silently change rescue status when assigning
a team.

## 14. Pending Matching Outcomes

Existing matching reasons include:

- location_unavailable
- township_unresolved
- township_ambiguous
- no_eligible_team

These are matching outcomes, not new assignment
status enum values.

Keep an incident unassigned when no valid candidate
can be selected.

Security subsystem failures must remain distinct
from ordinary no-candidate results.

Do not bypass verification when trust or GIS
validation fails.

## 15. Post-Assignment Revocation

A valid assignment can become stale after commit.

If team or recipient eligibility changes:

- Block newly unauthorized incident access.
- Block delivery to revoked recipient devices.
- Preserve existing assignment and audit history.
- Evaluate handoff or reassignment.
- Revalidate remaining eligible recipients.
- Record authoritative state changes.

Do not silently delete assignment history.

A revoked device cannot be made eligible merely
because it was eligible at assignment time.

Previously disclosed information cannot be recalled
by database revocation.

## 16. Delivery Authorization

Assignment does not permanently authorize delivery.

Revalidate recipient eligibility at the point
where sensitive incident data is accessed or released.

Notifications should contain only the minimum
approved information.

Do not place precise incident coordinates or
sensitive SOS details in unrestricted push messages.

Delivery workers must enforce the agreed
revocation and concurrency policy.

External delivery cannot be made fully atomic with
a PostgreSQL transaction.

The final delivery protocol must define the
remaining race window and mitigation strategy.

## 17. Idempotency and Audit

Reuse the existing idempotency infrastructure.

Repeated equivalent assignment requests should
return the existing committed result.

Conflicting requests must not create duplicate
authoritative assignments.

Use approved incident revision or equivalent
concurrency control.

Record:

- Requesting authority.
- Incident identifier.
- Assignment identifier.
- Selected team.
- Assignment decision and reason.
- Relevant previous and new state.
- Server timestamp.

Do not log passwords, private keys, bearer tokens
or unnecessary sensitive incident data.

## 18. Proposed Integration Acceptance Tests

A. Incident integration

- Stored SOS coordinates resolve correctly.
- Client township claims cannot override resolution.
- Missing location remains pending.
- Unknown dataset fails closed.

B. Assignment authorization

- Valid team and device are eligible.
- Unauthorized principal is rejected.
- Invalid coverage is rejected.
- Invalid or expired credential is rejected.
- Revoked device or issuer is rejected.

C. Concurrency

- Revocation commits before assignment validation.
- Assignment and revocation compete concurrently.
- Credential renewal competes with assignment.
- Coverage change competes with assignment.
- Team suspension competes with assignment.
- Trust publication competes with assignment.
- Duplicate assignment requests are idempotent.
- Competing assignments preserve approved uniqueness.

D. Transaction integrity

- Assignment event failure rolls back assignment.
- Audit persistence failure rolls back assignment.
- Deadlock recovery preserves consistency.
- Serialization retry preserves idempotency.
- Notification is not released before commit.

E. Post-assignment security

- Revoked recipients cannot access new incident data.
- Reassignment preserves previous history.
- Closed incidents follow approved access policy.
- Rescue status remains independently controlled.

These tests are proposed acceptance criteria.

They have not been executed against an implemented
authoritative assignment service.

## 19. Production Blockers

- Authoritative assignment implementation.
- Approved assignment persistence schema.
- Agreed system-wide concurrency protocol.
- Assignment and revocation race protection.
- Post-assignment access and delivery enforcement.
- GIS authority and redistribution approval.
- Production trust and signing key management.
- Production performance and security validation.
- Final cross-module end-to-end testing.

## 20. Required Team Decisions

1. Confirm assignment module ownership.
2. Approve assignment persistence representation.
3. Confirm single-team or multi-team assignment policy.
4. Approve assignment lifecycle transitions.
5. Approve concurrency and global lock ordering.
6. Approve post-revocation reassignment behavior.
7. Approve delivery authorization requirements.
8. Confirm authoritative GIS dataset.
9. Confirm availability and resource matching policy.
10. Approve assignment API and signed event contract.

## 21. Conclusion

The existing backend provides a tested foundation
for spatial resolution and secure candidate matching.

The authoritative assignment integration contract
is prepared for team review.

The contract does not establish production readiness
or claim that the confirmed concurrency race has
been resolved.
