# Phase 9.8 - Matching Security Boundary

## Status

Candidate matching validated in the isolated test environment.
Authoritative assignment security remains pending.

## Existing safeguards

- Testing environment restriction.
- Configured and connected database name validation.
- Clean database session requirement.
- Explicit GIS dataset selection.
- Approved township coverage validation.
- Active team and device eligibility checks.
- Signed credential and root trust verification.
- Credential expiration and revocation checks.
- No assignment persistence or notification delivery.

## Confirmed concurrency limitation

Previous PostgreSQL testing demonstrated that an in-flight
matching operation can return a device revoked after
credential verification.

Fresh matching correctly excludes the revoked device.

Matching results are advisory observations and must not
be treated as authoritative assignment permissions.

## Mandatory integration requirements

Before authoritative assignment:

1. Revalidate the requesting principal.
2. Revalidate incident state and revision.
3. Resolve the authoritative stored incident location.
4. Recompute eligible rescue candidates.
5. Revalidate selected team and recipient credentials.
6. Apply an agreed concurrency protocol covering all
   relevant eligibility writers.
7. Persist assignment, incident state and audit records
   within an atomic transaction.
8. Release notifications only after successful commit.
9. Revalidate recipient authorization before data release.

Fresh verification alone does not eliminate the race
between verification and assignment commit.

## Locking decision

No new global advisory lock is introduced in this step.

The proposed shared transaction protocol requires team
approval, complete writer participation, lock-order review
and performance validation.

## Production restrictions

Do not remove the existing matching environment guards.

Do not expose candidate matching as an authoritative
assignment or incident access authorization mechanism.

Production assignment, delivery authorization, GIS approval
and production signing key management remain pending.

## Related contracts

- assignment-integration-contract.md
- rescue-matching-integration-contract.md

## Conclusion

The existing candidate matching security boundary is
documented and retained.

The confirmed assignment-time race is not resolved.
No production readiness claim is made.
