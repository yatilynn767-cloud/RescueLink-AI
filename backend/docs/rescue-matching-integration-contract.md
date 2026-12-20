# Rescue Matching Integration Contract

## Status

Proposed internal backend integration contract.
Final assignment policy requires team agreement.

## Scope

The matching service produces eligible rescue team
and device candidates.

It does not create SOS incidents, assignments,
notifications or rescue status updates.

Online SOS and assignment workflows remain under
the project leader's ownership.

## Input

- Latitude and longitude, both present or both absent
- Explicit boundary dataset version
- Required assistance category
- Server-controlled verification time

Client-reported township identifiers are not
authoritative spatial resolution results.

## Spatial Resolution

Reuse the existing spatial_resolution service.

Missing location, unresolved location and ambiguous
location produce pending matching results.

Invalid or unavailable boundary datasets must
not produce eligible candidates.

Candidate GIS data is restricted to testing until
dataset authority and production approval are confirmed.

## Team Eligibility

A candidate team must:

- Have active access status
- Have active approved coverage for the resolved township
- Have compatible assistance resources
- Not be explicitly unavailable
- Have at least one eligible rescue device

Availability normalization reuses the existing
24-hour directory availability policy.

## Device Eligibility

Reuse DirectoryCredentialService and authoritative
device repository queries.

Verify:

- Active device status
- Active member and team association
- Device fingerprint
- Root-signed trust bundle
- Issuer key purpose and validity
- Credential signature and validity
- Signed identity and coverage claims
- Required rescue permissions
- Credential, device, issuer and team revocations

Do not trust unsigned demo directory records.

Do not fall back to older credentials when the
latest credential is invalid.

## Dataset Compatibility

The existing directory team data service requires
exactly one boundary dataset version.

Matching must use explicit dataset-scoped selection
without weakening existing directory publication checks.

Signed credential coverage must still match the
authoritative approved team coverage.

Do not silently remove coverage IDs to make a
credential pass verification.

## Proposed Ranking

1. Eligible available teams
2. Eligible teams with unknown availability
3. Stable team ID for deterministic ordering

Resource compatibility is an eligibility filter.

Primary coverage, secondary coverage, distance
ranking and neighbor fallback require additional
schema and policy agreement.

Neighbor fallback must never bypass approved
coverage or credential authorization.

## Result

Internal matching result contains:

- Matching status
- Resolved township ID, if available
- Boundary dataset version
- Ordered eligible team candidates
- Eligible device IDs
- Pending reason, when applicable

No eligible candidate is not equivalent to an
invalid or unavailable security subsystem.

Security failures must fail closed.

## Transaction Safety

Matching does not commit or create assignments.

The caller owns the transaction.

Use a clean session without pending mutations.

Candidate results are point-in-time observations.

Assignment must revalidate eligibility against
current authoritative state before committing.

## Database

Reuse existing canonical tables.

No standalone matching SQL migration.
No duplicate rescue team or device tables.
No database schema changes in the initial service.

## Production Restrictions

Candidate GIS matching is test-only.

Final assignment authorization, concurrency policy,
dataset approval and production performance
validation remain pending.
