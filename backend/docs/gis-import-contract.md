# GIS Dataset Import Contract

## Scope

Integrate township boundary data into the existing
RescueLink PostgreSQL/PostGIS database.

Online SOS endpoints, assignment APIs and rescue status
APIs remain the responsibility of the project leader.

## Canonical Database

Reuse the existing townships table.

Fields:

- township_id
- name
- boundary
- dataset_version
- source
- updated_at

Do not create a second townships table.
Do not execute the standalone matching SQL migration.

## Candidate Dataset

Repository branch: rescue_match
Reviewed commit: 76e9aff

GeoJSON:
mobile/assets/gis/YGN_TOWNSHIP.geojson

Township index:
mobile/assets/gis/township_index_ygn_v1.json

Candidate index version:
ygn-mimu-adm4-2026.12.1

Expected township count: 45

Property mapping:

- TS_PCODE -> township_id
- TS -> name
- geometry -> boundary

Geometry type: MultiPolygon
Coordinate reference system: WGS84 / EPSG:4326
Coordinate order: longitude, latitude

Dataset authority: pending verification.

The candidate index version must not be treated as
an independently verified official dataset version.

## Validation Requirements

- Reject missing or duplicate township IDs.
- Reject missing township names.
- Reject invalid or empty geometries.
- Validate coordinate ranges and geometry topology.
- Reject overlapping township interiors.
- Validate GeoJSON and index ID consistency.
- Record source commit and file SHA-256 hashes.

## Import Policy

The initial importer is restricted to testing.

- Insert new township IDs.
- Skip identical existing records.
- Reject conflicting existing records.
- Preserve all existing township IDs.
- Never delete township records automatically.
- Never overwrite approved coverage.
- Never modify device credentials.
- Use a single database transaction.
- Roll back the entire import on failure.
- Serialize concurrent imports.

Dataset replacement requires a separate approved
update policy and compatibility review.

## Spatial Resolution

Use PostGIS ST_Covers for point-in-boundary queries.

Return a township only when exactly one valid
boundary covers the supplied location.

Zero matches: unresolved.
Multiple matches: ambiguous.

Do not automatically choose a township when the
location is ambiguous.

## Security

Do not import demo rescue team identities.
Do not publish unsigned GIS data as trusted snapshots.
Do not enable production imports until dataset
authority and redistribution permission are confirmed.

## Existing Validation Results

- 45 township geometries
- 0 invalid geometries
- 0 empty geometries
- 0 overlapping township pairs
- 45 representative spatial queries
- 0 ambiguous representative query results

Previous topology validation used temporary tables.
No permanent GIS records were imported.

Existing-data preservation tests remain pending.

## Integration Boundaries

GIS integration provides validated township records
and spatial resolution for other backend modules.

Rescue Matching must use approved coverage and
existing device security rules.

Online SOS workflow implementation remains outside
this integration task.
