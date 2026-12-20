import 'jws_verifier.dart';
import 'security_verifier.dart';
import 'snapshot_storage.dart';

typedef _Json = Map<String, dynamic>;

Never _invalid(String message) => throw FormatException(message);

_Json _object(Object? value) {
  if (value is! _Json) {
    _invalid('Invalid directory object');
  }
  return value;
}

String _string(Object? value) {
  if (value is! String ||
      value.isEmpty ||
      value.trim() != value ||
      value.runes.any((c) => c < 32 || c == 127)) {
    _invalid('Invalid directory text');
  }
  return value;
}

int _number(Object? value) {
  if (value is! int || value < 0) {
    _invalid('Invalid directory integer');
  }
  return value;
}

List<Object?> _list(Object? value) {
  if (value is! List) {
    _invalid('Invalid directory list');
  }
  return List<Object?>.from(value);
}

Set<String> _strings(Object? value) {
  final result = <String>{};

  for (final item in _list(value)) {
    if (!result.add(_string(item))) {
      _invalid('Duplicate directory value');
    }
  }

  return result;
}

String _identifier(Object? value, String pattern) {
  final text = _string(value);

  if (!RegExp(pattern).hasMatch(text)) {
    _invalid('Invalid directory identifier');
  }

  return text;
}

void _fields(
  _Json value,
  Set<String> required, {
  Set<String> optional = const {},
}) {
  if (!value.keys.toSet().containsAll(required) ||
      !value.keys.every(
        (key) => required.contains(key) || optional.contains(key),
      )) {
    _invalid('Invalid directory fields');
  }
}

class DirectoryCandidate {
  const DirectoryCandidate({
    required this.credential,
    required this.availability,
  });

  final VerifiedCredential credential;

  // Matching hint only. Never an authorization decision.
  final String availability;
}

class DirectoryResult {
  DirectoryResult({
    required this.version,
    required this.expiresAtMs,
    required List<DirectoryCandidate> candidates,
  }) : candidates = List.unmodifiable(candidates);

  final int version;
  final int expiresAtMs;
  final List<DirectoryCandidate> candidates;
}

class DirectoryVerifier {
  DirectoryVerifier({
    required this.rootKid,
    required this.rootPublicKey,
    int Function()? clock,
  }) : _clock = clock ?? (() => DateTime.now().millisecondsSinceEpoch);

  final String rootKid;
  final String rootPublicKey;
  final int Function() _clock;

  static const availabilityLifetimeMs = 86400000;

  Future<DirectoryResult> verify({
    required SnapshotState state,
    required String directoryToken,
    required String boundaryDatasetVersion,
    required String townshipId,
  }) async {
    final trust = state.trust;
    final revocations = state.revocations;

    if (trust == null || revocations == null) {
      _invalid('Missing security snapshots');
    }

    final now = _clock();

    if (now < state.lastTimeMs) {
      _invalid('Clock rollback');
    }

    final verifier = OfflineSecurityVerifier(
      rootKid: rootKid,
      rootPublicKey: rootPublicKey,
      clock: _clock,
    );

    await verifier.installTrust(trust.token);
    await verifier.installRevocations(revocations.token);

    if (verifier.trustVersion != trust.version ||
        verifier.revocationVersion != revocations.version) {
      _invalid('Stored snapshot version mismatch');
    }

    final trustClaims = await ParsedJws.parse(
      trust.token,
      expectedType: trustTokenType,
    ).verify(trustedKid: rootKid, trustedPublicKey: rootPublicKey);

    _Json resolveKey(String kid, String purpose) {
      final matches = _list(trustClaims['keys'])
          .map(_object)
          .where((key) => key['kid'] == kid && key['purpose'] == purpose)
          .toList();

      if (matches.length != 1) {
        _invalid('Unknown directory signing key');
      }

      final key = matches.single;

      if (now < _number(key['not_before_ms']) ||
          now >= _number(key['expires_at_ms'])) {
        _invalid('Expired operational key');
      }

      return key;
    }

    final parsedRevocations = ParsedJws.parse(
      revocations.token,
      expectedType: revocationTokenType,
    );

    final revocationKey = resolveKey(parsedRevocations.kid, 'revocation');

    final revocationClaims = await parsedRevocations.verify(
      trustedKid: parsedRevocations.kid,
      trustedPublicKey: _string(revocationKey['public_key']),
    );

    final parsed = ParsedJws.parse(
      directoryToken,
      expectedType: directoryTokenType,
    );

    final key = resolveKey(parsed.kid, 'directory');

    final revokedIssuers = _strings(revocationClaims['revoked_issuer_kids']);

    if (revokedIssuers.contains(parsed.kid)) {
      _invalid('Directory issuer revoked');
    }

    final claims = await parsed.verify(
      trustedKid: parsed.kid,
      trustedPublicKey: _string(key['public_key']),
    );

    _fields(claims, {
      'schema_version',
      'issuer',
      'version',
      'issued_at_ms',
      'expires_at_ms',
      'boundary_dataset_version',
      'teams',
    });

    if (claims['schema_version'] is! int ||
        claims['schema_version'] != 1 ||
        claims['issuer'] != 'rescuelink-authority') {
      _invalid('Invalid directory schema');
    }

    final version = _number(claims['version']);
    final issued = _number(claims['issued_at_ms']);
    final expires = _number(claims['expires_at_ms']);

    if (version == 0 || issued > now || expires <= issued || now >= expires) {
      _invalid('Invalid directory validity');
    }

    if (issued < _number(key['not_before_ms']) ||
        expires > _number(key['expires_at_ms'])) {
      _invalid('Directory exceeds issuer key validity');
    }

    final previous = state.directory;

    if (previous != null &&
        (version < previous.version ||
            (version == previous.version &&
                directoryToken != previous.token))) {
      _invalid('Directory rollback or conflict');
    }

    if (_string(claims['boundary_dataset_version']) !=
        _string(boundaryDatasetVersion)) {
      _invalid('Boundary dataset mismatch');
    }

    _string(townshipId);

    final seenTeams = <String>{};
    final seenDevices = <String>{};
    final candidates = <DirectoryCandidate>[];
    final credentialTokens = <String, String>{};

    for (final item in _list(claims['teams'])) {
      final team = _object(item);

      _fields(
        team,
        {
          'team_id',
          'organization_name',
          'coverage_township_ids',
          'availability',
          'availability_reported_at_ms',
          'devices',
        },
        optional: {'resources'},
      );

      final teamId = _identifier(
        team['team_id'],
        r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
      );

      if (!seenTeams.add(teamId)) {
        _invalid('Duplicate directory team');
      }

      final organization = _string(team['organization_name']);

      final coverage = _strings(team['coverage_township_ids']);

      if (coverage.isEmpty) {
        _invalid('Empty township coverage');
      }

      if (team.containsKey('resources')) {
        _strings(team['resources']);
      }

      var availability = _string(team['availability']);

      if (!{'available', 'unavailable', 'unknown'}.contains(availability)) {
        _invalid('Invalid availability');
      }

      final reported = team['availability_reported_at_ms'];

      if (reported == null) {
        if (availability != 'unknown') {
          _invalid('Missing availability timestamp');
        }
      } else {
        final reportedAt = _number(reported);

        if (reportedAt > issued) {
          _invalid('Future availability timestamp');
        }

        if (now - reportedAt >= availabilityLifetimeMs) {
          availability = 'unknown';
        }
      }

      for (final item in _list(team['devices'])) {
        final device = _object(item);

        _fields(device, {'device_id', 'credential_jws'});

        final deviceId = _identifier(device['device_id'], r'^[0-9a-f]{64}$');

        if (!seenDevices.add(deviceId)) {
          _invalid('Duplicate directory device');
        }

        final credentialToken = _string(device['credential_jws']);

        if (!coverage.contains(townshipId)) {
          continue;
        }

        VerifiedCredential credential;

        try {
          credential = await verifier.verifyCredential(
            credentialToken,
            expectedDeviceId: deviceId,
            expectedTeamId: teamId,
            townshipId: townshipId,
            permission: 'sos:receive',
          );
        } on FormatException {
          // An invalid or revoked device is not eligible.
          continue;
        }

        if (credential.organizationName != organization ||
            credential.coverage.length != coverage.length ||
            !credential.coverage.containsAll(coverage)) {
          continue;
        }

        credentialTokens[deviceId] = credentialToken;

        candidates.add(
          DirectoryCandidate(
            credential: credential,
            availability: availability,
          ),
        );
      }
    }

    final checkedAt = _clock();

    if (checkedAt < now ||
        checkedAt >= expires ||
        checkedAt >= _number(trustClaims['expires_at_ms']) ||
        checkedAt >= _number(revocationClaims['expires_at_ms']) ||
        checkedAt >= _number(key['expires_at_ms']) ||
        checkedAt >= _number(revocationKey['expires_at_ms'])) {
      _invalid('Directory security data expired');
    }

    // Revalidate credentials against current security data.
    final eligible = <DirectoryCandidate>[];

    for (final candidate in candidates) {
      final previous = candidate.credential;

      try {
        final verified = await verifier.verifyCredential(
          credentialTokens[previous.deviceId]!,
          expectedDeviceId: previous.deviceId,
          expectedTeamId: previous.teamId,
          townshipId: townshipId,
          permission: 'sos:receive',
        );

        eligible.add(
          DirectoryCandidate(
            credential: verified,
            availability: candidate.availability,
          ),
        );
      } on FormatException {
        continue;
      }
    }

    final finishedAt = _clock();

    if (finishedAt < checkedAt ||
        finishedAt >= expires ||
        finishedAt >= _number(trustClaims['expires_at_ms']) ||
        finishedAt >= _number(revocationClaims['expires_at_ms']) ||
        finishedAt >= _number(key['expires_at_ms']) ||
        finishedAt >= _number(revocationKey['expires_at_ms'])) {
      _invalid('Directory security data expired during matching');
    }

    eligible.removeWhere(
      (candidate) => candidate.credential.expiresAtMs <= finishedAt,
    );

    return DirectoryResult(
      version: version,
      expiresAtMs: expires,
      candidates: eligible,
    );
  }
}
