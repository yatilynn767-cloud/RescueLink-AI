import 'package:crypto/crypto.dart' as crypto;

import 'jws_verifier.dart';

typedef SecurityJson = Map<String, dynamic>;

const _day = 86400000;
const _issuer = 'rescuelink-authority';

const _permissions = {
  'sos:receive',
  'sos:acknowledge',
  'sos:on_the_way',
  'sos:rescued',
};

const _snapshotFields = {
  'schema_version',
  'issuer',
  'version',
  'issued_at_ms',
  'expires_at_ms',
};

const _revocationFields = {
  'revoked_credentials',
  'revoked_devices',
  'revoked_issuer_kids',
  'revoked_teams',
  'suspended_teams',
};

Never _reject(String reason) {
  throw FormatException(reason);
}

void _fields(SecurityJson json, Set<String> expected) {
  if (json.length != expected.length || !json.keys.every(expected.contains)) {
    _reject('Invalid security claims fields');
  }
}

String _text(Object? value) {
  if (value is! String ||
      value.isEmpty ||
      value.trim() != value ||
      value.runes.any(
        (c) => c < 32 || (c >= 127 && c <= 159) || (c >= 0xD800 && c <= 0xDFFF),
      )) {
    _reject('Invalid security text');
  }

  return value;
}

String _pattern(Object? value, String pattern) {
  final text = _text(value);

  if (!RegExp(pattern).hasMatch(text)) {
    _reject('Invalid security identifier');
  }

  return text;
}

String _uuid(Object? value) => _pattern(
  value,
  r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
);

String _kid(Object? value) => _pattern(value, r'^[A-Za-z0-9_-]{1,128}$');

String _deviceId(Object? value) => _pattern(value, r'^[0-9a-f]{64}$');

String _publicKey(Object? value) {
  final key = _text(value);
  decodeJwsBase64(key, expectedLength: 32);
  return key;
}

int _integer(Object? value) {
  if (value is! int || value < 0) {
    _reject('Invalid security integer');
  }

  return value;
}

Set<String> _stringSet(
  Object? value,
  String Function(Object?) validate, {
  bool allowEmpty = true,
}) {
  if (value is! List || (!allowEmpty && value.isEmpty)) {
    _reject('Invalid security list');
  }

  final result = <String>{};

  for (final item in value) {
    if (!result.add(validate(item))) {
      _reject('Duplicate security list value');
    }
  }

  return result;
}

void _common(SecurityJson claims) {
  if (claims['schema_version'] is! int ||
      claims['schema_version'] != 1 ||
      claims['issuer'] != _issuer) {
    _reject('Invalid schema or issuer');
  }
}

void _validity(SecurityJson claims, int now, int maximumLifetime) {
  final issued = _integer(claims['issued_at_ms']);
  final expires = _integer(claims['expires_at_ms']);

  if (issued > now ||
      expires <= issued ||
      now >= expires ||
      expires - issued > maximumLifetime) {
    _reject('Invalid or expired security claims');
  }
}

int _version(SecurityJson claims) {
  final version = _integer(claims['version']);

  if (version == 0) {
    _reject('Invalid snapshot version');
  }

  return version;
}

class _VerifiedSnapshot {
  const _VerifiedSnapshot(this.token, this.claims, this.signingKid);

  final String token;
  final SecurityJson claims;
  final String signingKid;

  int get version => _version(claims);
}

class VerifiedCredential {
  VerifiedCredential._({
    required this.credentialId,
    required this.teamId,
    required this.deviceId,
    required this.organizationName,
    required this.signingPublicKey,
    required this.exchangePublicKey,
    required this.expiresAtMs,
    required Set<String> permissions,
    required Set<String> coverage,
  }) : permissions = Set.unmodifiable(permissions),
       coverage = Set.unmodifiable(coverage);

  final String credentialId;
  final String teamId;
  final String deviceId;
  final String organizationName;
  final String signingPublicKey;
  final String exchangePublicKey;
  final int expiresAtMs;

  final Set<String> permissions;
  final Set<String> coverage;
}

class OfflineSecurityVerifier {
  OfflineSecurityVerifier({
    required String rootKid,
    required String rootPublicKey,
    int Function()? clock,
  }) : rootKid = _kid(rootKid),
       rootPublicKey = _publicKey(rootPublicKey),
       _clock = clock ?? (() => DateTime.now().millisecondsSinceEpoch);

  final String rootKid;
  final String rootPublicKey;
  final int Function() _clock;

  _VerifiedSnapshot? _trust;
  _VerifiedSnapshot? _revocations;

  Future<void> _queue = Future<void>.value();

  int _lastTime = 0;

  int? get trustVersion => _trust?.version;
  int? get revocationVersion => _revocations?.version;

  int _now() {
    final now = _integer(_clock());

    if (now < _lastTime) {
      _reject('Clock rollback detected');
    }

    _lastTime = now;
    return now;
  }

  Future<T> _serialized<T>(Future<T> Function() operation) {
    final result = _queue.then((_) => operation());

    _queue = result.then<void>(
      (_) {},
      onError: (Object error, StackTrace stack) {},
    );

    return result;
  }

  void _checkVersion(_VerifiedSnapshot incoming, _VerifiedSnapshot? current) {
    if (current == null) return;

    if (incoming.version < current.version) {
      _reject('Snapshot rollback detected');
    }

    if (incoming.version == current.version &&
        incoming.token != current.token) {
      _reject('Conflicting snapshot version');
    }
  }

  Future<void> installTrust(String token) => _serialized(() async {
    final claims = await ParsedJws.parse(
      token,
      expectedType: trustTokenType,
    ).verify(trustedKid: rootKid, trustedPublicKey: rootPublicKey);

    _fields(claims, {..._snapshotFields, 'keys'});

    _common(claims);
    _version(claims);
    _validity(claims, _now(), 90 * _day);

    final keys = claims['keys'];

    if (keys is! List) {
      _reject('Invalid operational keys');
    }

    final seenKids = <String>{rootKid};
    final seenKeys = <String>{rootPublicKey};

    for (final item in keys) {
      if (item is! SecurityJson) {
        _reject('Invalid operational key');
      }

      _fields(item, {
        'kid',
        'purpose',
        'public_key',
        'not_before_ms',
        'expires_at_ms',
      });

      final kid = _kid(item['kid']);
      final key = _publicKey(item['public_key']);

      if (!seenKids.add(kid) || !seenKeys.add(key)) {
        _reject('Operational key reuse');
      }

      if (!{
        'credential',
        'revocation',
        'directory',
      }.contains(item['purpose'])) {
        _reject('Invalid key purpose');
      }

      if (_integer(item['expires_at_ms']) <= _integer(item['not_before_ms'])) {
        _reject('Invalid operational key lifetime');
      }
    }

    final incoming = _VerifiedSnapshot(token, claims, rootKid);

    _checkVersion(incoming, _trust);
    _trust = incoming;
  });

  SecurityJson _resolveKey(String kid, String purpose, int now) {
    final trust = _trust;

    if (trust == null) {
      _reject('Trust bundle unavailable');
    }

    _validity(trust.claims, now, 90 * _day);

    for (final item in trust.claims['keys'] as List) {
      final key = item as SecurityJson;

      if (key['kid'] != kid) continue;

      if (key['purpose'] != purpose ||
          now < _integer(key['not_before_ms']) ||
          now >= _integer(key['expires_at_ms'])) {
        _reject('Operational key unavailable');
      }

      return key;
    }

    _reject('Unknown operational key');
  }

  void _checkIssuerValidity(SecurityJson claims, SecurityJson key) {
    final issued = _integer(claims['issued_at_ms']);
    final expires = _integer(claims['expires_at_ms']);
    final keyStart = _integer(key['not_before_ms']);
    final keyEnd = _integer(key['expires_at_ms']);

    if (issued < keyStart || expires > keyEnd) {
      _reject('Claims exceed issuer key validity');
    }
  }

  Future<void> installRevocations(String token) => _serialized(() async {
    final parsed = ParsedJws.parse(token, expectedType: revocationTokenType);

    final key = _resolveKey(parsed.kid, 'revocation', _now());

    final claims = await parsed.verify(
      trustedKid: parsed.kid,
      trustedPublicKey: key['public_key'] as String,
    );

    _fields(claims, {..._snapshotFields, ..._revocationFields});

    _common(claims);
    _version(claims);

    final now = _now();

    _validity(claims, now, 7 * _day);
    _checkIssuerValidity(claims, key);
    _resolveKey(parsed.kid, 'revocation', now);

    _stringSet(claims['revoked_credentials'], _uuid);
    _stringSet(claims['revoked_devices'], _deviceId);

    final revokedIssuers = _stringSet(claims['revoked_issuer_kids'], _kid);

    final revokedTeams = _stringSet(claims['revoked_teams'], _uuid);

    final suspendedTeams = _stringSet(claims['suspended_teams'], _uuid);

    if (revokedIssuers.contains(parsed.kid) ||
        revokedTeams.intersection(suspendedTeams).isNotEmpty) {
      _reject('Invalid revocation snapshot');
    }

    final incoming = _VerifiedSnapshot(token, claims, parsed.kid);

    _checkVersion(incoming, _revocations);

    final previous = _revocations;

    if (previous != null) {
      for (final field in _revocationFields) {
        if (field == 'suspended_teams') continue;

        final oldValues = (previous.claims[field] as List).toSet();

        final newValues = (claims[field] as List).toSet();

        if (!newValues.containsAll(oldValues)) {
          _reject('Permanent revocation removed');
        }
      }
    }

    _revocations = incoming;
  });

  Future<VerifiedCredential> verifyCredential(
    String token, {
    required String expectedDeviceId,
    required String expectedTeamId,
    required String townshipId,
    required String permission,
  }) => _serialized(() async {
    final revocations = _revocations;

    if (revocations == null) {
      _reject('Revocation snapshot unavailable');
    }

    final now = _now();

    _validity(revocations.claims, now, 7 * _day);

    final revocationKey = _resolveKey(
      revocations.signingKid,
      'revocation',
      now,
    );

    // Recheck the cached snapshot under the current trust bundle.
    await ParsedJws.parse(
      revocations.token,
      expectedType: revocationTokenType,
    ).verify(
      trustedKid: revocations.signingKid,
      trustedPublicKey: revocationKey['public_key'] as String,
    );

    final parsed = ParsedJws.parse(token, expectedType: credentialTokenType);

    final key = _resolveKey(parsed.kid, 'credential', now);

    final claims = await parsed.verify(
      trustedKid: parsed.kid,
      trustedPublicKey: key['public_key'] as String,
    );

    _fields(claims, {
      'schema_version',
      'issuer',
      'credential_id',
      'team_id',
      'organization_name',
      'device_id',
      'device_public_keys',
      'coverage_township_ids',
      'permissions',
      'issued_at_ms',
      'not_before_ms',
      'expires_at_ms',
    });

    _common(claims);

    final checkedAt = _now();

    _validity(claims, checkedAt, 7 * _day);
    _validity(revocations.claims, checkedAt, 7 * _day);

    _resolveKey(parsed.kid, 'credential', checkedAt);

    _resolveKey(revocations.signingKid, 'revocation', checkedAt);

    _checkIssuerValidity(claims, key);

    final notBefore = _integer(claims['not_before_ms']);
    final expires = _integer(claims['expires_at_ms']);

    if (notBefore > checkedAt || notBefore >= expires) {
      _reject('Credential not yet valid');
    }

    final credentialId = _uuid(claims['credential_id']);
    final teamId = _uuid(claims['team_id']);
    final deviceId = _deviceId(claims['device_id']);

    if (teamId != _uuid(expectedTeamId) ||
        deviceId != _deviceId(expectedDeviceId)) {
      _reject('Credential identity mismatch');
    }

    final publicKeys = claims['device_public_keys'];

    if (publicKeys is! SecurityJson) {
      _reject('Invalid device public keys');
    }

    _fields(publicKeys, {'s', 'x'});

    final signingKey = _publicKey(publicKeys['s']);
    final exchangeKey = _publicKey(publicKeys['x']);

    final fingerprint = crypto.sha256.convert([
      ...decodeJwsBase64(signingKey),
      ...decodeJwsBase64(exchangeKey),
    ]).toString();

    if (fingerprint != deviceId) {
      _reject('Invalid device fingerprint');
    }

    final permissions = _stringSet(
      claims['permissions'],
      _text,
      allowEmpty: false,
    );

    if (!_permissions.containsAll(permissions) ||
        !permissions.contains(permission)) {
      _reject('Permission denied');
    }

    final coverage = _stringSet(
      claims['coverage_township_ids'],
      _text,
      allowEmpty: false,
    );

    if (!coverage.contains(_text(townshipId))) {
      _reject('Township outside approved coverage');
    }

    final revoked = revocations.claims;

    bool contains(String field, String value) =>
        (revoked[field] as List).contains(value);

    if (contains('revoked_credentials', credentialId) ||
        contains('revoked_devices', deviceId) ||
        contains('revoked_issuer_kids', parsed.kid) ||
        contains('revoked_issuer_kids', revocations.signingKid) ||
        contains('revoked_teams', teamId) ||
        contains('suspended_teams', teamId)) {
      _reject('Credential revoked or suspended');
    }

    return VerifiedCredential._(
      credentialId: credentialId,
      teamId: teamId,
      deviceId: deviceId,
      organizationName: _text(claims['organization_name']),
      signingPublicKey: signingKey,
      exchangePublicKey: exchangeKey,
      expiresAtMs: expires,
      permissions: permissions,
      coverage: coverage,
    );
  });
}
