import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class SnapshotRecord {
  SnapshotRecord({required this.token, required this.version, this.etag}) {
    if (version <= 0 ||
        token.length > 1024 * 1024 ||
        !RegExp(
          r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$',
        ).hasMatch(token)) {
      throw const FormatException('Invalid snapshot record');
    }

    final tag = etag;

    if (tag != null &&
        (tag.length > 512 || !RegExp(r'^(W/)?"[!#-~]*"$').hasMatch(tag))) {
      throw const FormatException('Invalid snapshot ETag');
    }
  }

  final String token;
  final int version;
  final String? etag;

  factory SnapshotRecord.fromJson(Map<String, dynamic> json) {
    final token = json['token'];
    final version = json['version'];
    final etag = json['etag'];

    if (token is! String ||
        version is! int ||
        (etag != null && etag is! String)) {
      throw const FormatException('Invalid stored snapshot');
    }

    return SnapshotRecord(
      token: token,
      version: version,
      etag: etag as String?,
    );
  }

  Map<String, dynamic> toJson() => {
    'token': token,
    'version': version,
    'etag': etag,
  };
}

class SnapshotState {
  SnapshotState({
    required this.authority,
    required this.lastTimeMs,
    this.trust,
    this.revocations,
    this.directory,
  }) {
    if (authority.isEmpty || lastTimeMs < 0) {
      throw const FormatException('Invalid security state');
    }

    if (trust == null && (revocations != null || directory != null)) {
      throw const FormatException('Missing trust snapshot');
    }
  }

  final String authority;
  final int lastTimeMs;

  final SnapshotRecord? trust;
  final SnapshotRecord? revocations;
  final SnapshotRecord? directory;

  factory SnapshotState.fromJson(Map<String, dynamic> json) {
    final authority = json['authority'];
    final time = json['last_time_ms'];

    if (json['schema_version'] != 1 || authority is! String || time is! int) {
      throw const FormatException('Invalid security state');
    }

    SnapshotRecord? readRecord(String name) {
      final value = json[name];

      if (value == null) return null;

      if (value is! Map<String, dynamic>) {
        throw const FormatException('Invalid snapshot data');
      }

      return SnapshotRecord.fromJson(value);
    }

    return SnapshotState(
      authority: authority,
      lastTimeMs: time,
      trust: readRecord('trust'),
      revocations: readRecord('revocations'),
      directory: readRecord('directory'),
    );
  }

  Map<String, dynamic> toJson() => {
    'schema_version': 1,
    'authority': authority,
    'last_time_ms': lastTimeMs,
    'trust': trust?.toJson(),
    'revocations': revocations?.toJson(),
    'directory': directory?.toJson(),
  };

  void validateSuccessor(SnapshotState next) {
    if (authority != next.authority) {
      throw const FormatException('Authority mismatch');
    }

    if (next.lastTimeMs < lastTimeMs) {
      throw const FormatException('Clock rollback');
    }

    void check(SnapshotRecord? previous, SnapshotRecord? incoming) {
      if (previous == null) return;

      if (incoming == null || incoming.version < previous.version) {
        throw const FormatException('Snapshot rollback');
      }

      if (incoming.version == previous.version &&
          incoming.token != previous.token) {
        throw const FormatException('Snapshot conflict');
      }
    }

    check(trust, next.trust);
    check(revocations, next.revocations);
    check(directory, next.directory);
  }
}

abstract interface class SnapshotStorage {
  Future<SnapshotState?> read();

  Future<void> write(SnapshotState state);
}

class SecureSnapshotStorage implements SnapshotStorage {
  SecureSnapshotStorage({
    required this.authority,
    this._storage = const FlutterSecureStorage(),
  });

  final String authority;
  final FlutterSecureStorage _storage;

  static const key = 'rescuelink-security-snapshots-v1';

  Future<void> _queue = Future<void>.value();

  Future<T> _serialized<T>(Future<T> Function() operation) {
    final result = _queue.then((_) => operation());

    _queue = result.then<void>(
      (_) {},
      onError: (Object error, StackTrace stack) {},
    );

    return result;
  }

  Future<SnapshotState?> _read() async {
    final raw = await _storage.read(key: key);

    if (raw == null) return null;

    if (raw.length > 4 * 1024 * 1024) {
      throw const FormatException('Security cache too large');
    }

    final decoded = jsonDecode(raw);

    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Invalid security cache');
    }

    final state = SnapshotState.fromJson(decoded);

    if (state.authority != authority) {
      throw const FormatException('Cached authority mismatch');
    }

    return state;
  }

  @override
  Future<SnapshotState?> read() => _serialized(_read);

  @override
  Future<void> write(SnapshotState state) => _serialized(() async {
    if (state.authority != authority) {
      throw const FormatException('Authority mismatch');
    }

    final previous = await _read();

    previous?.validateSuccessor(state);

    final encoded = jsonEncode(state.toJson());

    if (encoded.length > 4 * 1024 * 1024) {
      throw const FormatException('Security cache too large');
    }

    await _storage.write(key: key, value: encoded);
  });
}
