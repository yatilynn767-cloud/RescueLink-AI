import 'dart:convert';

import 'directory_verifier.dart';
import 'jws_verifier.dart';
import 'persistent_security_manager.dart';
import 'security_verifier.dart';
import 'snapshot_download_service.dart';
import 'snapshot_storage.dart';
import 'strict_json.dart';

class SnapshotSyncManager {
  SnapshotSyncManager({
    required this.rootKid,
    required this.rootPublicKey,
    required this.storage,
    required this.downloads,
    int Function()? clock,
  }) : _clock = clock ?? (() => DateTime.now().millisecondsSinceEpoch);

  final String rootKid;
  final String rootPublicKey;
  final SnapshotStorage storage;
  final SnapshotDownloadService downloads;
  final int Function() _clock;

  Future<void> _queue = Future<void>.value();

  bool _storageUnsafe = false;

  SnapshotState? _pendingState;

  void _requireSafeStorage() {
    if (_storageUnsafe) {
      throw StateError(
        'Security storage unavailable; synchronization required',
      );
    }
  }

  Future<void> _commitState(SnapshotState state) async {
    _storageUnsafe = true;
    _pendingState = state;

    await storage.write(state);

    final persisted = await storage.read();

    if (persisted == null ||
        jsonEncode(persisted.toJson()) != jsonEncode(state.toJson())) {
      throw StateError('Security storage read-back mismatch');
    }

    _pendingState = null;
    _storageUnsafe = false;
  }

  String get authority =>
      PersistentSecurityManager.authorityFor(rootKid, rootPublicKey);

  static const _permanentFields = {
    'revoked_credentials',
    'revoked_devices',
    'revoked_issuer_kids',
    'revoked_teams',
  };

  Future<T> _serialized<T>(Future<T> Function() operation) {
    final result = _queue.then((_) => operation());

    _queue = result.then<void>(
      (_) {},
      onError: (Object error, StackTrace stack) {},
    );

    return result;
  }

  int _checkedTime(int minimum) {
    final now = _clock();

    if (now < 0 || now < minimum) {
      throw const FormatException('Clock rollback');
    }

    return now;
  }

  OfflineSecurityVerifier _verifier(int Function() clock) =>
      OfflineSecurityVerifier(
        rootKid: rootKid,
        rootPublicKey: rootPublicKey,
        clock: clock,
      );

  // Only call this after cryptographic verification.
  Map<String, dynamic> _claims(String token) {
    final parts = token.split('.');

    if (parts.length != 3) {
      throw const FormatException('Invalid snapshot');
    }

    return decodeStrictJson(utf8.decode(decodeJwsBase64(parts[1])));
  }

  Future<void> _verifyHistory(SnapshotState previous) async {
    if (previous.authority != authority) {
      throw const FormatException('Authority mismatch');
    }

    _checkedTime(previous.lastTimeMs);

    // Historical verification must never authorize
    // a current rescue operation.
    final verifier = _verifier(() => previous.lastTimeMs);

    final trust = previous.trust;
    final revocations = previous.revocations;

    if (trust != null) {
      await verifier.installTrust(trust.token);

      if (verifier.trustVersion != trust.version) {
        throw const FormatException('Historical trust version mismatch');
      }
    }

    if (revocations != null) {
      await verifier.installRevocations(revocations.token);

      if (verifier.revocationVersion != revocations.version) {
        throw const FormatException('Historical revocation version mismatch');
      }
    }
  }

  void _checkPermanentRevocations(
    SnapshotRecord? previous,
    SnapshotRecord incoming,
  ) {
    if (previous == null) return;

    final oldClaims = _claims(previous.token);
    final newClaims = _claims(incoming.token);

    for (final field in _permanentFields) {
      final oldValues = (oldClaims[field] as List).toSet();
      final newValues = (newClaims[field] as List).toSet();

      if (!newValues.containsAll(oldValues)) {
        throw const FormatException('Permanent revocation removed');
      }
    }
  }

  Future<SnapshotState> synchronize({
    required String boundaryDatasetVersion,
    bool forceRefresh = false,
  }) => _serialized(() async {
    final previous =
        await storage.read() ??
        SnapshotState(authority: authority, lastTimeMs: _checkedTime(0));

    await _verifyHistory(previous);

    final batch = await downloads.downloadAll(
      cached: previous,
      forceRefresh: forceRefresh,
    );

    final startedAt = _checkedTime(previous.lastTimeMs);

    final verifier = _verifier(_clock);

    await verifier.installTrust(batch.trust.token);

    await verifier.installRevocations(batch.revocations.token);

    final trust = SnapshotRecord(
      token: batch.trust.token,
      version: verifier.trustVersion!,
      etag: batch.trust.etag,
    );

    final revocations = SnapshotRecord(
      token: batch.revocations.token,
      version: verifier.revocationVersion!,
      etag: batch.revocations.etag,
    );

    _checkPermanentRevocations(previous.revocations, revocations);

    final candidate = SnapshotState(
      authority: authority,
      lastTimeMs: startedAt,
      trust: trust,
      revocations: revocations,
      directory: previous.directory,
    );

    previous.validateSuccessor(candidate);

    final directoryVerifier = DirectoryVerifier(
      rootKid: rootKid,
      rootPublicKey: rootPublicKey,
      clock: _clock,
    );

    final directory = await directoryVerifier.verify(
      state: candidate,
      directoryToken: batch.directory.token,
      boundaryDatasetVersion: boundaryDatasetVersion,
      // Synchronization validates the directory itself.
      // Township-specific matching happens separately.
      townshipId: '__snapshot_sync_validation__',
    );

    final committedAt = _checkedTime(startedAt);

    final trustClaims = _claims(trust.token);
    final revocationClaims = _claims(revocations.token);

    if (committedAt >= (trustClaims['expires_at_ms'] as int) ||
        committedAt >= (revocationClaims['expires_at_ms'] as int) ||
        committedAt >= directory.expiresAtMs) {
      throw const FormatException('Snapshot expired during synchronization');
    }

    final next = SnapshotState(
      authority: authority,
      lastTimeMs: committedAt,
      trust: trust,
      revocations: revocations,
      directory: SnapshotRecord(
        token: batch.directory.token,
        version: directory.version,
        etag: batch.directory.etag,
      ),
    );

    previous.validateSuccessor(next);

    // A failed write must not permit rollback below a
    // previously verified but uncommitted snapshot.
    _pendingState?.validateSuccessor(next);

    _checkPermanentRevocations(_pendingState?.revocations, revocations);

    await _commitState(next);

    return next;
  });

  Future<DirectoryResult> findCandidates({
    required String boundaryDatasetVersion,
    required String townshipId,
  }) => _serialized(() async {
    _requireSafeStorage();

    final state = await storage.read();

    if (state == null ||
        state.authority != authority ||
        state.directory == null) {
      throw const FormatException('Verified directory unavailable');
    }

    _checkedTime(state.lastTimeMs);

    final verifier = DirectoryVerifier(
      rootKid: rootKid,
      rootPublicKey: rootPublicKey,
      clock: _clock,
    );

    final result = await verifier.verify(
      state: state,
      directoryToken: state.directory!.token,
      boundaryDatasetVersion: boundaryDatasetVersion,
      townshipId: townshipId,
    );

    if (result.version != state.directory!.version) {
      throw const FormatException('Stored directory version mismatch');
    }

    return result;
  });

  Future<VerifiedCredential> verifyCredential(
    String token, {
    required String expectedDeviceId,
    required String expectedTeamId,
    required String townshipId,
    required String permission,
  }) => _serialized(() async {
    _requireSafeStorage();

    // Reload current storage instead of retaining an
    // authorization manager with stale revocations.
    final manager = PersistentSecurityManager(
      rootKid: rootKid,
      rootPublicKey: rootPublicKey,
      storage: storage,
      clock: _clock,
    );

    try {
      await manager.initialize();

      return await manager.verifyCredential(
        token,
        expectedDeviceId: expectedDeviceId,
        expectedTeamId: expectedTeamId,
        townshipId: townshipId,
        permission: permission,
      );
    } on FormatException {
      rethrow;
    } catch (_) {
      // Unexpected storage or authorization infrastructure
      // failures require successful synchronization.
      _storageUnsafe = true;
      rethrow;
    }
  });
}
