import 'package:crypto/crypto.dart' as crypto;

import 'jws_verifier.dart';
import 'security_verifier.dart';
import 'snapshot_storage.dart';

class PersistentSecurityManager {
  PersistentSecurityManager({
    required this.rootKid,
    required this.rootPublicKey,
    required this.storage,
    int Function()? clock,
  }) : _clock = clock ?? (() => DateTime.now().millisecondsSinceEpoch);

  final String rootKid;
  final String rootPublicKey;
  final SnapshotStorage storage;
  final int Function() _clock;

  SnapshotState? _state;
  OfflineSecurityVerifier? _verifier;

  bool _initialized = false;

  Future<void> _queue = Future<void>.value();

  static String authorityFor(String kid, String publicKey) {
    final bytes = decodeJwsBase64(publicKey, expectedLength: 32);

    return '$kid:${crypto.sha256.convert(bytes)}';
  }

  String get authority => authorityFor(rootKid, rootPublicKey);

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

    if (now < minimum || now < 0) {
      throw const FormatException('Clock rollback');
    }

    return now;
  }

  OfflineSecurityVerifier _newVerifier() => OfflineSecurityVerifier(
    rootKid: rootKid,
    rootPublicKey: rootPublicKey,
    clock: _clock,
  );

  Future<OfflineSecurityVerifier> _restore(SnapshotState state) async {
    if (state.authority != authority) {
      throw const FormatException('Authority mismatch');
    }

    _checkedTime(state.lastTimeMs);

    final verifier = _newVerifier();

    final trust = state.trust;
    final revocations = state.revocations;

    if (trust != null) {
      await verifier.installTrust(trust.token);

      if (verifier.trustVersion != trust.version) {
        throw const FormatException('Stored trust version mismatch');
      }
    }

    if (revocations != null) {
      await verifier.installRevocations(revocations.token);

      if (verifier.revocationVersion != revocations.version) {
        throw const FormatException('Stored revocation version mismatch');
      }
    }

    _checkedTime(state.lastTimeMs);

    return verifier;
  }

  Future<void> initialize() => _serialized(() async {
    _initialized = false;
    _state = null;
    _verifier = null;

    final saved = await storage.read();

    final state =
        saved ??
        SnapshotState(authority: authority, lastTimeMs: _checkedTime(0));

    final verifier = await _restore(state);

    final updated = SnapshotState(
      authority: authority,
      lastTimeMs: _checkedTime(state.lastTimeMs),
      trust: state.trust,
      revocations: state.revocations,
      directory: state.directory,
    );

    await storage.write(updated);

    _state = updated;
    _verifier = verifier;
    _initialized = true;
  });

  SnapshotState _requireState() {
    final state = _state;

    if (!_initialized || state == null || _verifier == null) {
      throw StateError('Security manager not initialized');
    }

    return state;
  }

  Future<void> installSnapshots({
    required String trustToken,
    required String revocationToken,
    String? trustEtag,
    String? revocationEtag,
  }) => _serialized(() async {
    final previous = _requireState();

    _checkedTime(previous.lastTimeMs);

    // Restore existing state to preserve rollback checks.
    final candidate = await _restore(previous);

    await candidate.installTrust(trustToken);

    await candidate.installRevocations(revocationToken);

    final next = SnapshotState(
      authority: authority,
      lastTimeMs: _checkedTime(previous.lastTimeMs),
      trust: SnapshotRecord(
        token: trustToken,
        version: candidate.trustVersion!,
        etag: trustEtag,
      ),
      revocations: SnapshotRecord(
        token: revocationToken,
        version: candidate.revocationVersion!,
        etag: revocationEtag,
      ),
      directory: previous.directory,
    );

    previous.validateSuccessor(next);

    // Do not publish candidate state before persistence.
    try {
      await storage.write(next);
    } catch (_) {
      _initialized = false;
      _verifier = null;
      rethrow;
    }

    _state = next;
    _verifier = candidate;
  });

  Future<SnapshotState> currentState() =>
      _serialized(() async => _requireState());

  Future<VerifiedCredential> verifyCredential(
    String token, {
    required String expectedDeviceId,
    required String expectedTeamId,
    required String townshipId,
    required String permission,
  }) => _serialized(() async {
    final previous = _requireState();

    _checkedTime(previous.lastTimeMs);

    final result = await _verifier!.verifyCredential(
      token,
      expectedDeviceId: expectedDeviceId,
      expectedTeamId: expectedTeamId,
      townshipId: townshipId,
      permission: permission,
    );

    final now = _checkedTime(previous.lastTimeMs);

    if (now >= result.expiresAtMs) {
      throw const FormatException('Credential expired');
    }

    final next = SnapshotState(
      authority: authority,
      lastTimeMs: now,
      trust: previous.trust,
      revocations: previous.revocations,
      directory: previous.directory,
    );

    try {
      await storage.write(next);
    } catch (_) {
      _initialized = false;
      _verifier = null;
      rethrow;
    }

    _state = next;

    return result;
  });
}
