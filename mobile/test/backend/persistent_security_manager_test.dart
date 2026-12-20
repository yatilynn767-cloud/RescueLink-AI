import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/persistent_security_manager.dart';
import 'package:rescuelink/backend/security_verifier.dart';
import 'package:rescuelink/backend/snapshot_storage.dart';

typedef Json = Map<String, dynamic>;

class MemorySnapshotStorage implements SnapshotStorage {
  SnapshotState? saved;

  bool failWrites = false;

  @override
  Future<SnapshotState?> read() async => saved;

  @override
  Future<void> write(SnapshotState state) async {
    if (failWrites) {
      throw StateError('Simulated storage failure');
    }

    saved?.validateSuccessor(state);

    saved = SnapshotState.fromJson(
      jsonDecode(jsonEncode(state.toJson())) as Json,
    );
  }
}

void main() {
  late Json fixture;
  late Json root;
  late Json trust;
  late Json revocations;
  late Json credential;
  late Json claims;

  late MemorySnapshotStorage storage;
  late PersistentSecurityManager manager;
  late int now;

  setUpAll(() {
    fixture =
        jsonDecode(
              File(
                '../backend/tests/fixtures/offline_vectors.json',
              ).readAsStringSync(),
            )
            as Json;

    expect(fixture['test_only'], isTrue);

    root = fixture['root'] as Json;
    trust = fixture['trust'] as Json;
    revocations = fixture['revocation'] as Json;
    credential = fixture['credential'] as Json;
    claims = credential['expected_payload'] as Json;
  });

  PersistentSecurityManager createManager() => PersistentSecurityManager(
    rootKid: root['kid'] as String,
    rootPublicKey: root['public_key'] as String,
    storage: storage,
    clock: () => now,
  );

  setUp(() {
    now = fixture['verification_time_ms'] as int;

    storage = MemorySnapshotStorage();
    manager = createManager();
  });

  Future<void> install({String? trustToken, String? revocationToken}) =>
      manager.installSnapshots(
        trustToken: trustToken ?? trust['jws'] as String,
        revocationToken: revocationToken ?? revocations['jws'] as String,
        trustEtag: '"trust-2"',
        revocationEtag: '"revocations-1"',
      );

  Future<void> prepare() async {
    await manager.initialize();
    await install();
  }

  Future<VerifiedCredential> verify() => manager.verifyCredential(
    credential['jws'] as String,
    expectedDeviceId: claims['device_id'] as String,
    expectedTeamId: claims['team_id'] as String,
    townshipId: 'TEST-TOWNSHIP-001',
    permission: 'sos:receive',
  );

  test('Initialize empty security storage', () async {
    await manager.initialize();

    final state = await manager.currentState();

    expect(state.trust, isNull);
    expect(state.revocations, isNull);
    expect(state.authority, manager.authority);
    expect(storage.saved, isNotNull);
  });

  test('Reject verification before initialization', () async {
    await expectLater(verify(), throwsStateError);
  });

  test('Missing snapshots fail closed', () async {
    await manager.initialize();

    await expectLater(verify(), throwsFormatException);
  });

  test('Persist verified snapshot pair', () async {
    await prepare();

    expect(storage.saved?.trust?.version, 2);
    expect(storage.saved?.revocations?.version, 1);
    expect(storage.saved?.trust?.etag, '"trust-2"');
  });

  test('Credential verifies after simulated restart', () async {
    await prepare();

    manager = createManager();
    await manager.initialize();

    final result = await verify();

    expect(result.deviceId, claims['device_id']);
    expect(result.teamId, claims['team_id']);
  });

  test('Reject trust rollback after restart', () async {
    await prepare();

    manager = createManager();
    await manager.initialize();

    await expectLater(
      install(trustToken: trust['rollback_jws'] as String),
      throwsFormatException,
    );

    expect(storage.saved?.trust?.version, 2);
  });

  test('Persist revocation across restart', () async {
    await prepare();

    await install(revocationToken: revocations['revoked_jws'] as String);

    manager = createManager();
    await manager.initialize();

    await expectLater(verify(), throwsFormatException);

    expect(storage.saved?.revocations?.version, 2);
  });

  test('Reject revocation rollback after restart', () async {
    await prepare();

    await install(revocationToken: revocations['revoked_jws'] as String);

    manager = createManager();
    await manager.initialize();

    await expectLater(install(), throwsFormatException);

    expect(storage.saved?.revocations?.version, 2);
  });

  test('Reject stored version inconsistent with JWS', () async {
    await prepare();

    final previous = storage.saved!;

    storage.saved = SnapshotState(
      authority: previous.authority,
      lastTimeMs: previous.lastTimeMs,
      trust: SnapshotRecord(token: previous.trust!.token, version: 999),
      revocations: previous.revocations,
    );

    manager = createManager();

    await expectLater(manager.initialize(), throwsFormatException);

    await expectLater(verify(), throwsStateError);
  });

  test('Reject corrupted cached signature', () async {
    await prepare();

    final previous = storage.saved!;

    final negative = fixture['negative_cases'] as Json;

    storage.saved = SnapshotState(
      authority: previous.authority,
      lastTimeMs: previous.lastTimeMs,
      trust: SnapshotRecord(
        token: negative['tampered_trust_jws'] as String,
        version: previous.trust!.version,
      ),
      revocations: previous.revocations,
    );

    manager = createManager();

    await expectLater(manager.initialize(), throwsFormatException);
  });

  test('Reject cached authority mismatch', () async {
    await prepare();

    final previous = storage.saved!;

    storage.saved = SnapshotState(
      authority: 'incorrect-authority',
      lastTimeMs: previous.lastTimeMs,
      trust: previous.trust,
      revocations: previous.revocations,
    );

    manager = createManager();

    await expectLater(manager.initialize(), throwsFormatException);
  });

  test('Reject clock rollback after restart', () async {
    await prepare();

    now -= 1;

    manager = createManager();

    await expectLater(manager.initialize(), throwsFormatException);
  });

  test('Persist verification timestamp', () async {
    await prepare();

    now += 1000;

    await verify();

    expect(storage.saved?.lastTimeMs, now);
  });

  test('Reject expired cache after restart', () async {
    await prepare();

    final payload = revocations['expected_payload'] as Json;

    now = payload['expires_at_ms'] as int;

    manager = createManager();

    await expectLater(manager.initialize(), throwsFormatException);
  });

  test('Failed write does not publish new snapshot', () async {
    await prepare();

    storage.failWrites = true;

    await expectLater(
      install(revocationToken: revocations['revoked_jws'] as String),
      throwsStateError,
    );

    expect(storage.saved?.revocations?.version, 1);

    await expectLater(verify(), throwsStateError);
  });

  test('Failed timestamp write blocks authorization', () async {
    await prepare();

    storage.failWrites = true;

    await expectLater(verify(), throwsStateError);

    await expectLater(verify(), throwsStateError);
  });

  test('Invalid update preserves verified state', () async {
    await prepare();

    final negative = fixture['negative_cases'] as Json;

    await expectLater(
      install(trustToken: negative['tampered_trust_jws'] as String),
      throwsFormatException,
    );

    expect(storage.saved?.trust?.version, 2);

    expect((await verify()).deviceId, claims['device_id']);
  });

  test('Concurrent updates preserve latest version', () async {
    await prepare();

    final newer = install(
      revocationToken: revocations['revoked_jws'] as String,
    );

    final older = install();

    final rejected = expectLater(older, throwsFormatException);

    await newer;
    await rejected;

    expect(storage.saved?.revocations?.version, 2);
  });
}
