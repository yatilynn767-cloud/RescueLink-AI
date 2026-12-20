import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/directory_verifier.dart';
import 'package:rescuelink/backend/persistent_security_manager.dart';
import 'package:rescuelink/backend/snapshot_storage.dart';

typedef Json = Map<String, dynamic>;

String encode64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

void main() {
  late Json fixture;
  late Json root;
  late Json trust;
  late Json revocations;
  late Json directory;
  late SnapshotState state;
  late DirectoryVerifier verifier;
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
    directory = fixture['directory'] as Json;
  });

  setUp(() {
    now = fixture['verification_time_ms'] as int;

    final rootKid = root['kid'] as String;
    final rootKey = root['public_key'] as String;

    state = SnapshotState(
      authority: PersistentSecurityManager.authorityFor(rootKid, rootKey),
      lastTimeMs: now,
      trust: SnapshotRecord(token: trust['jws'] as String, version: 2),
      revocations: SnapshotRecord(
        token: revocations['jws'] as String,
        version: 1,
      ),
    );

    verifier = DirectoryVerifier(
      rootKid: rootKid,
      rootPublicKey: rootKey,
      clock: () => now,
    );
  });

  Json payload() =>
      jsonDecode(jsonEncode(directory['expected_payload'])) as Json;

  Future<String> signDirectory(Json claims) async {
    final key = await Ed25519().newKeyPairFromSeed(List.filled(32, 4));

    final header = encode64(
      utf8.encode(
        jsonEncode({
          'alg': 'Ed25519',
          'kid': 'test-directory-01',
          'typ': 'rescuelink-team-directory+jws',
        }),
      ),
    );

    final body = encode64(utf8.encode(jsonEncode(claims)));

    final input = '$header.$body';

    final signature = await Ed25519().sign(ascii.encode(input), keyPair: key);

    return '$input.${encode64(signature.bytes)}';
  }

  Future<DirectoryResult> verify({
    String? token,
    String township = 'TEST-TOWNSHIP-001',
    String boundary = 'test-v1',
  }) => verifier.verify(
    state: state,
    directoryToken: token ?? directory['jws'] as String,
    boundaryDatasetVersion: boundary,
    townshipId: township,
  );

  test('Verify Python-generated directory', () async {
    final result = await verify();

    expect(result.version, 1);
    expect(result.candidates.length, 1);
    expect(result.candidates.single.availability, 'available');
  });

  test('Embedded credential is verified', () async {
    final result = await verify();

    final credential = result.candidates.single.credential;

    expect(credential.permissions, contains('sos:receive'));

    expect(credential.coverage, contains('TEST-TOWNSHIP-001'));
  });

  test('Reject mismatched boundary dataset', () async {
    await expectLater(
      verify(boundary: 'unknown-version'),
      throwsFormatException,
    );
  });

  test('Unknown township has no candidates', () async {
    final result = await verify(township: 'UNKNOWN-TOWNSHIP');

    expect(result.candidates, isEmpty);
  });

  test('Reject tampered directory signature', () async {
    final token = directory['jws'] as String;
    final parts = token.split('.');

    final signature = parts[2];

    parts[2] = '${signature[0] == 'A' ? 'B' : 'A'}${signature.substring(1)}';

    await expectLater(verify(token: parts.join('.')), throwsFormatException);
  });

  test('Reject expired directory', () async {
    now = payload()['expires_at_ms'] as int;

    await expectLater(verify(), throwsFormatException);
  });

  test('Revoked credential is not eligible', () async {
    state = SnapshotState(
      authority: state.authority,
      lastTimeMs: now,
      trust: state.trust,
      revocations: SnapshotRecord(
        token: revocations['revoked_jws'] as String,
        version: 2,
      ),
    );

    final result = await verify();

    expect(result.candidates, isEmpty);
  });

  test('Reject duplicate team', () async {
    final claims = payload();
    final teams = claims['teams'] as List;

    teams.add(teams.first);

    await expectLater(
      verify(token: await signDirectory(claims)),
      throwsFormatException,
    );
  });

  test('Reject duplicate device', () async {
    final claims = payload();
    final team = (claims['teams'] as List).first as Json;
    final devices = team['devices'] as List;

    devices.add(devices.first);

    await expectLater(
      verify(token: await signDirectory(claims)),
      throwsFormatException,
    );
  });

  test('Reject future availability timestamp', () async {
    final claims = payload();
    final team = (claims['teams'] as List).first as Json;

    team['availability_reported_at_ms'] = now + 1;

    await expectLater(
      verify(token: await signDirectory(claims)),
      throwsFormatException,
    );
  });

  test('Stale availability becomes unknown', () async {
    final claims = payload();
    final team = (claims['teams'] as List).first as Json;

    team['availability_reported_at_ms'] = now - 86400000;

    final result = await verify(token: await signDirectory(claims));

    expect(result.candidates.single.availability, 'unknown');
  });

  test('Incorrect device binding is excluded', () async {
    final claims = payload();
    final team = (claims['teams'] as List).first as Json;
    final device = (team['devices'] as List).first as Json;

    device['device_id'] = List.filled(64, 'a').join();

    final result = await verify(token: await signDirectory(claims));

    expect(result.candidates, isEmpty);
  });

  test('Incorrect organization binding is excluded', () async {
    final claims = payload();
    final team = (claims['teams'] as List).first as Json;

    team['organization_name'] = 'Different organization';

    final result = await verify(token: await signDirectory(claims));

    expect(result.candidates, isEmpty);
  });

  test('Reject directory rollback', () async {
    final claims = payload();
    claims['version'] = 2;

    state = SnapshotState(
      authority: state.authority,
      lastTimeMs: now,
      trust: state.trust,
      revocations: state.revocations,
      directory: SnapshotRecord(token: await signDirectory(claims), version: 2),
    );

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject conflicting directory version', () async {
    state = SnapshotState(
      authority: state.authority,
      lastTimeMs: now,
      trust: state.trust,
      revocations: state.revocations,
      directory: SnapshotRecord(token: directory['jws'] as String, version: 1),
    );

    final claims = payload();
    claims['teams'] = [];

    await expectLater(
      verify(token: await signDirectory(claims)),
      throwsFormatException,
    );
  });

  test('Missing trust and revocations fail closed', () async {
    state = SnapshotState(authority: state.authority, lastTimeMs: now);

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject clock rollback', () async {
    now -= 1;

    await expectLater(verify(), throwsFormatException);
  });
}
