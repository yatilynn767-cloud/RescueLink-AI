import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/api_client.dart';
import 'package:rescuelink/backend/snapshot_download_service.dart';
import 'package:rescuelink/backend/snapshot_storage.dart';
import 'package:rescuelink/backend/snapshot_sync_manager.dart';

typedef Json = Map<String, dynamic>;

class TestSnapshotStorage implements SnapshotStorage {
  SnapshotState? saved;
  int writes = 0;
  bool failWrites = false;
  bool discardWrites = false;

  @override
  Future<SnapshotState?> read() async => saved;

  @override
  Future<void> write(SnapshotState state) async {
    if (failWrites) {
      throw StateError('Storage failure');
    }

    if (discardWrites) {
      return;
    }

    saved?.validateSuccessor(state);

    saved = SnapshotState.fromJson(
      jsonDecode(jsonEncode(state.toJson())) as Json,
    );

    writes++;
  }
}

String encode64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Future<String> signSnapshot(String original, Json claims, int seed) async {
  final header = original.split('.').first;
  final body = encode64(utf8.encode(jsonEncode(claims)));

  final input = '$header.$body';

  final key = await Ed25519().newKeyPairFromSeed(List.filled(32, seed));

  final signature = await Ed25519().sign(ascii.encode(input), keyPair: key);

  return '$input.${encode64(signature.bytes)}';
}

void main() {
  late Json fixture;
  late Json root;
  late Json trust;
  late Json revocation;
  late Json directory;
  late Json credential;

  late HttpServer server;
  late ApiClient api;
  late TestSnapshotStorage storage;
  late SnapshotSyncManager manager;

  late Map<String, String> tokens;
  late Map<String, String> fields;

  late int now;
  late int requests;
  late bool unavailable;
  late bool conditional;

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
    revocation = fixture['revocation'] as Json;
    directory = fixture['directory'] as Json;
    credential = fixture['credential'] as Json;
  });

  SnapshotSyncManager createManager() => SnapshotSyncManager(
    rootKid: root['kid'] as String,
    rootPublicKey: root['public_key'] as String,
    storage: storage,
    downloads: SnapshotDownloadService(api: api),
    clock: () => now,
  );

  setUp(() async {
    now = fixture['verification_time_ms'] as int;

    requests = 0;
    unavailable = false;
    conditional = true;

    storage = TestSnapshotStorage();

    tokens = {
      '/api/v1/offline/trust': trust['jws'] as String,
      '/api/v1/offline/revocations': revocation['jws'] as String,
      '/api/v1/offline/team-directory': directory['jws'] as String,
    };

    fields = {
      '/api/v1/offline/trust': 'trust_bundle_jws',
      '/api/v1/offline/revocations': 'revocation_snapshot_jws',
      '/api/v1/offline/team-directory': 'directory_jws',
    };

    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);

    server.listen((request) async {
      requests++;

      final response = request.response;
      final path = request.uri.path;

      if (unavailable) {
        response.statusCode = 503;
        await response.close();
        return;
      }

      final token = tokens[path];

      if (token == null) {
        response.statusCode = 404;
        await response.close();
        return;
      }

      final etag = '"${token.hashCode}"';

      response.headers.set(HttpHeaders.etagHeader, etag);

      if (conditional &&
          request.headers.value(HttpHeaders.ifNoneMatchHeader) == etag) {
        response.statusCode = 304;
        await response.close();
        return;
      }

      response.headers.contentType = ContentType.json;

      response.write(jsonEncode({fields[path]!: token}));

      await response.close();
    });

    api = ApiClient(
      baseUrl: Uri.parse('http://127.0.0.1:${server.port}/api/v1'),
      allowLocalHttp: true,
    );

    manager = createManager();
  });

  tearDown(() async {
    api.close();
    await server.close(force: true);
  });

  Future<SnapshotState> sync({
    bool forceRefresh = false,
    String boundary = 'test-v1',
  }) => manager.synchronize(
    boundaryDatasetVersion: boundary,
    forceRefresh: forceRefresh,
  );

  Future<void> refreshExpiredSnapshots() async {
    final oldRevocation = revocation['jws'] as String;
    final oldDirectory = directory['jws'] as String;

    final revClaims =
        jsonDecode(jsonEncode(revocation['expected_payload'])) as Json;

    revClaims['version'] = 3;
    revClaims['issued_at_ms'] = now;
    revClaims['expires_at_ms'] = now + 86400000;

    final directoryClaims =
        jsonDecode(jsonEncode(directory['expected_payload'])) as Json;

    directoryClaims['version'] = 2;
    directoryClaims['issued_at_ms'] = now;
    directoryClaims['expires_at_ms'] = now + 3600000;

    // Expired embedded credentials must not become
    // eligible merely because the directory is fresh.
    tokens['/api/v1/offline/revocations'] = await signSnapshot(
      oldRevocation,
      revClaims,
      3,
    );

    tokens['/api/v1/offline/team-directory'] = await signSnapshot(
      oldDirectory,
      directoryClaims,
      4,
    );
  }

  test('Initial synchronization commits one batch', () async {
    final state = await sync();

    expect(state.trust?.version, 2);
    expect(state.revocations?.version, 1);
    expect(state.directory?.version, 1);
    expect(storage.writes, 1);
    expect(requests, 3);
  });

  test('Verified directory survives manager restart', () async {
    await sync();

    manager = createManager();

    final result = await manager.findCandidates(
      boundaryDatasetVersion: 'test-v1',
      townshipId: 'TEST-TOWNSHIP-001',
    );

    expect(result.candidates.length, 1);
  });

  test('Conditional synchronization preserves tokens', () async {
    final first = await sync();
    final second = await sync();

    expect(second.trust?.token, first.trust?.token);
    expect(second.revocations?.token, first.revocations?.token);
    expect(second.directory?.token, first.directory?.token);
  });

  test('Invalid directory prevents partial commit', () async {
    await sync();

    tokens['/api/v1/offline/team-directory'] = 'AA.BB.CC';

    await expectLater(sync(forceRefresh: true), throwsFormatException);

    expect(storage.writes, 1);
    expect(storage.saved?.directory?.version, 1);
  });

  test('Invalid trust prevents initial commit', () async {
    final negative = fixture['negative_cases'] as Json;

    tokens['/api/v1/offline/trust'] = negative['tampered_trust_jws'] as String;

    await expectLater(sync(), throwsFormatException);

    expect(storage.saved, isNull);
    expect(storage.writes, 0);
  });

  test('Reject trust rollback', () async {
    await sync();

    tokens['/api/v1/offline/trust'] = trust['rollback_jws'] as String;

    await expectLater(sync(), throwsFormatException);

    expect(storage.saved?.trust?.version, 2);
    expect(storage.writes, 1);
  });

  test('Reject boundary mismatch without commit', () async {
    await expectLater(sync(boundary: 'wrong-version'), throwsFormatException);

    expect(storage.saved, isNull);
  });

  test('Network failure preserves previous state', () async {
    await sync();

    final before = jsonEncode(storage.saved!.toJson());

    unavailable = true;

    await expectLater(sync(), throwsA(isA<ApiException>()));

    expect(jsonEncode(storage.saved!.toJson()), before);

    unavailable = false;

    await sync();

    expect(storage.writes, 2);
  });

  test('Storage failure prevents successful sync', () async {
    await sync();

    storage.failWrites = true;

    await expectLater(sync(), throwsStateError);

    expect(storage.writes, 1);
  });

  test('HTTP 304 cannot extend signed expiry', () async {
    await sync();

    final claims = revocation['expected_payload'] as Json;

    now = claims['expires_at_ms'] as int;

    await expectLater(sync(), throwsFormatException);

    expect(storage.writes, 1);
  });

  test('Expired cache cannot authorize matching', () async {
    await sync();

    final claims = directory['expected_payload'] as Json;

    now = claims['expires_at_ms'] as int;

    await expectLater(
      manager.findCandidates(
        boundaryDatasetVersion: 'test-v1',
        townshipId: 'TEST-TOWNSHIP-001',
      ),
      throwsFormatException,
    );
  });

  test('Recover expired revocations after restart', () async {
    await sync();

    final claims = revocation['expected_payload'] as Json;

    now = claims['expires_at_ms'] as int;

    manager = createManager();

    await refreshExpiredSnapshots();

    final recovered = await sync(forceRefresh: true);

    expect(recovered.revocations?.version, 3);
    expect(recovered.directory?.version, 2);
    expect(storage.writes, 2);
  });

  test('Fresh directory cannot revive expired credentials', () async {
    await sync();

    final claims = revocation['expected_payload'] as Json;

    now = claims['expires_at_ms'] as int;

    await refreshExpiredSnapshots();
    await sync(forceRefresh: true);

    final result = await manager.findCandidates(
      boundaryDatasetVersion: 'test-v1',
      townshipId: 'TEST-TOWNSHIP-001',
    );

    expect(result.candidates, isEmpty);
  });

  test('New revocations affect current authorization', () async {
    await sync();

    final claims = credential['expected_payload'] as Json;

    Future<void> authorize() async {
      await manager.verifyCredential(
        credential['jws'] as String,
        expectedDeviceId: claims['device_id'] as String,
        expectedTeamId: claims['team_id'] as String,
        townshipId: 'TEST-TOWNSHIP-001',
        permission: 'sos:receive',
      );
    }

    await authorize();

    tokens['/api/v1/offline/revocations'] = revocation['revoked_jws'] as String;

    await sync();

    await expectLater(authorize(), throwsFormatException);
  });

  test('Reject permanent revocation removal', () async {
    tokens['/api/v1/offline/revocations'] = revocation['revoked_jws'] as String;

    await sync();

    final claims =
        jsonDecode(jsonEncode(revocation['expected_payload'])) as Json;

    claims['version'] = 3;

    tokens['/api/v1/offline/revocations'] = await signSnapshot(
      revocation['jws'] as String,
      claims,
      3,
    );

    await expectLater(sync(), throwsFormatException);

    expect(storage.saved?.revocations?.version, 2);
  });

  test('Reject clock rollback after restart', () async {
    await sync();

    now -= 1;
    manager = createManager();

    await expectLater(sync(), throwsFormatException);

    expect(storage.writes, 1);
  });

  Future<void> authorizeFixtureCredential() async {
    final claims = credential['expected_payload'] as Json;

    await manager.verifyCredential(
      credential['jws'] as String,
      expectedDeviceId: claims['device_id'] as String,
      expectedTeamId: claims['team_id'] as String,
      townshipId: 'TEST-TOWNSHIP-001',
      permission: 'sos:receive',
    );
  }

  Future<void> matchDirectory() async {
    await manager.findCandidates(
      boundaryDatasetVersion: 'test-v1',
      townshipId: 'TEST-TOWNSHIP-001',
    );
  }

  test('Failed revocation write blocks authorization', () async {
    await sync();
    await authorizeFixtureCredential();

    tokens['/api/v1/offline/revocations'] = revocation['revoked_jws'] as String;

    storage.failWrites = true;

    await expectLater(sync(), throwsStateError);

    expect(storage.saved?.revocations?.version, 1);

    await expectLater(authorizeFixtureCredential(), throwsStateError);

    await expectLater(matchDirectory(), throwsStateError);
  });

  test('Pending revocation cannot be rolled back', () async {
    await sync();

    tokens['/api/v1/offline/revocations'] = revocation['revoked_jws'] as String;

    storage.failWrites = true;

    await expectLater(sync(), throwsStateError);

    storage.failWrites = false;

    tokens['/api/v1/offline/revocations'] = revocation['jws'] as String;

    await expectLater(sync(forceRefresh: true), throwsFormatException);

    await expectLater(authorizeFixtureCredential(), throwsStateError);

    expect(storage.saved?.revocations?.version, 1);
  });

  test('Successful recovery preserves revocation enforcement', () async {
    await sync();

    tokens['/api/v1/offline/revocations'] = revocation['revoked_jws'] as String;

    storage.failWrites = true;

    await expectLater(sync(), throwsStateError);

    storage.failWrites = false;

    final recovered = await sync(forceRefresh: true);

    expect(recovered.revocations?.version, 2);

    await expectLater(authorizeFixtureCredential(), throwsFormatException);

    final result = await manager.findCandidates(
      boundaryDatasetVersion: 'test-v1',
      townshipId: 'TEST-TOWNSHIP-001',
    );

    expect(result.candidates, isEmpty);
  });

  test('Storage read-back mismatch blocks authorization', () async {
    await sync();

    tokens['/api/v1/offline/revocations'] = revocation['revoked_jws'] as String;

    storage.discardWrites = true;

    await expectLater(sync(), throwsStateError);

    expect(storage.saved?.revocations?.version, 1);

    await expectLater(authorizeFixtureCredential(), throwsStateError);

    storage.discardWrites = false;

    await sync(forceRefresh: true);

    expect(storage.saved?.revocations?.version, 2);

    await expectLater(authorizeFixtureCredential(), throwsFormatException);
  });

  test('Signed directory with empty coverage is rejected', () async {
    await sync();

    final claims =
        jsonDecode(jsonEncode(directory['expected_payload'])) as Json;

    claims['version'] = 2;

    final teams = claims['teams'] as List;
    final team = teams.first as Json;

    team['coverage_township_ids'] = <String>[];

    tokens['/api/v1/offline/team-directory'] = await signSnapshot(
      directory['jws'] as String,
      claims,
      4,
    );

    await expectLater(sync(forceRefresh: true), throwsFormatException);

    expect(storage.saved?.directory?.version, 1);
    expect(storage.writes, 1);
  });

  test('Concurrent synchronization is serialized', () async {
    await Future.wait([sync(), sync(), sync()]);

    expect(storage.writes, 3);
    expect(requests, 9);
    expect(storage.saved?.trust?.version, 2);
  });
}
