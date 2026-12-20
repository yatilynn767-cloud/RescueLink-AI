import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/api_client.dart';
import 'package:rescuelink/backend/snapshot_download_service.dart';
import 'package:rescuelink/backend/snapshot_storage.dart';

void main() {
  late HttpServer server;
  late ApiClient api;
  late SnapshotDownloadService service;

  late Map<String, String> fields;
  late List<String> requests;
  late List<String?> receivedEtags;

  late bool unavailable;
  late bool malformed;
  late bool wrongField;
  late bool unsolicited304;

  setUp(() async {
    fields = {
      '/api/v1/offline/trust': 'trust_bundle_jws',
      '/api/v1/offline/revocations': 'revocation_snapshot_jws',
      '/api/v1/offline/team-directory': 'directory_jws',
    };

    requests = [];
    receivedEtags = [];

    unavailable = false;
    malformed = false;
    wrongField = false;
    unsolicited304 = false;

    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);

    server.listen((request) async {
      final path = request.uri.path;
      final response = request.response;

      requests.add(path);

      final etag = request.headers.value(HttpHeaders.ifNoneMatchHeader);

      receivedEtags.add(etag);

      if (unavailable && path.endsWith('/revocations')) {
        response.statusCode = 503;
        await response.close();
        return;
      }

      final field = fields[path];

      if (field == null) {
        response.statusCode = 404;
        await response.close();
        return;
      }

      response.headers.set(HttpHeaders.etagHeader, '"version-1"');

      if (unsolicited304 || etag == '"version-1"') {
        response.statusCode = 304;
        await response.close();
        return;
      }

      response.headers.contentType = ContentType.json;

      response.write(
        jsonEncode({
          wrongField ? 'wrong_field' : field: malformed
              ? 'invalid-token'
              : 'AA.BB.CC',
        }),
      );

      await response.close();
    });

    api = ApiClient(
      baseUrl: Uri.parse('http://127.0.0.1:${server.port}/api/v1'),
      allowLocalHttp: true,
    );

    service = SnapshotDownloadService(api: api);
  });

  tearDown(() async {
    api.close();
    await server.close(force: true);
  });

  SnapshotRecord record() =>
      SnapshotRecord(token: 'DD.EE.FF', version: 1, etag: '"version-1"');

  SnapshotState cachedState() => SnapshotState(
    authority: 'test-authority',
    lastTimeMs: 1000,
    trust: record(),
    revocations: record(),
    directory: record(),
  );

  test('Download trust snapshot', () async {
    final result = await service.download(SnapshotKind.trust);

    expect(result.token, 'AA.BB.CC');
    expect(result.etag, '"version-1"');
    expect(result.notModified, isFalse);
  });

  test('Download revocation snapshot', () async {
    final result = await service.download(SnapshotKind.revocations);

    expect(result.token, 'AA.BB.CC');
    expect(requests.single, '/api/v1/offline/revocations');
  });

  test('Download directory snapshot', () async {
    final result = await service.download(SnapshotKind.directory);

    expect(result.token, 'AA.BB.CC');
    expect(requests.single, '/api/v1/offline/team-directory');
  });

  test('Download all snapshots in order', () async {
    final result = await service.downloadAll();

    expect(result.trust.token, 'AA.BB.CC');
    expect(result.revocations.token, 'AA.BB.CC');
    expect(result.directory.token, 'AA.BB.CC');

    expect(requests, [
      '/api/v1/offline/trust',
      '/api/v1/offline/revocations',
      '/api/v1/offline/team-directory',
    ]);
  });

  test('HTTP 304 reuses cached token', () async {
    final result = await service.download(SnapshotKind.trust, cached: record());

    expect(result.notModified, isTrue);
    expect(result.token, 'DD.EE.FF');
    expect(receivedEtags.single, '"version-1"');
  });

  test('All cached snapshots support HTTP 304', () async {
    final result = await service.downloadAll(cached: cachedState());

    expect(result.trust.notModified, isTrue);
    expect(result.revocations.notModified, isTrue);
    expect(result.directory.notModified, isTrue);
  });

  test('Force refresh bypasses cached ETags', () async {
    final result = await service.downloadAll(
      cached: cachedState(),
      forceRefresh: true,
    );

    expect(result.trust.notModified, isFalse);
    expect(result.revocations.notModified, isFalse);
    expect(result.directory.notModified, isFalse);

    expect(receivedEtags, [null, null, null]);
  });

  test('Reject malformed snapshot token', () async {
    malformed = true;

    await expectLater(
      service.download(SnapshotKind.trust),
      throwsFormatException,
    );
  });

  test('Reject incorrect response field', () async {
    wrongField = true;

    await expectLater(
      service.download(SnapshotKind.directory),
      throwsFormatException,
    );
  });

  test('Reject unsolicited HTTP 304', () async {
    unsolicited304 = true;

    await expectLater(
      service.download(SnapshotKind.trust),
      throwsA(isA<ApiException>()),
    );
  });

  test('Unavailable revocations stop batch download', () async {
    unavailable = true;

    await expectLater(
      service.downloadAll(),
      throwsA(
        isA<ApiException>().having(
          (error) => error.statusCode,
          'statusCode',
          503,
        ),
      ),
    );

    expect(requests.length, 2);
  });

  test('Download can retry after service recovery', () async {
    unavailable = true;

    await expectLater(service.downloadAll(), throwsA(isA<ApiException>()));

    unavailable = false;

    final result = await service.downloadAll();

    expect(result.directory.token, 'AA.BB.CC');
  });

  test('Download does not mutate cached security state', () async {
    final cached = cachedState();
    final before = jsonEncode(cached.toJson());

    await service.downloadAll(cached: cached, forceRefresh: true);

    expect(jsonEncode(cached.toJson()), before);
  });
}
