import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/api_client.dart';

void main() {
  late HttpServer server;
  late ApiClient api;
  late String? receivedEtag;
  late String? receivedAuthorization;
  late String currentEtag;
  late bool forceNotModified;
  late bool invalidResponse;

  setUp(() async {
    receivedEtag = null;
    receivedAuthorization = null;
    currentEtag = '"version-1"';
    forceNotModified = false;
    invalidResponse = false;

    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);

    server.listen((request) async {
      receivedEtag = request.headers.value(HttpHeaders.ifNoneMatchHeader);

      receivedAuthorization = request.headers.value(
        HttpHeaders.authorizationHeader,
      );

      final response = request.response;

      response.headers.set(HttpHeaders.etagHeader, currentEtag);

      if (request.uri.path == '/api/v1/unavailable') {
        response.statusCode = 503;
        await response.close();
        return;
      }

      if (forceNotModified || receivedEtag == currentEtag) {
        response.statusCode = 304;
        await response.close();
        return;
      }

      response.headers.contentType = ContentType.json;

      response.write(
        invalidResponse ? 'invalid-json' : jsonEncode({'value': 'test-data'}),
      );

      await response.close();
    });

    api = ApiClient(
      baseUrl: Uri.parse('http://127.0.0.1:${server.port}/api/v1'),
      allowLocalHttp: true,
    );
  });

  tearDown(() async {
    api.close();
    await server.close(force: true);
  });

  test('Initial download returns body and ETag', () async {
    final result = await api.conditionalGet('/snapshot');

    expect(result.statusCode, 200);
    expect(result.body?['value'], 'test-data');
    expect(result.etag, '"version-1"');
    expect(result.notModified, isFalse);
    expect(receivedEtag, isNull);
  });

  test('Matching ETag returns HTTP 304', () async {
    final result = await api.conditionalGet('/snapshot', etag: '"version-1"');

    expect(result.statusCode, 304);
    expect(result.notModified, isTrue);
    expect(result.body, isNull);
    expect(result.etag, '"version-1"');
    expect(receivedEtag, '"version-1"');
  });

  test('Changed ETag returns updated response', () async {
    currentEtag = '"version-2"';

    final result = await api.conditionalGet('/snapshot', etag: '"version-1"');

    expect(result.statusCode, 200);
    expect(result.etag, '"version-2"');
    expect(result.body, isNotNull);
  });

  test('Reject unsolicited HTTP 304', () async {
    forceNotModified = true;

    await expectLater(
      api.conditionalGet('/snapshot'),
      throwsA(isA<ApiException>()),
    );
  });

  test('Reject conflicting HTTP 304 ETag', () async {
    forceNotModified = true;
    currentEtag = '"version-2"';

    await expectLater(
      api.conditionalGet('/snapshot', etag: '"version-1"'),
      throwsA(isA<ApiException>()),
    );
  });

  test('Reject invalid ETag input', () async {
    await expectLater(
      api.conditionalGet('/snapshot', etag: 'invalid-etag'),
      throwsArgumentError,
    );
  });

  test('Reject malformed response ETag', () async {
    currentEtag = 'invalid-etag';

    await expectLater(
      api.conditionalGet('/snapshot'),
      throwsA(isA<ApiException>()),
    );
  });

  test('Reject header injection', () async {
    await expectLater(
      api.conditionalGet('/snapshot', etag: '"value"\r\nInjected: true'),
      throwsArgumentError,
    );
  });

  test('Public snapshot does not send access token', () async {
    await api.conditionalGet('/snapshot');

    expect(receivedAuthorization, isNull);
  });

  test('Existing authenticated GET remains compatible', () async {
    final result = await api.get('/snapshot', accessToken: 'test-token');

    expect(result['value'], 'test-data');
    expect(receivedAuthorization, 'Bearer test-token');
  });

  test('HTTP 503 remains an API error', () async {
    await expectLater(
      api.conditionalGet('/unavailable'),
      throwsA(
        isA<ApiException>().having(
          (error) => error.statusCode,
          'statusCode',
          503,
        ),
      ),
    );
  });

  test('Reject malformed JSON response', () async {
    invalidResponse = true;

    await expectLater(
      api.conditionalGet('/snapshot'),
      throwsA(isA<ApiException>()),
    );
  });

  test('Ordinary GET does not accept HTTP 304', () async {
    forceNotModified = true;

    await expectLater(api.get('/snapshot'), throwsA(isA<ApiException>()));
  });
}
