import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/api_client.dart';
import 'package:rescuelink/backend/auth_service.dart';
import 'package:rescuelink/backend/token_storage.dart';

class MemoryTokenStorage implements TokenStorage {
  TokenPair? tokens;

  @override
  Future<TokenPair?> read() async => tokens;

  @override
  Future<void> write(TokenPair value) async {
    tokens = value;
  }

  @override
  Future<void> clear() async {
    tokens = null;
  }
}

void main() {
  late HttpServer server;
  late ApiClient api;
  late MemoryTokenStorage storage;
  late AuthService auth;

  late int refreshCount;
  late int logoutCount;
  late bool rejectRefresh;
  late bool rejectAccess;
  late bool rejectLogout;

  Map<String, dynamic> tokens(String suffix) => {
    'access_token': 'access-$suffix',
    'refresh_token': 'refresh-$suffix',
    'token_type': 'bearer',
    'expires_in': 900,
  };

  setUp(() async {
    refreshCount = 0;
    logoutCount = 0;
    rejectRefresh = false;
    rejectAccess = false;
    rejectLogout = false;

    server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);

    server.listen((request) async {
      final response = request.response;
      response.headers.contentType = ContentType.json;

      final path = request.uri.path;
      final raw = await utf8.decoder.bind(request).join();
      final body = raw.isEmpty ? null : jsonDecode(raw);
      final bearer = request.headers.value('authorization');

      Map<String, dynamic> result;

      switch (path) {
        case '/api/v1/auth/member/login':
          if (body['password'] != 'test-password') {
            response.statusCode = 401;
            result = {'error': 'INVALID_LOGIN'};
          } else {
            result = tokens('initial');
          }

        case '/api/v1/auth/refresh':
          refreshCount++;
          if (rejectRefresh || body['refresh_token'] != 'refresh-initial') {
            response.statusCode = 401;
            result = {'error': 'INVALID_REFRESH'};
          } else {
            result = tokens('rotated');
          }

        case '/api/v1/auth/member/me':
          if (bearer == null ||
              (rejectAccess && bearer == 'Bearer access-initial')) {
            response.statusCode = 401;
            result = {'error': 'UNAUTHORIZED'};
          } else {
            result = {
              'member_id': 'test-member',
              'team_id': 'test-team',
              'role': 'member',
            };
          }

        case '/api/v1/auth/logout':
          logoutCount++;
          if (rejectLogout) {
            response.statusCode = 503;
            result = {'error': 'UNAVAILABLE'};
          } else {
            result = {'status': 'logged_out'};
          }

        case '/api/v1/redirect':
          response.statusCode = 302;
          response.headers.set('location', '/api/v1/auth/member/me');
          result = {};

        default:
          response.statusCode = 404;
          result = {};
      }

      response.write(jsonEncode(result));
      await response.close();
    });

    api = ApiClient(
      baseUrl: Uri.parse('http://127.0.0.1:${server.port}/api/v1'),
      allowLocalHttp: true,
    );

    storage = MemoryTokenStorage();
    auth = AuthService(api: api, storage: storage);
  });

  tearDown(() async {
    api.close();
    await server.close(force: true);
  });

  Future<MemberProfile> login() =>
      auth.login(email: 'member@example.com', password: 'test-password');

  Future<void> expireTokens() async {
    await storage.write(
      const TokenPair(
        accessToken: 'access-initial',
        refreshToken: 'refresh-initial',
        expiresAtMs: 1,
      ),
    );
  }

  test('Login stores tokens and returns member profile', () async {
    final profile = await login();
    expect(profile.teamId, 'test-team');
    expect(storage.tokens?.accessToken, 'access-initial');
  });

  test('Invalid login does not store tokens', () async {
    await expectLater(
      auth.login(email: 'member@example.com', password: 'wrong'),
      throwsA(isA<ApiException>()),
    );
    expect(storage.tokens, isNull);
  });

  test('Unauthenticated profile is rejected', () async {
    await expectLater(auth.memberProfile(), throwsA(isA<ApiException>()));
  });

  test('Valid access token does not trigger refresh', () async {
    await login();
    await auth.memberProfile();
    expect(refreshCount, 0);
  });

  test('Expired access token triggers rotation', () async {
    await login();
    await expireTokens();
    await auth.memberProfile();
    expect(refreshCount, 1);
    expect(storage.tokens?.refreshToken, 'refresh-rotated');
  });

  test('Concurrent requests perform only one refresh', () async {
    await login();
    await expireTokens();

    final profiles = await Future.wait(
      List.generate(5, (_) => auth.memberProfile()),
    );

    expect(profiles.length, 5);
    expect(refreshCount, 1);
  });

  test('HTTP 401 triggers one refresh and retry', () async {
    await login();
    rejectAccess = true;

    await auth.memberProfile();

    expect(refreshCount, 1);
    expect(storage.tokens?.accessToken, 'access-rotated');
  });

  test('Rejected refresh clears stored session', () async {
    await login();
    await expireTokens();
    rejectRefresh = true;

    await expectLater(auth.memberProfile(), throwsA(isA<ApiException>()));

    expect(storage.tokens, isNull);
  });

  test('Logout revokes remote session and clears local tokens', () async {
    await login();
    await auth.logout();

    expect(logoutCount, 1);
    expect(storage.tokens, isNull);
  });

  test('Failed remote logout still clears local tokens', () async {
    await login();
    rejectLogout = true;

    await expectLater(auth.logout(), throwsA(isA<ApiException>()));

    expect(storage.tokens, isNull);
  });

  test('Token serialization round trip', () {
    final original = TokenPair.fromResponse(tokens('initial'));
    final restored = TokenPair.fromStorage(original.toJson());

    expect(restored.accessToken, original.accessToken);
    expect(restored.refreshToken, original.refreshToken);
    expect(restored.expiresAtMs, original.expiresAtMs);
  });

  test('Malformed token response is rejected', () {
    expect(() => TokenPair.fromResponse({}), throwsFormatException);
  });

  test('Non-local plaintext HTTP is rejected', () {
    expect(
      () => ApiClient(
        baseUrl: Uri.parse('http://example.com/api/v1'),
        allowLocalHttp: true,
      ),
      throwsArgumentError,
    );
  });

  test('External request path is rejected', () async {
    await expectLater(api.get('//example.com'), throwsArgumentError);
  });

  test('HTTP redirect is not followed', () async {
    await expectLater(
      api.get('/redirect'),
      throwsA(
        isA<ApiException>().having(
          (error) => error.statusCode,
          'statusCode',
          302,
        ),
      ),
    );
  });
}
