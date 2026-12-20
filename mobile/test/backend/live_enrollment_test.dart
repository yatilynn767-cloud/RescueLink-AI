import 'dart:io';
import 'dart:math';
import 'package:flutter/foundation.dart';

import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/api_client.dart';
import 'package:rescuelink/backend/auth_service.dart';
import 'package:rescuelink/backend/token_storage.dart';
import 'package:rescuelink/backend/enrollment_service.dart';
import 'package:rescuelink/backend/enrollment_models.dart';
import 'package:rescuelink/backend/relay_identity_adapter.dart';
import 'package:rescuelink/relay_protocol.dart';

class LiveTokenStorage implements TokenStorage {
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

  Future<void> requireRefresh() async {
    final current = tokens!;

    final json = current.toJson();

    json['expires_at_ms'] = DateTime.now().millisecondsSinceEpoch - 1000;

    tokens = TokenPair.fromStorage(json);
  }
}

String requiredEnv(String name) {
  final value = Platform.environment[name];

  if (value == null || value.isEmpty) {
    throw StateError('Missing environment variable: $name');
  }

  return value;
}

List<int> randomSeed() {
  final random = Random.secure();

  return List<int>.generate(32, (_) => random.nextInt(256));
}

void main() {
  final enabled = Platform.environment['RESCUELINK_LIVE_E2E'] == '1';

  test(
    'Live authentication, refresh and device enrollment',
    () async {
      final baseUrl = requiredEnv('E2E_BASE_URL');
      final email = requiredEnv('E2E_MEMBER_EMAIL');
      final password = requiredEnv('E2E_PASSWORD');
      final expectedTeam = requiredEnv('E2E_TEAM_ID');

      expect(baseUrl, 'http://127.0.0.1:8002/api/v1');

      final api = ApiClient(baseUrl: Uri.parse(baseUrl), allowLocalHttp: true);

      final storage = LiveTokenStorage();

      final auth = AuthService(api: api, storage: storage);

      try {
        final profile = await auth.login(email: email, password: password);

        expect(profile.teamId, expectedTeam);
        expect(profile.role, 'member');
        expect(storage.tokens, isNotNull);

        debugPrint('[PASS] Live Flutter member login');

        final previousRefresh = storage.tokens!.refreshToken;

        await storage.requireRefresh();

        final refreshed = await auth.memberProfile();

        expect(refreshed.memberId, profile.memberId);
        expect(refreshed.teamId, expectedTeam);

        expect(
          storage.tokens!.refreshToken != previousRefresh,
          isTrue,
          reason: 'Refresh token must rotate',
        );

        debugPrint('[PASS] Live token refresh and rotation');

        final relay = await RelayIdentity.fromSeeds(randomSeed(), randomSeed());

        final identity = adaptRelayIdentity(relay);

        final enrollment = EnrollmentService(auth: auth, identity: identity);

        final result = await enrollment.enroll();

        expect(result.status, EnrollmentStatus.pending);

        expect(result.unverifiedJws, isNull);

        debugPrint('[PASS] Live enrollment challenge');
        debugPrint('[PASS] Ed25519 and X25519 proof accepted');

        final status = await enrollment.getStatus(result.enrollmentId);

        expect(status.enrollmentId, result.enrollmentId);

        expect(status.status, EnrollmentStatus.pending);

        debugPrint('[PASS] Enrollment status retrieval');

        debugPrint('ENROLLMENT_ID=${result.enrollmentId}');
        debugPrint('DEVICE_ID=${identity.deviceId}');

        await auth.logout();

        expect(storage.tokens, isNull);

        await expectLater(auth.memberProfile(), throwsA(isA<ApiException>()));

        debugPrint('[PASS] Logout and local session clearing');

        debugPrint('LIVE FLUTTER ENROLLMENT PASSED');
      } finally {
        api.close();
      }
    },
    skip: !enabled,
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
