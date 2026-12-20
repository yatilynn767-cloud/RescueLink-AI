import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:rescuelink/backend/api_client.dart';
import 'package:rescuelink/backend/auth_service.dart';
import 'package:rescuelink/backend/token_storage.dart';
import 'package:rescuelink/backend/snapshot_storage.dart';
import 'package:rescuelink/backend/snapshot_download_service.dart';
import 'package:rescuelink/backend/snapshot_sync_manager.dart';

class LiveMemoryTokens implements TokenStorage {
  TokenPair? value;

  @override
  Future<TokenPair?> read() async => value;

  @override
  Future<void> write(TokenPair tokens) async {
    value = tokens;
  }

  @override
  Future<void> clear() async {
    value = null;
  }
}

class LiveMemorySnapshots implements SnapshotStorage {
  SnapshotState? value;

  @override
  Future<SnapshotState?> read() async => value;

  @override
  Future<void> write(SnapshotState state) async {
    value?.validateSuccessor(state);
    value = state;
  }
}

String requiredEnv(String name) {
  final value = Platform.environment[name];

  if (value == null || value.isEmpty) {
    throw StateError('Missing environment variable: $name');
  }

  return value;
}

void main() {
  final enabled = Platform.environment['RESCUELINK_LIVE_E2E'] == '1';

  test(
    'Live signed credential and snapshot synchronization',
    () async {
      final baseUrl = requiredEnv('E2E_BASE_URL');
      final teamId = requiredEnv('E2E_TEAM_ID');
      final deviceId = requiredEnv('E2E_DEVICE_ID');
      final credentialId = requiredEnv('E2E_CREDENTIAL_ID');
      final townshipId = requiredEnv('E2E_TOWNSHIP_ID');
      final enrollmentId = requiredEnv('E2E_ENROLLMENT_ID');
      final boundaryVersion = requiredEnv('E2E_BOUNDARY_VERSION');

      final rootKid = requiredEnv('RESCUELINK_ROOT_KID');

      final rootPublicKey = requiredEnv('RESCUELINK_ROOT_PUBLIC_KEY');

      expect(baseUrl, 'http://127.0.0.1:8002/api/v1');

      final api = ApiClient(baseUrl: Uri.parse(baseUrl), allowLocalHttp: true);

      final auth = AuthService(api: api, storage: LiveMemoryTokens());

      final storage = LiveMemorySnapshots();

      final downloads = SnapshotDownloadService(api: api);

      SnapshotSyncManager createManager() {
        return SnapshotSyncManager(
          rootKid: rootKid,
          rootPublicKey: rootPublicKey,
          storage: storage,
          downloads: downloads,
        );
      }

      try {
        final profile = await auth.login(
          email: requiredEnv('E2E_MEMBER_EMAIL'),
          password: requiredEnv('E2E_PASSWORD'),
        );

        expect(profile.teamId, teamId);

        final enrollment = await auth.authorizedGet(
          '/team/device-enrollments/$enrollmentId',
        );

        expect(enrollment['status'], 'approved');

        debugPrint('[PASS] Approved enrollment retrieved');

        final response = await auth.authorizedGet(
          '/team/devices/$deviceId/credential',
        );

        final token = response['credential_jws'];

        expect(token, isA<String>());

        debugPrint('[PASS] Live signed credential downloaded');

        final manager = createManager();

        final first = await manager.synchronize(
          boundaryDatasetVersion: boundaryVersion,
        );

        expect(first.trust, isNotNull);
        expect(first.revocations, isNotNull);
        expect(first.directory, isNotNull);

        debugPrint('[PASS] Live snapshot synchronization');

        final verified = await manager.verifyCredential(
          token as String,
          expectedDeviceId: deviceId,
          expectedTeamId: teamId,
          townshipId: townshipId,
          permission: 'sos:receive',
        );

        expect(verified.credentialId, credentialId);
        expect(verified.deviceId, deviceId);
        expect(verified.teamId, teamId);
        expect(verified.coverage, contains(townshipId));

        debugPrint('[PASS] Live credential signature verified');

        final cached = await downloads.downloadAll(
          cached: await storage.read(),
        );

        expect(cached.trust.notModified, isTrue);
        expect(cached.revocations.notModified, isTrue);
        expect(cached.directory.notModified, isTrue);

        debugPrint('[PASS] All three live ETag responses');

        final second = await manager.synchronize(
          boundaryDatasetVersion: boundaryVersion,
        );

        expect(second.trust!.version, first.trust!.version);

        expect(second.revocations!.version, first.revocations!.version);

        expect(second.directory!.version, first.directory!.version);

        debugPrint('[PASS] Cached snapshot revalidation');

        final restarted = createManager();

        final restored = await restarted.verifyCredential(
          token,
          expectedDeviceId: deviceId,
          expectedTeamId: teamId,
          townshipId: townshipId,
          permission: 'sos:receive',
        );

        expect(restored.credentialId, credentialId);

        debugPrint('[PASS] Security manager reconstruction');

        final directory = await restarted.findCandidates(
          boundaryDatasetVersion: boundaryVersion,
          townshipId: townshipId,
        );

        expect(
          directory.candidates.any(
            (candidate) => candidate.credential.deviceId == deviceId,
          ),
          isTrue,
        );

        debugPrint('[PASS] Live rescue directory matching');

        await expectLater(
          restarted.verifyCredential(
            token,
            expectedDeviceId: deviceId,
            expectedTeamId: teamId,
            townshipId: 'INVALID-E2E-TOWNSHIP',
            permission: 'sos:receive',
          ),
          throwsA(isA<FormatException>()),
        );

        debugPrint('[PASS] Unauthorized township rejected');

        await auth.logout();

        debugPrint('LIVE CREDENTIAL AND SNAPSHOTS PASSED');
      } finally {
        api.close();
      }
    },
    skip: !enabled,
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
