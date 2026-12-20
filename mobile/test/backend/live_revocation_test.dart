import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:rescuelink/backend/api_client.dart';
import 'package:rescuelink/backend/snapshot_storage.dart';
import 'package:rescuelink/backend/snapshot_download_service.dart';
import 'package:rescuelink/backend/snapshot_sync_manager.dart';

class LifecycleSnapshotStorage implements SnapshotStorage {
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
    'Live revoked credential remains rejected',
    () async {
      final baseUrl = requiredEnv('E2E_BASE_URL');
      final rootKid = requiredEnv('RESCUELINK_ROOT_KID');
      final rootPublicKey = requiredEnv('RESCUELINK_ROOT_PUBLIC_KEY');

      final token = requiredEnv('E2E_REVOKED_TEST_JWS');
      final oldRevocation = requiredEnv('E2E_OLD_REVOCATION_JWS');

      final deviceId = requiredEnv('E2E_DEVICE_ID');
      final teamId = requiredEnv('E2E_TEAM_ID');
      final townshipId = requiredEnv('E2E_TOWNSHIP_ID');
      final boundaryVersion = requiredEnv('E2E_BOUNDARY_VERSION');

      expect(baseUrl, 'http://127.0.0.1:8002/api/v1');

      final api = ApiClient(baseUrl: Uri.parse(baseUrl), allowLocalHttp: true);

      final storage = LifecycleSnapshotStorage();

      final downloads = SnapshotDownloadService(api: api);

      SnapshotSyncManager createManager() {
        return SnapshotSyncManager(
          rootKid: rootKid,
          rootPublicKey: rootPublicKey,
          storage: storage,
          downloads: downloads,
        );
      }

      Future<void> expectRevoked(SnapshotSyncManager manager) async {
        await expectLater(
          manager.verifyCredential(
            token,
            expectedDeviceId: deviceId,
            expectedTeamId: teamId,
            townshipId: townshipId,
            permission: 'sos:receive',
          ),
          throwsA(isA<FormatException>()),
        );
      }

      try {
        final manager = createManager();

        final state = await manager.synchronize(
          boundaryDatasetVersion: boundaryVersion,
        );

        expect(state.trust, isNotNull);
        expect(state.revocations, isNotNull);
        expect(state.directory, isNotNull);

        expect(state.revocations!.token != oldRevocation, isTrue);

        debugPrint('[PASS] Updated signed revocation downloaded');

        await expectRevoked(manager);

        debugPrint('[PASS] Revoked credential rejected');

        final directory = await manager.findCandidates(
          boundaryDatasetVersion: boundaryVersion,
          townshipId: townshipId,
        );

        expect(
          directory.candidates.any(
            (candidate) => candidate.credential.deviceId == deviceId,
          ),
          isFalse,
        );

        debugPrint('[PASS] Revoked device excluded from candidates');

        final restarted = createManager();

        await expectRevoked(restarted);

        debugPrint('[PASS] Revocation survives manager reconstruction');

        final cached = await downloads.downloadAll(
          cached: await storage.read(),
        );

        expect(cached.trust.notModified, isTrue);
        expect(cached.revocations.notModified, isTrue);
        expect(cached.directory.notModified, isTrue);

        debugPrint('[PASS] Revocation snapshot cache revalidation');

        await restarted.synchronize(boundaryDatasetVersion: boundaryVersion);

        await expectRevoked(restarted);

        debugPrint('[PASS] Cached snapshots cannot revive credential');

        debugPrint('LIVE REVOCATION TEST PASSED');
      } finally {
        api.close();
      }
    },
    skip: !enabled,
    timeout: const Timeout(Duration(minutes: 3)),
  );
}
