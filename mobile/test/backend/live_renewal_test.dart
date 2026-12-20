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
import 'package:rescuelink/backend/snapshot_storage.dart';
import 'package:rescuelink/backend/snapshot_download_service.dart';
import 'package:rescuelink/backend/snapshot_sync_manager.dart';
import 'package:rescuelink/relay_protocol.dart';

class RenewalTokenStorage implements TokenStorage {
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

class RenewalSnapshotStorage implements SnapshotStorage {
  SnapshotState? value;
  int writes = 0;

  @override
  Future<SnapshotState?> read() async => value;

  @override
  Future<void> write(SnapshotState state) async {
    value?.validateSuccessor(state);
    value = state;
    writes++;
  }
}

String requiredEnv(String name) {
  final value = Platform.environment[name];

  if (value == null || value.isEmpty) {
    throw StateError('Missing environment variable: $name');
  }

  return value;
}

List<int> randomBytes(int length) {
  final random = Random.secure();

  return List<int>.generate(length, (_) => random.nextInt(256));
}

String randomUuid() {
  final bytes = randomBytes(16);

  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  final hex = bytes
      .map((value) => value.toRadixString(16).padLeft(2, '0'))
      .join();

  return '${hex.substring(0, 8)}-'
      '${hex.substring(8, 12)}-'
      '${hex.substring(12, 16)}-'
      '${hex.substring(16, 20)}-'
      '${hex.substring(20)}';
}

Future<void> publishSnapshots() async {
  final container = requiredEnv('E2E_API_CONTAINER');

  if (!container.startsWith('rescuelink-flutter-e2e-') ||
      !container.endsWith('-api')) {
    throw StateError('Unexpected test container');
  }

  final process = await Process.start('docker', [
    'exec',
    '-i',
    container,
    'python',
    '-',
  ]);

  final stdoutDone = process.stdout.drain<void>();
  final stderrDone = process.stderr.drain<void>();

  process.stdin.write(requiredEnv('E2E_PUBLICATION_SCRIPT'));

  await process.stdin.close();

  final exitCode = await process.exitCode;

  await stdoutDone;
  await stderrDone;

  expect(exitCode, 0, reason: 'Snapshot publication failed');
}

Future<String> approveEnrollment({
  required Uri baseUrl,
  required String enrollmentId,
  required String adminToken,
}) async {
  final client = HttpClient();

  try {
    final request = await client.postUrl(
      Uri.parse(
        '$baseUrl/admin/device-enrollments/'
        '$enrollmentId/decision',
      ),
    );

    request.followRedirects = false;

    request.headers.contentType = ContentType.json;

    request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $adminToken');

    request.headers.set('Idempotency-Key', randomUuid());

    request.write(
      '{"decision":"approved",'
      '"reason":"Flutter renewal lifecycle test"}',
    );

    final response = await request.close();

    final body = await response
        .transform(const SystemEncoding().decoder)
        .join();

    expect(
      response.statusCode,
      200,
      reason: 'Admin enrollment approval failed',
    );

    // Retrieve the authoritative credential through
    // the authenticated member endpoint afterwards.
    expect(body.isNotEmpty, isTrue);

    return enrollmentId;
  } finally {
    client.close(force: true);
  }
}

void main() {
  final enabled = Platform.environment['RESCUELINK_LIVE_E2E'] == '1';

  test(
    'Live renewal and network recovery lifecycle',
    () async {
      final baseUrl = Uri.parse(requiredEnv('E2E_BASE_URL'));

      expect(baseUrl.toString(), 'http://127.0.0.1:8002/api/v1');

      final teamId = requiredEnv('E2E_TEAM_ID');
      final townshipId = requiredEnv('E2E_TOWNSHIP_ID');
      final boundaryVersion = requiredEnv('E2E_BOUNDARY_VERSION');

      final rootKid = requiredEnv('RESCUELINK_ROOT_KID');

      final rootPublicKey = requiredEnv('RESCUELINK_ROOT_PUBLIC_KEY');

      final api = ApiClient(baseUrl: baseUrl, allowLocalHttp: true);

      final storage = RenewalSnapshotStorage();

      final auth = AuthService(api: api, storage: RenewalTokenStorage());

      SnapshotSyncManager managerFor(ApiClient client) {
        return SnapshotSyncManager(
          rootKid: rootKid,
          rootPublicKey: rootPublicKey,
          storage: storage,
          downloads: SnapshotDownloadService(api: client),
        );
      }

      try {
        final profile = await auth.login(
          email: requiredEnv('E2E_MEMBER_EMAIL'),
          password: requiredEnv('E2E_PASSWORD'),
        );

        expect(profile.teamId, teamId);

        final admin = await api.post(
          '/auth/admin/login',
          body: {
            'email': requiredEnv('E2E_ADMIN_EMAIL'),
            'password': requiredEnv('E2E_PASSWORD'),
          },
        );

        final adminToken = admin['access_token'] as String;

        final relay = await RelayIdentity.fromSeeds(
          randomBytes(32),
          randomBytes(32),
        );

        final identity = adaptRelayIdentity(relay);

        final enrollment = EnrollmentService(auth: auth, identity: identity);

        final deviceId = identity.deviceId;

        final initial = await enrollment.enroll();

        expect(initial.status, EnrollmentStatus.pending);

        await approveEnrollment(
          baseUrl: baseUrl,
          enrollmentId: initial.enrollmentId,
          adminToken: adminToken,
        );

        final approved = await enrollment.getStatus(initial.enrollmentId);

        expect(approved.status, EnrollmentStatus.approved);

        debugPrint('[PASS] Initial device enrollment');

        await publishSnapshots();

        final manager = managerFor(api);

        await manager.synchronize(boundaryDatasetVersion: boundaryVersion);

        final initialDownload = await enrollment.downloadCredential();

        expect(initialDownload.status, CredentialStatus.available);

        final initialToken = initialDownload.unverifiedJws!;

        final initialCredential = await manager.verifyCredential(
          initialToken,
          expectedDeviceId: deviceId,
          expectedTeamId: teamId,
          townshipId: townshipId,
          permission: 'sos:receive',
        );

        debugPrint('[PASS] Initial credential verified');

        final renewal = await enrollment.renew();

        expect(renewal.status, EnrollmentStatus.pending);

        expect(renewal.enrollmentId != initial.enrollmentId, isTrue);

        debugPrint('[PASS] Same-device renewal proof accepted');

        await approveEnrollment(
          baseUrl: baseUrl,
          enrollmentId: renewal.enrollmentId,
          adminToken: adminToken,
        );

        final renewalStatus = await enrollment.getStatus(renewal.enrollmentId);

        expect(renewalStatus.status, EnrollmentStatus.approved);

        debugPrint('[PASS] Renewal approved');

        await publishSnapshots();

        final latestDownload = await enrollment.downloadCredential();

        expect(latestDownload.status, CredentialStatus.available);

        final latestToken = latestDownload.unverifiedJws!;

        expect(latestToken != initialToken, isTrue);

        await manager.synchronize(boundaryDatasetVersion: boundaryVersion);

        final renewed = await manager.verifyCredential(
          latestToken,
          expectedDeviceId: deviceId,
          expectedTeamId: teamId,
          townshipId: townshipId,
          permission: 'sos:receive',
        );

        expect(renewed.credentialId != initialCredential.credentialId, isTrue);

        expect(renewed.deviceId, deviceId);
        expect(renewed.teamId, teamId);

        debugPrint('[PASS] New credential for same device');

        final beforeFailure = await storage.read();
        final writesBeforeFailure = storage.writes;

        final unavailable = ApiClient(baseUrl: baseUrl, allowLocalHttp: true);

        final failedManager = managerFor(unavailable);

        unavailable.close();

        await expectLater(
          failedManager.synchronize(
            boundaryDatasetVersion: boundaryVersion,
            forceRefresh: true,
          ),
          throwsA(anything),
        );

        expect(storage.writes, writesBeforeFailure);

        expect(identical(await storage.read(), beforeFailure), isTrue);

        debugPrint('[PASS] Transport failure preserves cache');

        final recovered = managerFor(api);

        await recovered.synchronize(
          boundaryDatasetVersion: boundaryVersion,
          forceRefresh: true,
        );

        final recoveredCredential = await recovered.verifyCredential(
          latestToken,
          expectedDeviceId: deviceId,
          expectedTeamId: teamId,
          townshipId: townshipId,
          permission: 'sos:receive',
        );

        expect(recoveredCredential.credentialId, renewed.credentialId);

        debugPrint('[PASS] Live synchronization recovery');

        final directory = await recovered.findCandidates(
          boundaryDatasetVersion: boundaryVersion,
          townshipId: townshipId,
        );

        expect(
          directory.candidates.any(
            (candidate) =>
                candidate.credential.deviceId == deviceId &&
                candidate.credential.credentialId == renewed.credentialId,
          ),
          isTrue,
        );

        debugPrint('[PASS] Directory uses renewed credential');

        await auth.logout();

        debugPrint('LIVE RENEWAL AND RECOVERY PASSED');
      } finally {
        api.close();
      }
    },
    skip: !enabled,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
