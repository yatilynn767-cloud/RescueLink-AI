import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import 'package:rescuelink/backend/api_client.dart';
import 'package:rescuelink/backend/snapshot_storage.dart';
import 'package:rescuelink/backend/snapshot_download_service.dart';
import 'package:rescuelink/backend/snapshot_sync_manager.dart';

class FailingStorage implements SnapshotStorage {
  int reads = 0;
  int writes = 0;

  @override
  Future<SnapshotState?> read() async {
    reads++;
    throw StateError('Simulated storage read failure');
  }

  @override
  Future<void> write(SnapshotState state) async {
    writes++;
    throw StateError('Simulated storage write failure');
  }
}

void main() {
  late ApiClient api;
  late FailingStorage storage;
  late SnapshotSyncManager manager;

  setUp(() {
    api = ApiClient(
      baseUrl: Uri.parse('http://127.0.0.1:1/api/v1'),
      allowLocalHttp: true,
      client: HttpClient(),
    );

    storage = FailingStorage();

    manager = SnapshotSyncManager(
      rootKid: 'test-root',
      rootPublicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
      storage: storage,
      downloads: SnapshotDownloadService(api: api),
    );
  });

  tearDown(() {
    api.close();
  });

  Future<void> verifyCredential() async {
    await manager.verifyCredential(
      'AA.BB.CC',
      expectedDeviceId: List.filled(64, 'a').join(),
      expectedTeamId: '11111111-1111-4111-8111-111111111111',
      townshipId: 'test-township',
      permission: 'sos:receive',
    );
  }

  test('Storage failure rejects credential verification', () async {
    await expectLater(verifyCredential(), throwsStateError);

    expect(storage.reads, 1);
    expect(storage.writes, 0);
  });

  test('Unsafe storage blocks subsequent credential access', () async {
    await expectLater(verifyCredential(), throwsStateError);

    final previousReads = storage.reads;

    await expectLater(verifyCredential(), throwsStateError);

    expect(storage.reads, previousReads);
  });

  test('Unsafe storage blocks directory matching', () async {
    await expectLater(verifyCredential(), throwsStateError);

    final previousReads = storage.reads;

    await expectLater(
      manager.findCandidates(
        boundaryDatasetVersion: 'test-version',
        townshipId: 'test-township',
      ),
      throwsStateError,
    );

    expect(storage.reads, previousReads);
  });

  test('Failed synchronization does not unlock unsafe storage', () async {
    await expectLater(verifyCredential(), throwsStateError);

    await expectLater(
      manager.synchronize(
        boundaryDatasetVersion: 'test-version',
        forceRefresh: true,
      ),
      throwsStateError,
    );

    final previousReads = storage.reads;

    await expectLater(verifyCredential(), throwsStateError);

    expect(storage.reads, previousReads);
  });
}
