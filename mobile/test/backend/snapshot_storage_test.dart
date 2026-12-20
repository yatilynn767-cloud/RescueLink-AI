import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/snapshot_storage.dart';

void main() {
  SnapshotState state({
    int version = 2,
    int time = 1000,
    String token = 'AA.BB.CC',
    String authority = 'test-authority',
    bool includeTrust = true,
    String? etag,
  }) => SnapshotState(
    authority: authority,
    lastTimeMs: time,
    trust: includeTrust
        ? SnapshotRecord(token: token, version: version, etag: etag)
        : null,
  );

  test('Security state serialization round trip', () {
    final original = state(etag: '"version-2"');

    final restored = SnapshotState.fromJson(
      jsonDecode(jsonEncode(original.toJson())) as Map<String, dynamic>,
    );

    expect(restored.authority, original.authority);
    expect(restored.lastTimeMs, original.lastTimeMs);
    expect(restored.trust?.version, 2);
    expect(restored.trust?.token, 'AA.BB.CC');
    expect(restored.trust?.etag, '"version-2"');
  });

  test('Accept identical state', () {
    final original = state();

    expect(() => original.validateSuccessor(state()), returnsNormally);
  });

  test('Accept higher snapshot version', () {
    expect(() => state().validateSuccessor(state(version: 3)), returnsNormally);
  });

  test('Reject snapshot rollback', () {
    expect(
      () => state().validateSuccessor(state(version: 1)),
      throwsFormatException,
    );
  });

  test('Reject same version with different token', () {
    expect(
      () => state().validateSuccessor(state(token: 'DD.EE.FF')),
      throwsFormatException,
    );
  });

  test('Reject clock rollback', () {
    expect(
      () => state().validateSuccessor(state(time: 999)),
      throwsFormatException,
    );
  });

  test('Reject authority change', () {
    expect(
      () => state().validateSuccessor(state(authority: 'other-authority')),
      throwsFormatException,
    );
  });

  test('Reject removal of trusted snapshot', () {
    expect(
      () => state().validateSuccessor(state(includeTrust: false)),
      throwsFormatException,
    );
  });

  test('Reject invalid stored version', () {
    expect(() => state(version: 0), throwsFormatException);
  });

  test('Reject malformed token', () {
    expect(() => state(token: 'invalid-token'), throwsFormatException);
  });

  test('Reject invalid ETag', () {
    expect(() => state(etag: 'invalid'), throwsFormatException);
  });

  test('Reject malformed stored state', () {
    expect(() => SnapshotState.fromJson({}), throwsFormatException);
  });

  test('Reject revocations without trust', () {
    expect(
      () => SnapshotState(
        authority: 'test-authority',
        lastTimeMs: 1000,
        revocations: SnapshotRecord(token: 'AA.BB.CC', version: 1),
      ),
      throwsFormatException,
    );
  });
}
