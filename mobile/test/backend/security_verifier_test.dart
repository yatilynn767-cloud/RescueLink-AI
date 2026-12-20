import 'dart:convert';
import 'dart:io';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/security_verifier.dart';

typedef Json = Map<String, dynamic>;

String encode64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

void main() {
  late Json fixture;
  late Json root;
  late Json trust;
  late Json credential;
  late Json revocation;
  late Json negative;
  late Json claims;
  late OfflineSecurityVerifier verifier;
  late int now;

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
    credential = fixture['credential'] as Json;
    revocation = fixture['revocation'] as Json;
    negative = fixture['negative_cases'] as Json;
    claims = credential['expected_payload'] as Json;
  });

  setUp(() {
    now = fixture['verification_time_ms'] as int;

    verifier = OfflineSecurityVerifier(
      rootKid: root['kid'] as String,
      rootPublicKey: root['public_key'] as String,
      clock: () => now,
    );
  });

  Future<void> prepare() async {
    await verifier.installTrust(trust['jws'] as String);

    await verifier.installRevocations(revocation['jws'] as String);
  }

  Future<VerifiedCredential> verify({
    String? token,
    String? deviceId,
    String? teamId,
    String township = 'TEST-TOWNSHIP-001',
    String permission = 'sos:receive',
  }) => verifier.verifyCredential(
    token ?? credential['jws'] as String,
    expectedDeviceId: deviceId ?? claims['device_id'] as String,
    expectedTeamId: teamId ?? claims['team_id'] as String,
    townshipId: township,
    permission: permission,
  );

  Future<String> signTestToken(
    Json payload, {
    required String kid,
    required String type,
    required int seed,
  }) async {
    final key = await Ed25519().newKeyPairFromSeed(List.filled(32, seed));

    final header = encode64(
      utf8.encode(jsonEncode({'alg': 'Ed25519', 'kid': kid, 'typ': type})),
    );

    final body = encode64(utf8.encode(jsonEncode(payload)));

    final input = '$header.$body';

    final signature = await Ed25519().sign(ascii.encode(input), keyPair: key);

    return '$input.${encode64(signature.bytes)}';
  }

  Future<String> signedRevocations(String field, String value) {
    final payload = Json.from(revocation['expected_payload'] as Json);

    payload['version'] = 2;
    payload[field] = [value];

    return signTestToken(
      payload,
      kid: 'test-revocation-01',
      type: 'rescuelink-revocations+jws',
      seed: 3,
    );
  }

  test('Python trust bundle is accepted', () async {
    await verifier.installTrust(trust['jws'] as String);

    expect(verifier.trustVersion, 2);
  });

  test('Python revocation snapshot is accepted', () async {
    await prepare();

    expect(verifier.revocationVersion, 1);
  });

  test('Python credential is fully verified', () async {
    await prepare();

    final result = await verify();

    expect(result.deviceId, claims['device_id']);
    expect(result.teamId, claims['team_id']);
    expect(result.credentialId, claims['credential_id']);
    expect(result.permissions, contains('sos:receive'));
    expect(result.coverage, contains('TEST-TOWNSHIP-001'));
  });

  test('Missing trust fails closed', () async {
    await expectLater(
      verifier.installRevocations(revocation['jws'] as String),
      throwsFormatException,
    );
  });

  test('Missing revocations fails closed', () async {
    await verifier.installTrust(trust['jws'] as String);

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject tampered trust bundle', () async {
    await expectLater(
      verifier.installTrust(negative['tampered_trust_jws'] as String),
      throwsFormatException,
    );

    expect(verifier.trustVersion, isNull);
  });

  test('Reject tampered credential', () async {
    await prepare();

    await expectLater(
      verify(token: negative['tampered_credential_jws'] as String),
      throwsFormatException,
    );
  });

  test('Reject trust rollback', () async {
    await prepare();

    await expectLater(
      verifier.installTrust(trust['rollback_jws'] as String),
      throwsFormatException,
    );

    expect(verifier.trustVersion, 2);
  });

  test('Accept identical snapshot retry', () async {
    await prepare();
    await prepare();

    expect(verifier.trustVersion, 2);
    expect(verifier.revocationVersion, 1);
  });

  test('Reject incorrect device', () async {
    await prepare();

    await expectLater(
      verify(deviceId: List.filled(64, 'a').join()),
      throwsFormatException,
    );
  });

  test('Reject incorrect team', () async {
    await prepare();

    await expectLater(
      verify(teamId: '99999999-9999-4999-8999-999999999999'),
      throwsFormatException,
    );
  });

  test('Reject unauthorized township', () async {
    await prepare();

    await expectLater(
      verify(township: 'OTHER-TOWNSHIP'),
      throwsFormatException,
    );
  });

  test('Reject unauthorized permission', () async {
    await prepare();

    await expectLater(
      verify(permission: 'admin:approve'),
      throwsFormatException,
    );
  });

  test('Reject exact credential expiry boundary', () async {
    await prepare();

    now = claims['expires_at_ms'] as int;

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject expired trust', () async {
    now = negative['expired_trust_verification_time_ms'] as int;

    await expectLater(
      verifier.installTrust(trust['jws'] as String),
      throwsFormatException,
    );
  });

  test('Reject expired revocation snapshot', () async {
    await prepare();

    final payload = revocation['expected_payload'] as Json;

    now = payload['expires_at_ms'] as int;

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject revoked credential', () async {
    await prepare();

    await verifier.installRevocations(revocation['revoked_jws'] as String);

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject revocation rollback', () async {
    await prepare();

    await verifier.installRevocations(revocation['revoked_jws'] as String);

    await expectLater(
      verifier.installRevocations(revocation['jws'] as String),
      throwsFormatException,
    );

    expect(verifier.revocationVersion, 2);
  });

  test('Reject revoked device', () async {
    await prepare();

    await verifier.installRevocations(
      await signedRevocations('revoked_devices', claims['device_id'] as String),
    );

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject revoked team', () async {
    await prepare();

    await verifier.installRevocations(
      await signedRevocations('revoked_teams', claims['team_id'] as String),
    );

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject suspended team', () async {
    await prepare();

    await verifier.installRevocations(
      await signedRevocations('suspended_teams', claims['team_id'] as String),
    );

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject revoked credential issuer', () async {
    await prepare();

    await verifier.installRevocations(
      await signedRevocations('revoked_issuer_kids', 'test-credential-01'),
    );

    await expectLater(verify(), throwsFormatException);
  });

  test('Reject self-revoked snapshot issuer', () async {
    await prepare();

    await expectLater(
      verifier.installRevocations(
        await signedRevocations('revoked_issuer_kids', 'test-revocation-01'),
      ),
      throwsFormatException,
    );
  });

  test('Reject conflicting snapshot version', () async {
    await prepare();

    final payload = Json.from(revocation['expected_payload'] as Json);

    payload['suspended_teams'] = [claims['team_id']];

    final token = await signTestToken(
      payload,
      kid: 'test-revocation-01',
      type: 'rescuelink-revocations+jws',
      seed: 3,
    );

    await expectLater(
      verifier.installRevocations(token),
      throwsFormatException,
    );
  });

  test('Reject removal of permanent revocation', () async {
    await prepare();

    await verifier.installRevocations(revocation['revoked_jws'] as String);

    final payload = Json.from(revocation['expected_payload'] as Json);

    payload['version'] = 3;

    final token = await signTestToken(
      payload,
      kid: 'test-revocation-01',
      type: 'rescuelink-revocations+jws',
      seed: 3,
    );

    await expectLater(
      verifier.installRevocations(token),
      throwsFormatException,
    );
  });

  test('Reject clock rollback', () async {
    await prepare();

    now -= 1;

    await expectLater(verify(), throwsFormatException);
  });

  test('Serialize concurrent snapshot updates', () async {
    await prepare();

    final newer = verifier.installRevocations(
      revocation['revoked_jws'] as String,
    );

    final older = verifier.installRevocations(revocation['jws'] as String);

    final rejected = expectLater(older, throwsFormatException);

    await newer;
    await rejected;

    expect(verifier.revocationVersion, 2);
  });

  test('Verified permissions cannot be modified', () async {
    await prepare();

    final result = await verify();

    expect(
      () => result.permissions.add('admin:approve'),
      throwsUnsupportedError,
    );
  });
}
