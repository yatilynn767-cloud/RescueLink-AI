import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/enrollment_crypto.dart';
import 'package:rescuelink/backend/enrollment_models.dart';

void main() {
  const id = '11111111-1111-4111-8111-111111111111';
  const team = '22222222-2222-4222-8222-222222222222';

  Map<String, dynamic> challenge() => {
    'challenge_id': id,
    'team_id': team,
    'device_id': List.filled(64, 'a').join(),
    'nonce': enrollmentBase64(List.filled(32, 8)),
    'server_x25519_public_key': enrollmentBase64(List.filled(32, 7)),
    'expires_at_ms': 1798761660000,
  };

  Map<String, dynamic> result(String status, String? jws) => {
    'enrollment_id': id,
    'status': status,
    'credential_jws': jws,
  };

  test('Parse valid challenge', () {
    final value = parseEnrollmentChallenge(challenge());

    expect(value.challengeId, id);
    expect(value.teamId, team);
    expect(value.expiresAtMs, 1798761660000);
  });

  test('Reject missing nonce', () {
    final json = challenge()..remove('nonce');

    expect(() => parseEnrollmentChallenge(json), throwsFormatException);
  });

  test('Reject invalid expiry type', () {
    final json = challenge()..['expires_at_ms'] = '1798761660000';

    expect(() => parseEnrollmentChallenge(json), throwsFormatException);
  });

  test('Parse pending enrollment', () {
    final value = EnrollmentResult.fromJson(result('pending', null));

    expect(value.status, EnrollmentStatus.pending);
    expect(value.unverifiedJws, isNull);
  });

  test('Parse approved enrollment', () {
    final value = EnrollmentResult.fromJson(result('approved', 'aaa.bbb.ccc'));

    expect(value.status, EnrollmentStatus.approved);
    expect(value.unverifiedJws, 'aaa.bbb.ccc');
  });

  test('Approved enrollment may have no current credential', () {
    final value = EnrollmentResult.fromJson(result('approved', null));

    expect(value.status, EnrollmentStatus.approved);
    expect(value.unverifiedJws, isNull);
  });

  test('Parse rejected enrollment', () {
    expect(
      EnrollmentResult.fromJson(result('rejected', null)).status,
      EnrollmentStatus.rejected,
    );
  });

  test('Pending enrollment cannot include credential', () {
    expect(
      () => EnrollmentResult.fromJson(result('pending', 'aaa.bbb.ccc')),
      throwsFormatException,
    );
  });

  test('Rejected enrollment cannot include credential', () {
    expect(
      () => EnrollmentResult.fromJson(result('rejected', 'aaa.bbb.ccc')),
      throwsFormatException,
    );
  });

  test('Reject unknown enrollment status', () {
    expect(
      () => EnrollmentResult.fromJson(result('unknown', null)),
      throwsFormatException,
    );
  });

  test('Reject invalid enrollment ID', () {
    final json = result('pending', null)..['enrollment_id'] = 'invalid';

    expect(() => EnrollmentResult.fromJson(json), throwsFormatException);
  });

  test('Download available credential', () {
    final value = CredentialDownload.fromJson({
      'credential_jws': 'aaa.bbb.ccc',
    });

    expect(value.status, CredentialStatus.available);
    expect(value.unverifiedJws, 'aaa.bbb.ccc');
  });

  test('Handle expired credential', () {
    expect(
      CredentialDownload.fromJson({
        'status': 'expired',
        'credential_jws': null,
      }).status,
      CredentialStatus.expired,
    );
  });

  test('Handle not yet valid credential', () {
    expect(
      CredentialDownload.fromJson({
        'status': 'not_yet_valid',
        'credential_jws': null,
      }).status,
      CredentialStatus.notYetValid,
    );
  });

  test('Handle renewal required', () {
    expect(
      CredentialDownload.fromJson({
        'status': 'renewal_required',
        'credential_jws': null,
      }).status,
      CredentialStatus.renewalRequired,
    );
  });

  test('Reject expired response containing credential', () {
    expect(
      () => CredentialDownload.fromJson({
        'status': 'expired',
        'credential_jws': 'aaa.bbb.ccc',
      }),
      throwsFormatException,
    );
  });

  test('Reject malformed compact credential', () {
    expect(
      () => CredentialDownload.fromJson({'credential_jws': 'invalid'}),
      throwsFormatException,
    );
  });

  test('Reject missing available credential', () {
    expect(() => CredentialDownload.fromJson({}), throwsFormatException);
  });

  test('Reject unknown credential status', () {
    expect(
      () => CredentialDownload.fromJson({
        'status': 'unknown',
        'credential_jws': null,
      }),
      throwsFormatException,
    );
  });
}
