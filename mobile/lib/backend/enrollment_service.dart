import 'auth_service.dart';
import 'enrollment_crypto.dart';
import 'enrollment_models.dart';

enum EnrollmentPurpose { enroll, renew }

class EnrollmentService {
  EnrollmentService({
    required this.auth,
    required this.identity,
    EnrollmentCrypto? crypto,
  }) : crypto = crypto ?? EnrollmentCrypto();

  final AuthService auth;
  final EnrollmentIdentity identity;
  final EnrollmentCrypto crypto;

  static const endpoint = '/team/device-enrollments';

  Future<EnrollmentResult> enroll() => _submit(EnrollmentPurpose.enroll);

  Future<EnrollmentResult> renew() => _submit(EnrollmentPurpose.renew);

  Future<EnrollmentResult> _submit(EnrollmentPurpose purpose) =>
      auth.withSession((session) async {
        final member = session.profile;

        final response = await session.post('$endpoint/challenges', {
          'team_id': member.teamId,
          'device_id': identity.deviceId,
          'device_public_keys': identity.publicKeys,
          'purpose': purpose.name,
        });

        final challenge = parseEnrollmentChallenge(response);

        if (challenge.teamId != member.teamId ||
            challenge.deviceId != identity.deviceId) {
          throw const FormatException('Enrollment identity mismatch');
        }

        final proof = await crypto.createProof(
          identity: identity,
          challenge: challenge,
        );

        final result = await session.post(
          '$endpoint/${challenge.challengeId}/complete',
          proof,
        );

        return EnrollmentResult.fromJson(result);
      });

  Future<EnrollmentResult> getStatus(String enrollmentId) async {
    if (!isEnrollmentUuid(enrollmentId)) {
      throw const FormatException('Invalid enrollment ID');
    }

    final result = EnrollmentResult.fromJson(
      await auth.authorizedGet('$endpoint/$enrollmentId'),
    );

    if (result.enrollmentId != enrollmentId) {
      throw const FormatException('Enrollment response mismatch');
    }

    return result;
  }

  Future<CredentialDownload> downloadCredential() =>
      auth.withSession((session) async {
        final response = await session.get(
          '/team/devices/${identity.deviceId}/credential',
        );

        return CredentialDownload.fromJson(response);
      });
}
