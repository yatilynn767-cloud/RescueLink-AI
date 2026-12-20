import 'enrollment_crypto.dart';

enum EnrollmentStatus { pending, approved, rejected }

enum CredentialStatus { available, expired, notYetValid, renewalRequired }

String _requiredString(Map<String, dynamic> json, String key) {
  final value = json[key];

  if (value is! String || value.isEmpty) {
    throw FormatException('Invalid $key');
  }

  return value;
}

String? _credentialJws(Map<String, dynamic> json) {
  final value = json['credential_jws'];

  if (value == null) return null;

  if (value is! String ||
      value.length > 65536 ||
      !RegExp(
        r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$',
      ).hasMatch(value)) {
    throw const FormatException('Invalid credential format');
  }

  return value;
}

EnrollmentChallenge parseEnrollmentChallenge(Map<String, dynamic> json) {
  final expires = json['expires_at_ms'];

  if (expires is! int) {
    throw const FormatException('Invalid challenge expiry');
  }

  return EnrollmentChallenge(
    challengeId: _requiredString(json, 'challenge_id'),
    teamId: _requiredString(json, 'team_id'),
    deviceId: _requiredString(json, 'device_id'),
    nonce: _requiredString(json, 'nonce'),
    serverPublicKey: _requiredString(json, 'server_x25519_public_key'),
    expiresAtMs: expires,
  );
}

class EnrollmentResult {
  const EnrollmentResult._({
    required this.enrollmentId,
    required this.status,
    required this.unverifiedJws,
  });

  final String enrollmentId;
  final EnrollmentStatus status;

  // Never use this value as authorization before verification.
  final String? unverifiedJws;

  factory EnrollmentResult.fromJson(Map<String, dynamic> json) {
    final id = _requiredString(json, 'enrollment_id');

    if (!isEnrollmentUuid(id)) {
      throw const FormatException('Invalid enrollment ID');
    }

    final status = switch (json['status']) {
      'pending' => EnrollmentStatus.pending,
      'approved' => EnrollmentStatus.approved,
      'rejected' => EnrollmentStatus.rejected,
      _ => throw const FormatException('Unknown enrollment status'),
    };

    final jws = _credentialJws(json);

    if (status != EnrollmentStatus.approved && jws != null) {
      throw const FormatException('Unexpected credential');
    }

    return EnrollmentResult._(
      enrollmentId: id,
      status: status,
      unverifiedJws: jws,
    );
  }
}

class CredentialDownload {
  const CredentialDownload._(this.status, this.unverifiedJws);

  final CredentialStatus status;
  final String? unverifiedJws;

  factory CredentialDownload.fromJson(Map<String, dynamic> json) {
    final jws = _credentialJws(json);

    final status = switch (json['status']) {
      null when !json.containsKey('status') => CredentialStatus.available,
      'expired' => CredentialStatus.expired,
      'not_yet_valid' => CredentialStatus.notYetValid,
      'renewal_required' => CredentialStatus.renewalRequired,
      _ => throw const FormatException('Unknown credential status'),
    };

    if ((status == CredentialStatus.available) != (jws != null)) {
      throw const FormatException('Inconsistent credential response');
    }

    return CredentialDownload._(status, jws);
  }
}
