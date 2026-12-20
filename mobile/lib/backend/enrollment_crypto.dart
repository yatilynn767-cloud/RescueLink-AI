import 'dart:convert';

import 'package:crypto/crypto.dart' as hashing;
import 'package:cryptography/cryptography.dart';

String enrollmentBase64(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

List<int> decodeEnrollmentBase64(String value, int length) {
  if (!RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value)) {
    throw const FormatException('Invalid Base64URL');
  }

  final bytes = base64Url.decode(base64Url.normalize(value));

  if (bytes.length != length || enrollmentBase64(bytes) != value) {
    throw const FormatException('Invalid encoded key or proof');
  }

  return bytes;
}

bool isEnrollmentUuid(String value) => RegExp(
  r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$',
).hasMatch(value);

class EnrollmentIdentity {
  EnrollmentIdentity({
    required List<int> signingPublicKey,
    required List<int> exchangePublicKey,
    required this.sign,
    required this.exchange,
  }) : signingPublicKey = List.unmodifiable(signingPublicKey),
       exchangePublicKey = List.unmodifiable(exchangePublicKey) {
    if (signingPublicKey.length != 32 || exchangePublicKey.length != 32) {
      throw const FormatException('Invalid device public keys');
    }
  }

  final List<int> signingPublicKey;
  final List<int> exchangePublicKey;

  final Future<List<int>> Function(List<int>) sign;
  final Future<SecretKey> Function(List<int>) exchange;

  String get deviceId => hashing.sha256.convert([
    ...signingPublicKey,
    ...exchangePublicKey,
  ]).toString();

  Map<String, dynamic> get publicKeys => {
    's': enrollmentBase64(signingPublicKey),
    'x': enrollmentBase64(exchangePublicKey),
  };
}

class EnrollmentChallenge {
  EnrollmentChallenge({
    required this.challengeId,
    required this.teamId,
    required this.deviceId,
    required this.nonce,
    required this.serverPublicKey,
    required this.expiresAtMs,
  }) {
    if (!isEnrollmentUuid(challengeId) ||
        !isEnrollmentUuid(teamId) ||
        !RegExp(r'^[0-9a-f]{64}$').hasMatch(deviceId)) {
      throw const FormatException('Invalid challenge identity');
    }

    decodeEnrollmentBase64(nonce, 32);
    decodeEnrollmentBase64(serverPublicKey, 32);

    if (expiresAtMs <= 0) {
      throw const FormatException('Invalid challenge expiry');
    }
  }

  final String challengeId;
  final String teamId;
  final String deviceId;
  final String nonce;
  final String serverPublicKey;
  final int expiresAtMs;

  String get transcript => [
    'rescuelink:device-enrollment:v1',
    challengeId,
    teamId,
    deviceId,
    nonce,
    serverPublicKey,
  ].join('\n');

  void validateTime(int nowMs) {
    if (nowMs >= expiresAtMs) {
      throw const FormatException('Enrollment challenge expired');
    }
  }
}

class EnrollmentCrypto {
  Future<Map<String, dynamic>> createProof({
    required EnrollmentIdentity identity,
    required EnrollmentChallenge challenge,
    int? nowMs,
  }) async {
    final clock = nowMs ?? DateTime.now().millisecondsSinceEpoch;

    challenge.validateTime(clock);

    if (identity.deviceId != challenge.deviceId) {
      throw const FormatException('Device identity mismatch');
    }

    final transcript = ascii.encode(challenge.transcript);

    final signature = await identity.sign(transcript);

    if (signature.length != 64) {
      throw const FormatException('Invalid signing proof');
    }

    final signatureValid = await Ed25519().verify(
      transcript,
      signature: Signature(
        signature,
        publicKey: SimplePublicKey(
          identity.signingPublicKey,
          type: KeyPairType.ed25519,
        ),
      ),
    );

    if (!signatureValid) {
      throw const FormatException('Signing key mismatch');
    }

    final shared = await identity.exchange(
      decodeEnrollmentBase64(challenge.serverPublicKey, 32),
    );

    final sharedBytes = await shared.extractBytes();

    if (sharedBytes.length != 32 || sharedBytes.every((byte) => byte == 0)) {
      throw const FormatException('Invalid shared secret');
    }

    final proofKey = await Hkdf(hmac: Hmac.sha256(), outputLength: 32)
        .deriveKey(
          secretKey: shared,
          nonce: decodeEnrollmentBase64(challenge.nonce, 32),
          info: ascii.encode('rescuelink:enrollment-exchange:v1'),
        );

    final exchangeProof = await Hmac.sha256().calculateMac(
      transcript,
      secretKey: proofKey,
    );

    challenge.validateTime(nowMs ?? DateTime.now().millisecondsSinceEpoch);

    return {
      'signing_proof': enrollmentBase64(signature),
      'exchange_proof': enrollmentBase64(exchangeProof.bytes),
    };
  }
}
