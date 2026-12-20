import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/enrollment_crypto.dart';

void main() {
  late SimpleKeyPair signing;
  late SimpleKeyPair exchange;
  late SimpleKeyPair server;
  late EnrollmentIdentity identity;
  late EnrollmentChallenge challenge;

  const now = 1798761600000;

  setUp(() async {
    signing = await Ed25519().newKeyPairFromSeed(List.filled(32, 5));

    exchange = await X25519().newKeyPairFromSeed(List.filled(32, 6));

    server = await X25519().newKeyPairFromSeed(List.filled(32, 7));

    identity = EnrollmentIdentity(
      signingPublicKey: (await signing.extractPublicKey()).bytes,
      exchangePublicKey: (await exchange.extractPublicKey()).bytes,
      sign: (message) async =>
          (await Ed25519().sign(message, keyPair: signing)).bytes,
      exchange: (remote) => X25519().sharedSecretKey(
        keyPair: exchange,
        remotePublicKey: SimplePublicKey(remote, type: KeyPairType.x25519),
      ),
    );

    challenge = EnrollmentChallenge(
      challengeId: '11111111-1111-4111-8111-111111111111',
      teamId: '22222222-2222-4222-8222-222222222222',
      deviceId: identity.deviceId,
      nonce: enrollmentBase64(List.filled(32, 8)),
      serverPublicKey: enrollmentBase64(
        (await server.extractPublicKey()).bytes,
      ),
      expiresAtMs: now + 60000,
    );
  });

  test('Device fingerprint is lowercase SHA256 hex', () {
    expect(identity.deviceId, matches(RegExp(r'^[0-9a-f]{64}$')));
  });

  test('Public keys use unpadded Base64URL', () {
    expect(identity.publicKeys['s'], hasLength(43));
    expect(identity.publicKeys['x'], hasLength(43));
    expect(identity.publicKeys['s'], isNot(contains('=')));
  });

  test('Transcript has exact LF separators', () {
    expect(challenge.transcript.split('\n'), hasLength(6));
    expect(challenge.transcript, isNot(endsWith('\n')));
    expect(challenge.transcript, isNot(contains('\r')));
  });

  test('Signing proof verifies independently', () async {
    final proof = await EnrollmentCrypto().createProof(
      identity: identity,
      challenge: challenge,
      nowMs: now,
    );

    final valid = await Ed25519().verify(
      ascii.encode(challenge.transcript),
      signature: Signature(
        decodeEnrollmentBase64(proof['signing_proof'] as String, 64),
        publicKey: await signing.extractPublicKey(),
      ),
    );

    expect(valid, isTrue);
  });

  test('Server independently verifies exchange proof', () async {
    final proof = await EnrollmentCrypto().createProof(
      identity: identity,
      challenge: challenge,
      nowMs: now,
    );

    final shared = await X25519().sharedSecretKey(
      keyPair: server,
      remotePublicKey: await exchange.extractPublicKey(),
    );

    final key = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
      secretKey: shared,
      nonce: decodeEnrollmentBase64(challenge.nonce, 32),
      info: ascii.encode('rescuelink:enrollment-exchange:v1'),
    );

    final expected = await Hmac.sha256().calculateMac(
      ascii.encode(challenge.transcript),
      secretKey: key,
    );

    expect(proof['exchange_proof'], enrollmentBase64(expected.bytes));
  });

  test('Expired challenge is rejected', () async {
    await expectLater(
      EnrollmentCrypto().createProof(
        identity: identity,
        challenge: challenge,
        nowMs: challenge.expiresAtMs,
      ),
      throwsFormatException,
    );
  });

  test('Incorrect device identity is rejected', () async {
    final invalid = EnrollmentChallenge(
      challengeId: challenge.challengeId,
      teamId: challenge.teamId,
      deviceId: List.filled(64, '0').join(),
      nonce: challenge.nonce,
      serverPublicKey: challenge.serverPublicKey,
      expiresAtMs: challenge.expiresAtMs,
    );

    await expectLater(
      EnrollmentCrypto().createProof(
        identity: identity,
        challenge: invalid,
        nowMs: now,
      ),
      throwsFormatException,
    );
  });

  test('Padded Base64URL is rejected', () {
    expect(
      () => decodeEnrollmentBase64('${challenge.nonce}=', 32),
      throwsFormatException,
    );
  });

  test('Invalid key length is rejected', () {
    expect(() => decodeEnrollmentBase64('AQ', 32), throwsFormatException);
  });

  test('All-zero shared secret is rejected', () async {
    final invalid = EnrollmentIdentity(
      signingPublicKey: identity.signingPublicKey,
      exchangePublicKey: identity.exchangePublicKey,
      sign: identity.sign,
      exchange: (_) async => SecretKey(List.filled(32, 0)),
    );

    await expectLater(
      EnrollmentCrypto().createProof(
        identity: invalid,
        challenge: challenge,
        nowMs: now,
      ),
      throwsFormatException,
    );
  });

  test('Invalid signing proof is rejected', () async {
    final invalid = EnrollmentIdentity(
      signingPublicKey: identity.signingPublicKey,
      exchangePublicKey: identity.exchangePublicKey,
      sign: (_) async => List.filled(64, 0),
      exchange: identity.exchange,
    );

    await expectLater(
      EnrollmentCrypto().createProof(
        identity: invalid,
        challenge: challenge,
        nowMs: now,
      ),
      throwsFormatException,
    );
  });

  test('Proof contains only public proof fields', () async {
    final proof = await EnrollmentCrypto().createProof(
      identity: identity,
      challenge: challenge,
      nowMs: now,
    );

    expect(proof.keys, unorderedEquals(['signing_proof', 'exchange_proof']));

    expect(proof['signing_proof'], hasLength(86));
    expect(proof['exchange_proof'], hasLength(43));
  });
}
