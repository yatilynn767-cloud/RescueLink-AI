import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/enrollment_crypto.dart';
import 'package:rescuelink/backend/relay_identity_adapter.dart';
import 'package:rescuelink/relay_protocol.dart';

void main() {
  late RelayIdentity relay;

  setUp(() async {
    relay = await RelayIdentity.fromSeeds(
      List.filled(32, 5),
      List.filled(32, 6),
    );
  });

  test('Adapter preserves existing device identity', () {
    final identity = adaptRelayIdentity(relay);

    expect(identity.deviceId, relay.public.id);
    expect(identity.publicKeys, relay.public.toJson());
  });

  test('Adapter preserves existing signing key', () async {
    final identity = adaptRelayIdentity(relay);
    final message = [1, 2, 3, 4];

    expect(await identity.sign(message), await relay.sign(message));
  });

  test('Adapter uses raw X25519 shared secret', () async {
    final server = await X25519().newKeyPairFromSeed(List.filled(32, 7));

    final serverPublic = await server.extractPublicKey();

    final identity = adaptRelayIdentity(relay);

    final actual = await identity.exchange(serverPublic.bytes);

    final expected = await X25519().sharedSecretKey(
      keyPair: server,
      remotePublicKey: SimplePublicKey(
        relay.public.exchange,
        type: KeyPairType.x25519,
      ),
    );

    expect(await actual.extractBytes(), await expected.extractBytes());
  });

  test('Reject invalid server key length', () {
    final identity = adaptRelayIdentity(relay);

    expect(() => identity.exchange([1, 2, 3]), throwsFormatException);
  });

  test('Existing identity generates enrollment proofs', () async {
    final server = await X25519().newKeyPairFromSeed(List.filled(32, 7));

    final identity = adaptRelayIdentity(relay);

    const now = 1798761600000;

    final challenge = EnrollmentChallenge(
      challengeId: '11111111-1111-4111-8111-111111111111',
      teamId: '22222222-2222-4222-8222-222222222222',
      deviceId: relay.public.id,
      nonce: enrollmentBase64(List.filled(32, 8)),
      serverPublicKey: enrollmentBase64(
        (await server.extractPublicKey()).bytes,
      ),
      expiresAtMs: now + 60000,
    );

    final proof = await EnrollmentCrypto().createProof(
      identity: identity,
      challenge: challenge,
      nowMs: now,
    );

    expect(proof['signing_proof'], hasLength(86));
    expect(proof['exchange_proof'], hasLength(43));
  });
}
