import 'dart:io';
import 'dart:math';

import 'package:cryptography/cryptography.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:rescuelink/backend/enrollment_crypto.dart';
import 'package:rescuelink/backend/relay_identity_adapter.dart';
import 'package:rescuelink/relay_protocol.dart';

List<int> randomBytes(int length) {
  final random = Random.secure();

  return List<int>.generate(length, (_) => random.nextInt(256));
}

Future<void> benchmark(
  String name,
  Future<void> Function() operation, {
  int iterations = 100,
}) async {
  for (var i = 0; i < 5; i++) {
    await operation();
  }

  final samples = <double>[];

  for (var i = 0; i < iterations; i++) {
    final stopwatch = Stopwatch()..start();

    await operation();

    stopwatch.stop();

    samples.add(stopwatch.elapsedMicroseconds / 1000.0);
  }

  samples.sort();

  final mean = samples.reduce((a, b) => a + b) / samples.length;

  double percentile(double value) {
    final index = (samples.length * value).ceil() - 1;

    return samples[index];
  }

  debugPrint('===== $name =====');
  debugPrint('Iterations: $iterations');
  debugPrint('Min: ${samples.first.toStringAsFixed(3)} ms');
  debugPrint('Mean: ${mean.toStringAsFixed(3)} ms');
  debugPrint('P50: ${percentile(0.50).toStringAsFixed(3)} ms');
  debugPrint('P95: ${percentile(0.95).toStringAsFixed(3)} ms');
  debugPrint('P99: ${percentile(0.99).toStringAsFixed(3)} ms');
  debugPrint('Max: ${samples.last.toStringAsFixed(3)} ms');
}

void main() {
  final enabled = Platform.environment['RESCUELINK_BENCHMARK'] == '1';

  test(
    'Cryptographic performance benchmark',
    () async {
      final ed25519 = Ed25519();
      final x25519 = X25519();

      final signingPair = await ed25519.newKeyPair();
      final exchangePair = await x25519.newKeyPair();
      final serverPair = await x25519.newKeyPair();

      final serverPublic = await serverPair.extractPublicKey();

      final message = randomBytes(256);

      final signature = await ed25519.sign(message, keyPair: signingPair);

      final relay = await RelayIdentity.fromSeeds(
        randomBytes(32),
        randomBytes(32),
      );

      final identity = adaptRelayIdentity(relay);

      final challenge = EnrollmentChallenge(
        challengeId: '11111111-1111-4111-8111-111111111111',
        teamId: '22222222-2222-4222-8222-222222222222',
        deviceId: identity.deviceId,
        nonce: enrollmentBase64(randomBytes(32)),
        serverPublicKey: enrollmentBase64(serverPublic.bytes),
        expiresAtMs: DateTime.now().millisecondsSinceEpoch + 600000,
      );

      await benchmark('Device identity generation', () async {
        final generated = await RelayIdentity.fromSeeds(
          randomBytes(32),
          randomBytes(32),
        );

        final adapted = adaptRelayIdentity(generated);

        expect(adapted.deviceId.length, 64);
      });

      await benchmark('Ed25519 signing', () async {
        final result = await ed25519.sign(message, keyPair: signingPair);

        expect(result.bytes.length, 64);
      });

      await benchmark('Ed25519 signature verification', () async {
        final valid = await ed25519.verify(message, signature: signature);

        expect(valid, isTrue);
      });

      await benchmark('X25519 shared secret', () async {
        final secret = await x25519.sharedSecretKey(
          keyPair: exchangePair,
          remotePublicKey: serverPublic,
        );

        expect((await secret.extractBytes()).length, 32);
      });

      await benchmark('Complete enrollment proof', () async {
        final proof = await EnrollmentCrypto().createProof(
          identity: identity,
          challenge: challenge,
        );

        expect(proof['signing_proof'], isNotNull);
        expect(proof['exchange_proof'], isNotNull);
      });

      debugPrint('STEP 38B CRYPTO BENCHMARK PASSED');
    },
    skip: !enabled,
    timeout: const Timeout(Duration(minutes: 5)),
  );
}
