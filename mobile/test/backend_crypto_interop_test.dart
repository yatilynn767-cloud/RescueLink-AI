import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart' as crypto;
import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';

typedef Json = Map<String, dynamic>;

const trustType = 'rescuelink-trust+jws';
const credentialType = 'rescuelink-rescue-credential+jws';
const revocationType = 'rescuelink-revocations+jws';
const directoryType = 'rescuelink-team-directory+jws';

List<int> decode64(String value) {
  if (!RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value)) {
    throw const FormatException('Invalid Base64URL');
  }

  final bytes = base64Url.decode(base64Url.normalize(value));

  if (encode64(bytes) != value) {
    throw const FormatException('Non-canonical Base64URL');
  }

  return bytes;
}

String encode64(List<int> bytes) {
  return base64Url.encode(bytes).replaceAll('=', '');
}

Json decodeObject(String segment) {
  return jsonDecode(utf8.decode(decode64(segment))) as Json;
}

Future<Json> verifyJws(
  String token, {
  required String publicKey,
  required String expectedKid,
  required String expectedType,
}) async {
  final parts = token.split('.');

  if (parts.length != 3) {
    throw const FormatException('Invalid compact JWS');
  }

  final header = decodeObject(parts[0]);

  if (header.length != 3 ||
      header['alg'] != 'Ed25519' ||
      header['kid'] != expectedKid ||
      header['typ'] != expectedType) {
    throw const FormatException('Invalid JWS header');
  }

  final keyBytes = decode64(publicKey);
  final signatureBytes = decode64(parts[2]);

  if (keyBytes.length != 32 || signatureBytes.length != 64) {
    throw const FormatException('Invalid key or signature length');
  }

  final valid = await Ed25519().verify(
    ascii.encode('${parts[0]}.${parts[1]}'),
    signature: Signature(
      signatureBytes,
      publicKey: SimplePublicKey(keyBytes, type: KeyPairType.ed25519),
    ),
  );

  if (!valid) {
    throw const FormatException('Invalid JWS signature');
  }

  return decodeObject(parts[1]);
}

void validateTime(Json payload, int now) {
  final start = (payload['not_before_ms'] ?? payload['issued_at_ms']) as int;
  final expiry = payload['expires_at_ms'] as int;

  if (now < start || now >= expiry) {
    throw const FormatException('Outside validity period');
  }
}

Json resolveKey(Json trust, String kid, String purpose, int now) {
  final keys = (trust['keys'] as List).cast<Json>();

  final matches = keys
      .where((key) => key['kid'] == kid && key['purpose'] == purpose)
      .toList();

  if (matches.length != 1) {
    throw const FormatException('Untrusted operational key');
  }

  final key = matches.single;
  validateTime(key, now);
  return key;
}

void validateVersion(
  int incomingVersion,
  String incomingToken,
  int currentVersion,
  String currentToken,
) {
  if (incomingVersion < currentVersion) {
    throw const FormatException('Trust rollback');
  }

  if (incomingVersion == currentVersion && incomingToken != currentToken) {
    throw const FormatException('Version conflict');
  }
}

void validateRevocation(Json credential, Json snapshot, String kid) {
  if ((snapshot['revoked_credentials'] as List).contains(
        credential['credential_id'],
      ) ||
      (snapshot['revoked_devices'] as List).contains(credential['device_id']) ||
      (snapshot['revoked_issuer_kids'] as List).contains(kid) ||
      (snapshot['revoked_teams'] as List).contains(credential['team_id']) ||
      (snapshot['suspended_teams'] as List).contains(credential['team_id'])) {
    throw const FormatException('Credential is revoked or suspended');
  }
}

void main() {
  late Json fixture;
  late Json exchange;
  late Json root;
  late Json trust;
  late Json credential;
  late Json revocation;
  late Json directory;
  late Json negative;
  late int now;

  Future<Json> verifyTrust(String token, int time) async {
    final payload = await verifyJws(
      token,
      publicKey: root['public_key'] as String,
      expectedKid: root['kid'] as String,
      expectedType: trustType,
    );

    validateTime(payload, time);

    if (payload['issuer'] != 'rescuelink-authority' ||
        payload['schema_version'] != 1) {
      throw const FormatException('Invalid trust claims');
    }

    return payload;
  }

  Future<Json> verifyOperational(
    String token,
    String purpose,
    String type,
    int time,
  ) async {
    final trusted = await verifyTrust(trust['jws'] as String, time);
    final header = decodeObject(token.split('.').first);
    final kid = header['kid'] as String;
    final key = resolveKey(trusted, kid, purpose, time);

    final payload = await verifyJws(
      token,
      publicKey: key['public_key'] as String,
      expectedKid: kid,
      expectedType: type,
    );

    validateTime(payload, time);

    if (payload['issuer'] != 'rescuelink-authority' ||
        payload['schema_version'] != 1) {
      throw const FormatException('Invalid operational claims');
    }

    return payload;
  }

  Future<List<int>> deriveSharedSecret({required bool deviceSide}) async {
    final algorithm = X25519();

    final privateKey = decode64(
      exchange[deviceSide ? 'device_private_key' : 'server_private_key']
          as String,
    );

    final remoteKey = decode64(
      exchange[deviceSide ? 'server_public_key' : 'device_public_key']
          as String,
    );

    final keyPair = await algorithm.newKeyPairFromSeed(privateKey);

    final secret = await algorithm.sharedSecretKey(
      keyPair: keyPair,
      remotePublicKey: SimplePublicKey(remoteKey, type: KeyPairType.x25519),
    );

    return secret.extractBytes();
  }

  Future<List<int>> deriveExchangeKey() async {
    final sharedSecret = await deriveSharedSecret(deviceSide: true);

    final key = await Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
      secretKey: SecretKey(sharedSecret),
      nonce: decode64(exchange['nonce'] as String),
      info: ascii.encode('rescuelink:enrollment-exchange:v1'),
    );

    return key.extractBytes();
  }

  setUpAll(() {
    final file = File('../backend/tests/fixtures/offline_vectors.json');

    expect(file.existsSync(), isTrue);

    fixture = jsonDecode(file.readAsStringSync()) as Json;

    expect(fixture['fixture_version'], 1);
    expect(fixture['test_only'], isTrue);

    exchange = fixture['exchange'] as Json;
    root = fixture['root'] as Json;
    trust = fixture['trust'] as Json;
    credential = fixture['credential'] as Json;
    revocation = fixture['revocation'] as Json;
    directory = fixture['directory'] as Json;
    negative = fixture['negative_cases'] as Json;
    now = fixture['verification_time_ms'] as int;
  });

  group('Backend cryptographic interoperability', () {
    test('01 - Device ID matches Python SHA-256', () {
      final signingKey = decode64(
        exchange['device_signing_public_key'] as String,
      );
      final exchangeKey = decode64(exchange['device_public_key'] as String);

      final deviceId = crypto.sha256.convert([
        ...signingKey,
        ...exchangeKey,
      ]).toString();

      expect(deviceId, exchange['device_id']);
    });

    test('02 - X25519 device public key matches Python', () async {
      final pair = await X25519().newKeyPairFromSeed(
        decode64(exchange['device_private_key'] as String),
      );

      final publicKey = await pair.extractPublicKey();

      expect(encode64(publicKey.bytes), exchange['device_public_key']);
    });

    test('03 - X25519 server public key matches Python', () async {
      final pair = await X25519().newKeyPairFromSeed(
        decode64(exchange['server_private_key'] as String),
      );

      final publicKey = await pair.extractPublicKey();

      expect(encode64(publicKey.bytes), exchange['server_public_key']);
    });

    test('04 - Device shared secret matches Python', () async {
      final secret = await deriveSharedSecret(deviceSide: true);
      expect(encode64(secret), exchange['shared_secret']);
    });

    test('05 - Server shared secret matches Python', () async {
      final secret = await deriveSharedSecret(deviceSide: false);
      expect(encode64(secret), exchange['shared_secret']);
    });

    test('06 - Enrollment transcript matches Python', () {
      final transcript = [
        'rescuelink:device-enrollment:v1',
        exchange['challenge_id'],
        exchange['team_id'],
        exchange['device_id'],
        exchange['nonce'],
        exchange['server_public_key'],
      ].join('\n');

      expect(transcript, exchange['transcript']);
    });

    test('07 - HKDF exchange key matches Python', () async {
      final key = await deriveExchangeKey();
      expect(encode64(key), exchange['exchange_key']);
    });

    test('08 - HMAC exchange proof matches Python', () async {
      final key = await deriveExchangeKey();

      final mac = await Hmac.sha256().calculateMac(
        ascii.encode(exchange['transcript'] as String),
        secretKey: SecretKey(key),
      );

      expect(encode64(mac.bytes), exchange['exchange_proof']);
    });

    test('09 - Ed25519 enrollment proof verifies', () async {
      final valid = await Ed25519().verify(
        ascii.encode(exchange['transcript'] as String),
        signature: Signature(
          decode64(exchange['signing_proof'] as String),
          publicKey: SimplePublicKey(
            decode64(exchange['device_signing_public_key'] as String),
            type: KeyPairType.ed25519,
          ),
        ),
      );

      expect(valid, isTrue);
    });

    test('10 - Root-signed trust bundle verifies', () async {
      final payload = await verifyTrust(trust['jws'] as String, now);
      expect(payload, trust['expected_payload']);
    });

    test('11 - Rescue credential verifies', () async {
      final payload = await verifyOperational(
        credential['jws'] as String,
        'credential',
        credentialType,
        now,
      );

      expect(payload, credential['expected_payload']);
    });

    test('12 - Revocation snapshot verifies', () async {
      final payload = await verifyOperational(
        revocation['jws'] as String,
        'revocation',
        revocationType,
        now,
      );

      expect(payload, revocation['expected_payload']);
    });

    test('13 - Team directory verifies', () async {
      final payload = await verifyOperational(
        directory['jws'] as String,
        'directory',
        directoryType,
        now,
      );

      expect(payload, directory['expected_payload']);
    });

    test('14 - Embedded credential and device binding', () async {
      final payload = await verifyOperational(
        directory['jws'] as String,
        'directory',
        directoryType,
        now,
      );

      final team = (payload['teams'] as List).single as Json;
      final device = (team['devices'] as List).single as Json;

      final embedded = await verifyOperational(
        device['credential_jws'] as String,
        'credential',
        credentialType,
        now,
      );

      expect(embedded, credential['expected_payload']);
      expect(embedded['team_id'], team['team_id']);
      expect(embedded['device_id'], device['device_id']);
      expect(embedded['device_id'], exchange['device_id']);

      final keys = embedded['device_public_keys'] as Json;

      final fingerprint = crypto.sha256.convert([
        ...decode64(keys['s'] as String),
        ...decode64(keys['x'] as String),
      ]).toString();

      expect(fingerprint, embedded['device_id']);
    });

    test('15 - Tampered credential is rejected', () async {
      await expectLater(
        verifyOperational(
          negative['tampered_credential_jws'] as String,
          'credential',
          credentialType,
          now,
        ),
        throwsFormatException,
      );
    });

    test('16 - Tampered trust bundle is rejected', () async {
      await expectLater(
        verifyTrust(negative['tampered_trust_jws'] as String, now),
        throwsFormatException,
      );
    });

    test('17 - Wrong operational key purpose is rejected', () async {
      await expectLater(
        verifyOperational(
          credential['jws'] as String,
          'directory',
          credentialType,
          now,
        ),
        throwsFormatException,
      );
    });

    test('18 - Expired credential is rejected', () async {
      await expectLater(
        verifyOperational(
          credential['jws'] as String,
          'credential',
          credentialType,
          negative['expired_credential_verification_time_ms'] as int,
        ),
        throwsFormatException,
      );
    });

    test('19 - Expired trust bundle is rejected', () async {
      await expectLater(
        verifyTrust(
          trust['jws'] as String,
          negative['expired_trust_verification_time_ms'] as int,
        ),
        throwsFormatException,
      );
    });

    test('20 - Older signed trust version is rejected', () async {
      final currentToken = trust['jws'] as String;
      final incomingToken = trust['rollback_jws'] as String;

      final current = await verifyTrust(currentToken, now);
      final incoming = await verifyTrust(incomingToken, now);

      expect(
        () => validateVersion(
          incoming['version'] as int,
          incomingToken,
          current['version'] as int,
          currentToken,
        ),
        throwsFormatException,
      );
    });

    test('21 - Non-revoked credential is accepted', () async {
      final claims = await verifyOperational(
        credential['jws'] as String,
        'credential',
        credentialType,
        now,
      );

      final snapshot = await verifyOperational(
        revocation['jws'] as String,
        'revocation',
        revocationType,
        now,
      );

      final kid =
          decodeObject((credential['jws'] as String).split('.').first)['kid']
              as String;

      expect(() => validateRevocation(claims, snapshot, kid), returnsNormally);
    });

    test('22 - Revoked credential is rejected', () async {
      final claims = await verifyOperational(
        credential['jws'] as String,
        'credential',
        credentialType,
        now,
      );

      final snapshot = await verifyOperational(
        revocation['revoked_jws'] as String,
        'revocation',
        revocationType,
        now,
      );

      expect(snapshot, revocation['revoked_payload']);

      final kid =
          decodeObject((credential['jws'] as String).split('.').first)['kid']
              as String;

      expect(
        () => validateRevocation(claims, snapshot, kid),
        throwsFormatException,
      );
    });

    test('23 - Modified enrollment transcript is rejected', () async {
      final valid = await Ed25519().verify(
        ascii.encode('${exchange['transcript']}\n'),
        signature: Signature(
          decode64(exchange['signing_proof'] as String),
          publicKey: SimplePublicKey(
            decode64(exchange['device_signing_public_key'] as String),
            type: KeyPairType.ed25519,
          ),
        ),
      );

      expect(valid, isFalse);
    });
  });
}
