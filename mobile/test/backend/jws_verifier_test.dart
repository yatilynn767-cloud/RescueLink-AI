import 'dart:convert';

import 'package:cryptography/cryptography.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/jws_verifier.dart';
import 'package:rescuelink/backend/strict_json.dart';

String encode64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

void main() {
  late SimpleKeyPair keyPair;
  late String publicKey;

  const header =
      '{"alg":"Ed25519","typ":"rescuelink-trust+jws","kid":"test-root"}';

  setUp(() async {
    keyPair = await Ed25519().newKeyPairFromSeed(List.filled(32, 1));

    publicKey = encode64((await keyPair.extractPublicKey()).bytes);
  });

  Future<String> sign(String payload, {String protectedHeader = header}) async {
    final encodedHeader = encode64(utf8.encode(protectedHeader));

    final encodedPayload = encode64(utf8.encode(payload));

    final input = '$encodedHeader.$encodedPayload';

    final signature = await Ed25519().sign(
      ascii.encode(input),
      keyPair: keyPair,
    );

    return '$input.${encode64(signature.bytes)}';
  }

  Future<Map<String, dynamic>> verify(String token) => ParsedJws.parse(
    token,
    expectedType: trustTokenType,
  ).verify(trustedKid: 'test-root', trustedPublicKey: publicKey);

  test('Strict parser accepts valid nested JSON', () {
    expect(decodeStrictJson('{"a":[1,true,null,{"b":"value"}]}'), {
      'a': [
        1,
        true,
        null,
        {'b': 'value'},
      ],
    });
  });

  test('Reject duplicate top-level key', () {
    expect(() => decodeStrictJson('{"a":1,"a":2}'), throwsFormatException);
  });

  test('Reject duplicate nested key', () {
    expect(
      () => decodeStrictJson('{"a":{"b":1,"b":2}}'),
      throwsFormatException,
    );
  });

  test('Reject escaped duplicate key', () {
    expect(
      () => decodeStrictJson(r'{"a":1,"\u0061":2}'),
      throwsFormatException,
    );
  });

  test('Reject trailing JSON content', () {
    expect(() => decodeStrictJson('{"a":1}{}'), throwsFormatException);
  });

  test('Reject trailing comma', () {
    expect(() => decodeStrictJson('{"a":1,}'), throwsFormatException);
  });

  test('Reject excessive nesting', () {
    final nested =
        "${List.filled(40, '[').join()}0${List.filled(40, ']').join()}";

    expect(() => decodeStrictJson('{"a":$nested}'), throwsFormatException);
  });

  test('Valid Ed25519 signature verifies', () async {
    final token = await sign('{"schema_version":1}');

    expect(await verify(token), {'schema_version': 1});
  });

  test('Unicode payload verifies', () async {
    final token = await sign('{"name":"ကယ်ဆယ်ရေးအဖွဲ့"}');

    expect((await verify(token))['name'], 'ကယ်ဆယ်ရေးအဖွဲ့');
  });

  test('Tampered payload is rejected', () async {
    final token = await sign('{"version":1}');
    final parts = token.split('.');

    parts[1] = encode64(utf8.encode('{"version":2}'));

    await expectLater(verify(parts.join('.')), throwsFormatException);
  });

  test('Reject incorrect trusted key', () async {
    final token = await sign('{}');

    await expectLater(
      ParsedJws.parse(
        token,
        expectedType: trustTokenType,
      ).verify(trustedKid: 'different-root', trustedPublicKey: publicKey),
      throwsFormatException,
    );
  });

  test('Reject incorrect public key', () async {
    final token = await sign('{}');

    final other = await Ed25519().newKeyPairFromSeed(List.filled(32, 2));

    await expectLater(
      ParsedJws.parse(token, expectedType: trustTokenType).verify(
        trustedKid: 'test-root',
        trustedPublicKey: encode64((await other.extractPublicKey()).bytes),
      ),
      throwsFormatException,
    );
  });

  test('Reject incorrect algorithm', () async {
    final token = await sign(
      '{}',
      protectedHeader: header.replaceAll('Ed25519', 'EdDSA'),
    );

    expect(
      () => ParsedJws.parse(token, expectedType: trustTokenType),
      throwsFormatException,
    );
  });

  test('Reject incorrect token type', () async {
    final token = await sign('{}');

    expect(
      () => ParsedJws.parse(token, expectedType: credentialTokenType),
      throwsFormatException,
    );
  });

  test('Reject unsupported critical header', () async {
    final token = await sign(
      '{}',
      protectedHeader:
          '${header.substring(0, header.length - 1)},"crit":["custom"]}',
    );

    expect(
      () => ParsedJws.parse(token, expectedType: trustTokenType),
      throwsFormatException,
    );
  });

  test('Reject duplicate signed payload keys', () async {
    final token = await sign('{"version":1,"version":2}');

    await expectLater(verify(token), throwsFormatException);
  });

  test('Reject duplicate header keys', () async {
    final token = await sign(
      '{}',
      protectedHeader:
          '${header.substring(0, header.length - 1)},"kid":"test-root"}',
    );

    expect(
      () => ParsedJws.parse(token, expectedType: trustTokenType),
      throwsFormatException,
    );
  });

  test('Reject padded Base64URL', () {
    expect(() => decodeJwsBase64('AQ=='), throwsFormatException);
  });

  test('Reject invalid signature length', () async {
    final token = await sign('{}');
    final parts = token.split('.');
    parts[2] = 'AQ';

    expect(
      () => ParsedJws.parse(parts.join('.'), expectedType: trustTokenType),
      throwsFormatException,
    );
  });
}
