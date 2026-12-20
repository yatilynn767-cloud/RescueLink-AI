import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/backend/jws_verifier.dart';

String encode64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

void main() {
  final header = encode64(
    utf8.encode(
      jsonEncode({
        'alg': 'Ed25519',
        'kid': 'test-key',
        'typ': credentialTokenType,
      }),
    ),
  );

  final signature = encode64(List.filled(64, 0));

  final malformedPayloads = [
    '',
    'A',
    'AB',
    'AA=',
    'AA+',
    'AA/',
    'AA\n',
    'AA ',
    'invalid!',
    '\u1000',
  ];

  for (var i = 0; i < malformedPayloads.length; i++) {
    test('Reject malformed JWS payload case $i', () {
      final token = '$header.${malformedPayloads[i]}.$signature';

      expect(
        () => ParsedJws.parse(token, expectedType: credentialTokenType),
        throwsFormatException,
      );
    });
  }

  test('Accept canonical compact JWS structure', () {
    final payload = encode64(utf8.encode('{}'));

    final parsed = ParsedJws.parse(
      '$header.$payload.$signature',
      expectedType: credentialTokenType,
    );

    expect(parsed.kid, 'test-key');
    expect(parsed.type, credentialTokenType);
  });
}
