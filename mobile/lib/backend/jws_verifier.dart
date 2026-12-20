import 'dart:convert';

import 'package:cryptography/cryptography.dart';

import 'strict_json.dart';

const trustTokenType = 'rescuelink-trust+jws';
const credentialTokenType = 'rescuelink-rescue-credential+jws';
const revocationTokenType = 'rescuelink-revocations+jws';
const directoryTokenType = 'rescuelink-team-directory+jws';

List<int> decodeJwsBase64(String value, {int? expectedLength}) {
  if (!RegExp(r'^[A-Za-z0-9_-]+$').hasMatch(value)) {
    throw const FormatException('Invalid Base64URL');
  }

  final bytes = base64Url.decode(base64Url.normalize(value));

  if (base64Url.encode(bytes).replaceAll('=', '') != value) {
    throw const FormatException('Non-canonical Base64URL');
  }

  if (expectedLength != null && bytes.length != expectedLength) {
    throw const FormatException('Invalid byte length');
  }

  return bytes;
}

class ParsedJws {
  ParsedJws._(this._parts, this.kid, this.type);

  final List<String> _parts;
  final String kid;
  final String type;

  factory ParsedJws.parse(String token, {required String expectedType}) {
    if (token.length > 1024 * 1024) {
      throw const FormatException('JWS too large');
    }

    final parts = token.split('.');

    if (parts.length != 3 || parts.any((part) => part.isEmpty)) {
      throw const FormatException('Invalid compact JWS');
    }

    final header = decodeStrictJson(utf8.decode(decodeJwsBase64(parts[0])));

    if (header.length != 3 ||
        header['alg'] != 'Ed25519' ||
        header['typ'] != expectedType ||
        !header.containsKey('kid')) {
      throw const FormatException('Invalid JWS header');
    }

    final kid = header['kid'];

    if (kid is! String || kid.isEmpty || kid.length > 256) {
      throw const FormatException('Invalid key identifier');
    }

    // Reject malformed payload encoding before signature verification.
    decodeJwsBase64(parts[1]);
    decodeJwsBase64(parts[2], expectedLength: 64);

    return ParsedJws._(List.unmodifiable(parts), kid, expectedType);
  }

  Future<Map<String, dynamic>> verify({
    required String trustedKid,
    required String trustedPublicKey,
  }) async {
    if (kid != trustedKid) {
      throw const FormatException('Untrusted signing key');
    }

    final key = SimplePublicKey(
      decodeJwsBase64(trustedPublicKey, expectedLength: 32),
      type: KeyPairType.ed25519,
    );

    final valid = await Ed25519().verify(
      ascii.encode('${_parts[0]}.${_parts[1]}'),
      signature: Signature(
        decodeJwsBase64(_parts[2], expectedLength: 64),
        publicKey: key,
      ),
    );

    if (!valid) {
      throw const FormatException('Invalid JWS signature');
    }

    return decodeStrictJson(utf8.decode(decodeJwsBase64(_parts[1])));
  }
}
