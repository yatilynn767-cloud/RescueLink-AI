import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class TokenPair {
  const TokenPair({
    required this.accessToken,
    required this.refreshToken,
    required this.expiresAtMs,
  });

  final String accessToken;
  final String refreshToken;
  final int expiresAtMs;

  factory TokenPair.fromResponse(Map<String, dynamic> json) {
    final access = json['access_token'];
    final refresh = json['refresh_token'];
    final expires = json['expires_in'];

    if (access is! String ||
        access.isEmpty ||
        refresh is! String ||
        refresh.isEmpty ||
        expires is! int ||
        expires <= 0 ||
        json['token_type'] != 'bearer') {
      throw const FormatException('Invalid token response');
    }

    return TokenPair(
      accessToken: access,
      refreshToken: refresh,
      expiresAtMs: DateTime.now().millisecondsSinceEpoch + expires * 1000,
    );
  }

  factory TokenPair.fromStorage(Map<String, dynamic> json) {
    final access = json['access_token'];
    final refresh = json['refresh_token'];
    final expires = json['expires_at_ms'];

    if (access is! String ||
        access.isEmpty ||
        refresh is! String ||
        refresh.isEmpty ||
        expires is! int ||
        expires <= 0) {
      throw const FormatException('Invalid stored tokens');
    }

    return TokenPair(
      accessToken: access,
      refreshToken: refresh,
      expiresAtMs: expires,
    );
  }

  bool get needsRefresh =>
      DateTime.now().millisecondsSinceEpoch + 30000 >= expiresAtMs;

  Map<String, dynamic> toJson() => {
    'access_token': accessToken,
    'refresh_token': refreshToken,
    'expires_at_ms': expiresAtMs,
  };
}

abstract interface class TokenStorage {
  Future<TokenPair?> read();
  Future<void> write(TokenPair tokens);
  Future<void> clear();
}

class SecureTokenStorage implements TokenStorage {
  SecureTokenStorage({this._storage = const FlutterSecureStorage()});

  final FlutterSecureStorage _storage;

  static const key = 'rescuelink-backend-session-v1';

  @override
  Future<TokenPair?> read() async {
    final raw = await _storage.read(key: key);
    if (raw == null) return null;

    final decoded = jsonDecode(raw);

    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('Invalid session data');
    }

    return TokenPair.fromStorage(decoded);
  }

  @override
  Future<void> write(TokenPair tokens) =>
      _storage.write(key: key, value: jsonEncode(tokens.toJson()));

  @override
  Future<void> clear() => _storage.delete(key: key);
}
