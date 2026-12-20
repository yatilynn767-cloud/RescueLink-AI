import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hashing;
import 'package:cryptography/cryptography.dart';

const relayLifetime = Duration(hours: 72);
const relayMaxHops = 8;
const maxWireBytes = 8192;

final _idPattern = RegExp(r'^[a-f0-9]{32}$');
final _peerPattern = RegExp(r'^[a-f0-9]{64}$');
final _random = Random.secure();

List<int> randomBytes(int length) =>
    List<int>.generate(length, (_) => _random.nextInt(256));
String newId() => randomBytes(
  16,
).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
String _b64(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

List<int> _bytes(Object? value, int length) {
  if (value is! String || value.length > maxWireBytes) {
    throw const FormatException('Invalid encoded bytes');
  }
  final decoded = base64Url.decode(base64Url.normalize(value));
  if (decoded.length != length) {
    throw const FormatException('Invalid byte length');
  }
  return decoded;
}

Map<String, dynamic> _object(Object? value) {
  if (value is! Map<String, dynamic>) {
    throw const FormatException('Invalid object');
  }
  return value;
}

String _identifier(Object? value, RegExp pattern) {
  if (value is! String || !pattern.hasMatch(value)) {
    throw const FormatException('Invalid identifier');
  }
  return value;
}

class PublicIdentity {
  PublicIdentity(List<int> signing, List<int> exchange)
    : signing = List.unmodifiable(signing),
      exchange = List.unmodifiable(exchange),
      id = hashing.sha256.convert([...signing, ...exchange]).toString() {
    if (signing.length != 32 || exchange.length != 32) {
      throw const FormatException('Invalid public key');
    }
  }

  final List<int> signing;
  final List<int> exchange;
  final String id;

  Map<String, dynamic> toJson() => {'s': _b64(signing), 'x': _b64(exchange)};

  factory PublicIdentity.fromJson(Object? raw) {
    final data = _object(raw);
    return PublicIdentity(_bytes(data['s'], 32), _bytes(data['x'], 32));
  }

  String get teamCode => 'RL1:${_b64(utf8.encode(jsonEncode(toJson())))}';

  factory PublicIdentity.fromTeamCode(String code) {
    final trimmed = code.trim();
    if (!trimmed.startsWith('RL1:') || trimmed.length > 512) {
      throw const FormatException('Invalid team key');
    }
    return PublicIdentity.fromJson(
      jsonDecode(
        utf8.decode(
          base64Url.decode(base64Url.normalize(trimmed.substring(4))),
        ),
      ),
    );
  }
}

class RelayIdentity {
  RelayIdentity._(this.public, this._signing, this._exchange);
  final PublicIdentity public;
  final SimpleKeyPair _signing;
  final SimpleKeyPair _exchange;

  static Future<RelayIdentity> fromSeeds(
    List<int> signing,
    List<int> exchange,
  ) async {
    final signKey = await Ed25519().newKeyPairFromSeed(signing);
    final exchangeKey = await X25519().newKeyPairFromSeed(exchange);
    final card = PublicIdentity(
      (await signKey.extractPublicKey()).bytes,
      (await exchangeKey.extractPublicKey()).bytes,
    );
    return RelayIdentity._(card, signKey, exchangeKey);
  }

  Future<SecretKey> enrollmentSharedSecret(List<int> remote) {
    if (remote.length != 32) {
      throw const FormatException('Invalid exchange public key');
    }

    return X25519().sharedSecretKey(
      keyPair: _exchange,
      remotePublicKey: SimplePublicKey(remote, type: KeyPairType.x25519),
    );
  }

  Future<SecretKey> keyFor(PublicIdentity peer, String messageId) async {
    final shared = await X25519().sharedSecretKey(
      keyPair: _exchange,
      remotePublicKey: SimplePublicKey(peer.exchange, type: KeyPairType.x25519),
    );
    return Hkdf(hmac: Hmac.sha256(), outputLength: 32).deriveKey(
      secretKey: shared,
      nonce: utf8.encode('rescuelink-envelope-v1'),
      info: utf8.encode(messageId),
    );
  }

  Future<List<int>> sign(List<int> bytes) async =>
      (await Ed25519().sign(bytes, keyPair: _signing)).bytes;
}

enum RescueStage { unconfirmed, acknowledged, onTheWay, rescued }

enum RelayKind {
  sos,
  teamReceived,
  acknowledged,
  onTheWay,
  rescued;

  RescueStage? get rescueStage => switch (this) {
    RelayKind.sos || RelayKind.teamReceived => null,
    RelayKind.acknowledged => RescueStage.acknowledged,
    RelayKind.onTheWay => RescueStage.onTheWay,
    RelayKind.rescued => RescueStage.rescued,
  };

  static RelayKind forStage(RescueStage stage) => switch (stage) {
    RescueStage.unconfirmed => throw ArgumentError('No update for unconfirmed'),
    RescueStage.acknowledged => RelayKind.acknowledged,
    RescueStage.onTheWay => RelayKind.onTheWay,
    RescueStage.rescued => RelayKind.rescued,
  };
}

class LocationFix {
  const LocationFix(
    this.latitude,
    this.longitude,
    this.accuracy,
    this.capturedAt,
  );

  final double latitude;
  final double longitude;
  final double accuracy;
  final int capturedAt;

  bool get isStale =>
      DateTime.now().millisecondsSinceEpoch - capturedAt >
      const Duration(minutes: 15).inMilliseconds;

  Map<String, dynamic> toJson() => {
    'lat': latitude,
    'lon': longitude,
    'accuracy_m': accuracy,
    'captured_at': capturedAt,
  };

  static LocationFix? decode(Object? raw) {
    if (raw == null) return null;
    final data = _object(raw);
    final lat = data['lat'];
    final lon = data['lon'];
    final accuracy = data['accuracy_m'];
    final captured = data['captured_at'];
    if (lat is! num ||
        lon is! num ||
        accuracy is! num ||
        captured is! int ||
        !lat.isFinite ||
        !lon.isFinite ||
        !accuracy.isFinite ||
        lat.abs() > 90 ||
        lon.abs() > 180 ||
        accuracy < 0 ||
        captured < 0 ||
        captured > 253402300799999) {
      throw const FormatException('Invalid location');
    }
    return LocationFix(
      lat.toDouble(),
      lon.toDouble(),
      accuracy.toDouble(),
      captured,
    );
  }
}

/// Sign the immutable header and ciphertext. Relays can validate and carry
/// the envelope but only its intended recipient can decrypt the report.
class RelayEnvelope {
  RelayEnvelope._({
    required this.id,
    required this.sosId,
    required this.kind,
    required this.sender,
    required this.recipient,
    required this.createdAt,
    required this.expiresAt,
    required this.nonce,
    required this.ciphertext,
    required this.mac,
    required this.signature,
  });

  final String id;
  final String sosId;
  final RelayKind kind;
  final PublicIdentity sender;
  final String recipient;
  final int createdAt;
  final int expiresAt;
  final List<int> nonce;
  final List<int> ciphertext;
  final List<int> mac;
  final List<int> signature;

  Map<String, dynamic> get _header => {
    'v': 1,
    'id': id,
    'sos_id': sosId,
    'kind': kind.name,
    'from': sender.toJson(),
    'to': recipient,
    'created_at': createdAt,
    'expires_at': expiresAt,
  };
  List<int> get _aad => utf8.encode(jsonEncode(_header));
  Map<String, dynamic> get _signed => {
    ..._header,
    'nonce': _b64(nonce),
    'ciphertext': _b64(ciphertext),
    'mac': _b64(mac),
  };
  Map<String, dynamic> toJson() => {..._signed, 'sig': _b64(signature)};

  static Future<RelayEnvelope> seal({
    required RelayIdentity identity,
    required PublicIdentity recipient,
    required RelayKind kind,
    required String sosId,
    required Map<String, dynamic> body,
    required int now,
    String? id,
  }) async {
    final messageId = id ?? newId();
    final header = RelayEnvelope._(
      id: messageId,
      sosId: sosId,
      kind: kind,
      sender: identity.public,
      recipient: recipient.id,
      createdAt: now,
      expiresAt: now + relayLifetime.inMilliseconds,
      nonce: const [],
      ciphertext: const [],
      mac: const [],
      signature: const [],
    );
    final box = await AesGcm.with256bits().encrypt(
      utf8.encode(jsonEncode(body)),
      secretKey: await identity.keyFor(recipient, messageId),
      aad: header._aad,
    );
    final envelope = RelayEnvelope._(
      id: messageId,
      sosId: sosId,
      kind: kind,
      sender: identity.public,
      recipient: recipient.id,
      createdAt: now,
      expiresAt: header.expiresAt,
      nonce: box.nonce,
      ciphertext: box.cipherText,
      mac: box.mac.bytes,
      signature: const [],
    );
    final signature = await identity.sign(
      utf8.encode(jsonEncode(envelope._signed)),
    );
    return RelayEnvelope.fromJson({
      ...envelope._signed,
      'sig': _b64(signature),
    });
  }

  factory RelayEnvelope.fromJson(Object? raw) {
    final data = _object(raw);
    final id = _identifier(data['id'], _idPattern);
    final sos = _identifier(data['sos_id'], _idPattern);
    final kind = RelayKind.values.firstWhere(
      (kind) => kind.name == data['kind'],
      orElse: () => throw const FormatException('Invalid message type'),
    );
    final created = data['created_at'];
    final expires = data['expires_at'];
    final cipher = data['ciphertext'];
    if (data['v'] != 1 ||
        (kind == RelayKind.sos && id != sos) ||
        created is! int ||
        created < 0 ||
        expires is! int ||
        expires - created != relayLifetime.inMilliseconds ||
        cipher is! String ||
        cipher.isEmpty ||
        cipher.length > 2048) {
      throw const FormatException('Invalid envelope');
    }
    return RelayEnvelope._(
      id: id,
      sosId: sos,
      kind: kind,
      sender: PublicIdentity.fromJson(data['from']),
      recipient: _identifier(data['to'], _peerPattern),
      createdAt: created,
      expiresAt: expires,
      nonce: _bytes(data['nonce'], 12),
      ciphertext: base64Url.decode(base64Url.normalize(cipher)),
      mac: _bytes(data['mac'], 16),
      signature: _bytes(data['sig'], 64),
    );
  }

  Future<bool> verify() => Ed25519().verify(
    utf8.encode(jsonEncode(_signed)),
    signature: Signature(
      signature,
      publicKey: SimplePublicKey(sender.signing, type: KeyPairType.ed25519),
    ),
  );

  Future<Map<String, dynamic>> decrypt(RelayIdentity identity) async {
    if (recipient != identity.public.id) {
      throw const FormatException('Wrong recipient');
    }
    final bytes = await AesGcm.with256bits().decrypt(
      SecretBox(ciphertext, nonce: nonce, mac: Mac(mac)),
      secretKey: await identity.keyFor(sender, id),
      aad: _aad,
    );
    return _object(jsonDecode(utf8.decode(bytes)));
  }
}

class RelayFrame {
  RelayFrame.message(this.envelope, this.remaining) : receiptId = null;
  RelayFrame.receipt(this.receiptId) : envelope = null, remaining = 0;
  final RelayEnvelope? envelope;
  final int remaining;
  final String? receiptId;

  Uint8List encode() => Uint8List.fromList(
    utf8.encode(
      jsonEncode(
        envelope == null
            ? {'frame': 'receipt', 'id': receiptId}
            : {
                'frame': 'message',
                'remaining': remaining,
                'envelope': envelope!.toJson(),
              },
      ),
    ),
  );

  factory RelayFrame.decode(Uint8List bytes) {
    if (bytes.isEmpty || bytes.length > maxWireBytes) {
      throw const FormatException('Invalid packet size');
    }
    final data = _object(jsonDecode(utf8.decode(bytes)));
    if (data['frame'] == 'receipt') {
      return RelayFrame.receipt(_identifier(data['id'], _idPattern));
    }
    final remaining = data['remaining'];
    if (data['frame'] != 'message' ||
        remaining is! int ||
        remaining < 0 ||
        remaining >= relayMaxHops) {
      throw const FormatException('Invalid hop count');
    }
    return RelayFrame.message(
      RelayEnvelope.fromJson(data['envelope']),
      remaining,
    );
  }
}
