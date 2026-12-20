import 'dart:convert';

Map<String, dynamic> decodeStrictJson(String source) {
  if (source.length > 1024 * 1024) {
    throw const FormatException('JSON too large');
  }

  final parser = _StrictParser(source);
  final result = parser.value(0);

  parser.whitespace();

  if (parser.position != source.length || result is! Map<String, dynamic>) {
    throw const FormatException('Invalid JSON object');
  }

  return result;
}

class _StrictParser {
  _StrictParser(this.source);

  final String source;
  int position = 0;

  void whitespace() {
    while (position < source.length &&
        const [32, 9, 10, 13].contains(source.codeUnitAt(position))) {
      position++;
    }
  }

  bool consume(String character) {
    whitespace();

    if (position < source.length && source[position] == character) {
      position++;
      return true;
    }

    return false;
  }

  void require(String character) {
    if (!consume(character)) {
      throw const FormatException('Invalid JSON syntax');
    }
  }

  String string() {
    whitespace();

    if (position >= source.length || source[position] != '"') {
      throw const FormatException('Expected JSON string');
    }

    final start = position++;

    while (position < source.length) {
      final character = source[position++];

      if (character == '\\') {
        if (position >= source.length) {
          throw const FormatException('Invalid escape');
        }

        position++;
        continue;
      }

      if (character == '"') {
        return jsonDecode(source.substring(start, position)) as String;
      }
    }

    throw const FormatException('Unterminated string');
  }

  Object? value(int depth) {
    if (depth > 32) {
      throw const FormatException('JSON nesting too deep');
    }

    whitespace();

    if (position >= source.length) {
      throw const FormatException('Missing JSON value');
    }

    if (consume('{')) {
      final result = <String, dynamic>{};

      if (consume('}')) return result;

      do {
        final key = string();

        if (result.containsKey(key)) {
          throw const FormatException('Duplicate JSON key');
        }

        require(':');
        result[key] = value(depth + 1);
      } while (consume(','));

      require('}');
      return result;
    }

    if (consume('[')) {
      final result = <Object?>[];

      if (consume(']')) return result;

      do {
        result.add(value(depth + 1));
      } while (consume(','));

      require(']');
      return result;
    }

    if (source[position] == '"') {
      return string();
    }

    final start = position;

    while (position < source.length &&
        !const [
          32,
          9,
          10,
          13,
          44,
          93,
          125,
        ].contains(source.codeUnitAt(position))) {
      position++;
    }

    if (position == start) {
      throw const FormatException('Invalid JSON value');
    }

    final decoded = jsonDecode(source.substring(start, position));

    if (decoded is num && !decoded.isFinite) {
      throw const FormatException('Invalid number');
    }

    if (decoded is Map || decoded is List) {
      throw const FormatException('Invalid scalar');
    }

    return decoded;
  }
}
