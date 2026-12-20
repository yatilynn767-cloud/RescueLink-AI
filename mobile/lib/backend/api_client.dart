import 'dart:async';
import 'dart:convert';
import 'dart:io';

class ApiException implements Exception {
  const ApiException(this.statusCode, this.code);

  final int statusCode;
  final String code;

  @override
  String toString() => 'ApiException($statusCode, $code)';
}

class ApiResponse {
  const ApiResponse({
    required this.statusCode,
    required this.body,
    required this.etag,
  });

  final int statusCode;
  final Map<String, dynamic>? body;
  final String? etag;

  bool get notModified => statusCode == 304;
}

class ApiClient {
  ApiClient({
    required this.baseUrl,
    bool allowLocalHttp = false,
    HttpClient? client,
  }) : _client = client ?? HttpClient() {
    final local = const {
      'localhost',
      '127.0.0.1',
      '10.0.2.2',
    }.contains(baseUrl.host);

    if (baseUrl.scheme != 'https' &&
        !(allowLocalHttp && local && baseUrl.scheme == 'http')) {
      throw ArgumentError('HTTPS is required');
    }

    if (baseUrl.host.isEmpty ||
        baseUrl.userInfo.isNotEmpty ||
        baseUrl.hasQuery ||
        baseUrl.hasFragment ||
        baseUrl.path != '/api/v1') {
      throw ArgumentError('Invalid API base URL');
    }

    _client.connectionTimeout = const Duration(seconds: 15);
  }

  final Uri baseUrl;
  final HttpClient _client;

  static const timeout = Duration(seconds: 30);
  static const maxResponseBytes = 8 * 1024 * 1024;

  Future<Map<String, dynamic>> get(String path, {String? accessToken}) =>
      request('GET', path, accessToken: accessToken);

  Future<Map<String, dynamic>> post(
    String path, {
    Map<String, dynamic>? body,
    String? accessToken,
  }) => request('POST', path, body: body, accessToken: accessToken);

  Future<Map<String, dynamic>> request(
    String method,
    String path, {
    Map<String, dynamic>? body,
    String? accessToken,
  }) async {
    final response = await _send(
      method,
      path,
      body: body,
      accessToken: accessToken,
    );

    return response.body!;
  }

  Future<ApiResponse> conditionalGet(String path, {String? etag}) =>
      _send('GET', path, etag: etag, allowNotModified: etag != null);

  bool _validEtag(String value) =>
      value.length <= 512 && RegExp(r'^(W/)?"[!#-~]*"$').hasMatch(value);

  Future<ApiResponse> _send(
    String method,
    String path, {
    Map<String, dynamic>? body,
    String? accessToken,
    String? etag,
    bool allowNotModified = false,
  }) async {
    if (!RegExp(r'^/[a-zA-Z0-9/_-]+$').hasMatch(path) || path.contains('//')) {
      throw ArgumentError('Invalid API path');
    }

    if (etag != null && !_validEtag(etag)) {
      throw ArgumentError('Invalid ETag');
    }

    final uri = baseUrl.replace(path: '${baseUrl.path}$path');

    HttpClientRequest? outgoing;

    try {
      final request = await _client.openUrl(method, uri).timeout(timeout);

      outgoing = request;
      request.followRedirects = false;

      request.headers.set(HttpHeaders.acceptHeader, 'application/json');

      if (accessToken != null) {
        request.headers.set(
          HttpHeaders.authorizationHeader,
          'Bearer $accessToken',
        );
      }

      if (etag != null) {
        request.headers.set(HttpHeaders.ifNoneMatchHeader, etag);
      }

      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.write(jsonEncode(body));
      }

      final response = await request.close().timeout(timeout);

      final bytes = <int>[];

      await response
          .forEach((chunk) {
            if (bytes.length + chunk.length > maxResponseBytes) {
              throw const ApiException(0, 'RESPONSE_TOO_LARGE');
            }

            bytes.addAll(chunk);
          })
          .timeout(timeout);

      final status = response.statusCode;

      if (status != 304 && (status < 200 || status >= 300)) {
        throw ApiException(status, 'HTTP_ERROR');
      }

      final etags = response.headers[HttpHeaders.etagHeader];

      String? responseEtag;

      if (etags != null) {
        if (etags.length != 1 || !_validEtag(etags.single)) {
          throw const ApiException(0, 'INVALID_ETAG');
        }

        responseEtag = etags.single;
      }

      if (status == 304) {
        if (!allowNotModified || etag == null) {
          throw const ApiException(304, 'UNEXPECTED_NOT_MODIFIED');
        }

        if (bytes.isNotEmpty ||
            (responseEtag != null && responseEtag != etag)) {
          throw const ApiException(0, 'INVALID_NOT_MODIFIED');
        }

        return ApiResponse(
          statusCode: status,
          body: null,
          etag: responseEtag ?? etag,
        );
      }

      final decoded = jsonDecode(utf8.decode(bytes));

      if (decoded is! Map<String, dynamic>) {
        throw const ApiException(0, 'INVALID_RESPONSE');
      }

      return ApiResponse(statusCode: status, body: decoded, etag: responseEtag);
    } on TimeoutException {
      outgoing?.abort();
      throw const ApiException(0, 'TIMEOUT');
    } on IOException {
      outgoing?.abort();
      throw const ApiException(0, 'NETWORK_ERROR');
    } on FormatException {
      throw const ApiException(0, 'INVALID_RESPONSE');
    } on ApiException {
      outgoing?.abort();
      rethrow;
    }
  }

  void close() => _client.close(force: true);
}
