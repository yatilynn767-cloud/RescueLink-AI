import 'api_client.dart';
import 'token_storage.dart';

class MemberProfile {
  const MemberProfile({
    required this.memberId,
    required this.teamId,
    required this.role,
  });

  final String memberId;
  final String teamId;
  final String role;

  factory MemberProfile.fromJson(Map<String, dynamic> json) {
    final member = json['member_id'];
    final team = json['team_id'];
    final role = json['role'];

    if (member is! String ||
        member.isEmpty ||
        team is! String ||
        team.isEmpty ||
        role is! String ||
        role.isEmpty) {
      throw const FormatException('Invalid member profile');
    }

    return MemberProfile(memberId: member, teamId: team, role: role);
  }
}

class AuthenticatedSession {
  AuthenticatedSession._(this.profile, this._api, this._tokens);

  final MemberProfile profile;
  final ApiClient _api;
  final TokenPair _tokens;

  bool _active = true;

  void _checkActive() {
    if (!_active) {
      throw StateError('Authentication session closed');
    }
  }

  Future<Map<String, dynamic>> get(String path) {
    _checkActive();

    return _api.get(path, accessToken: _tokens.accessToken);
  }

  Future<Map<String, dynamic>> post(String path, Map<String, dynamic> body) {
    _checkActive();

    return _api.post(path, body: body, accessToken: _tokens.accessToken);
  }
}

class AuthService {
  AuthService({required this.api, required this.storage});

  final ApiClient api;
  final TokenStorage storage;

  Future<void> _queue = Future<void>.value();

  Future<T> _serialized<T>(Future<T> Function() operation) {
    final result = _queue.then((_) => operation());

    _queue = result.then<void>(
      (_) {},
      onError: (Object error, StackTrace stack) {},
    );

    return result;
  }

  Future<MemberProfile> login({
    required String email,
    required String password,
  }) => _serialized(() async {
    await storage.clear();

    final response = await api.post(
      '/auth/member/login',
      body: {'email': email.trim(), 'password': password},
    );

    final tokens = TokenPair.fromResponse(response);

    final profile = MemberProfile.fromJson(
      await api.get('/auth/member/me', accessToken: tokens.accessToken),
    );

    await storage.write(tokens);
    return profile;
  });

  Future<TokenPair> _refresh(TokenPair current) async {
    try {
      final response = await api.post(
        '/auth/refresh',
        body: {'refresh_token': current.refreshToken},
      );

      final updated = TokenPair.fromResponse(response);

      await storage.write(updated);
      return updated;
    } catch (_) {
      await storage.clear();
      rethrow;
    }
  }

  Future<TokenPair> _validTokens() async {
    final current = await storage.read();

    if (current == null) {
      throw const ApiException(401, 'LOGIN_REQUIRED');
    }

    return current.needsRefresh ? _refresh(current) : current;
  }

  Future<Map<String, dynamic>> _authorizedGet(String path) async {
    var tokens = await _validTokens();

    try {
      return await api.get(path, accessToken: tokens.accessToken);
    } on ApiException catch (error) {
      if (error.statusCode != 401) rethrow;

      tokens = await _refresh(tokens);

      try {
        return await api.get(path, accessToken: tokens.accessToken);
      } on ApiException catch (retryError) {
        if (retryError.statusCode == 401) {
          await storage.clear();
        }

        rethrow;
      }
    }
  }

  Future<MemberProfile> memberProfile() => _serialized(() async {
    return MemberProfile.fromJson(await _authorizedGet('/auth/member/me'));
  });

  Future<Map<String, dynamic>> authorizedGet(String path) =>
      _serialized(() => _authorizedGet(path));

  Future<Map<String, dynamic>> authorizedPost(
    String path,
    Map<String, dynamic> body,
  ) => _serialized(() async {
    final tokens = await _validTokens();

    return api.post(path, body: body, accessToken: tokens.accessToken);
  });

  Future<T> withSession<T>(
    Future<T> Function(AuthenticatedSession) operation,
  ) => _serialized(() async {
    final profile = MemberProfile.fromJson(
      await _authorizedGet('/auth/member/me'),
    );

    final tokens = await storage.read();

    if (tokens == null) {
      throw const ApiException(401, 'LOGIN_REQUIRED');
    }

    final session = AuthenticatedSession._(profile, api, tokens);

    try {
      return await operation(session);
    } finally {
      session._active = false;
    }
  });

  Future<void> logout() => _serialized(() async {
    try {
      final current = await storage.read();

      if (current != null) {
        final tokens = await _validTokens();

        await api.post('/auth/logout', accessToken: tokens.accessToken);
      }
    } finally {
      await storage.clear();
    }
  });
}
