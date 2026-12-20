import 'api_client.dart';
import 'snapshot_storage.dart';

enum SnapshotKind { trust, revocations, directory }

class DownloadedSnapshot {
  const DownloadedSnapshot({
    required this.token,
    required this.etag,
    required this.notModified,
  });

  final String token;
  final String? etag;
  final bool notModified;
}

class DownloadedSnapshotBatch {
  const DownloadedSnapshotBatch({
    required this.trust,
    required this.revocations,
    required this.directory,
  });

  final DownloadedSnapshot trust;
  final DownloadedSnapshot revocations;
  final DownloadedSnapshot directory;
}

class SnapshotDownloadService {
  const SnapshotDownloadService({required this.api});

  final ApiClient api;

  Future<DownloadedSnapshot> download(
    SnapshotKind kind, {
    SnapshotRecord? cached,
    bool forceRefresh = false,
  }) async {
    final (path, field) = switch (kind) {
      SnapshotKind.trust => ('/offline/trust', 'trust_bundle_jws'),
      SnapshotKind.revocations => (
        '/offline/revocations',
        'revocation_snapshot_jws',
      ),
      SnapshotKind.directory => ('/offline/team-directory', 'directory_jws'),
    };

    final etag = forceRefresh ? null : cached?.etag;

    final response = await api.conditionalGet(path, etag: etag);

    if (response.notModified) {
      if (cached == null || etag == null) {
        throw const FormatException('Missing cached snapshot');
      }

      return DownloadedSnapshot(
        token: cached.token,
        etag: response.etag ?? etag,
        notModified: true,
      );
    }

    if (response.statusCode != 200) {
      throw ApiException(response.statusCode, 'INVALID_SNAPSHOT_RESPONSE');
    }

    final body = response.body;

    if (body == null || body.length != 1) {
      throw const FormatException('Invalid snapshot response');
    }

    final token = body[field];

    if (token is! String ||
        token.length > 1024 * 1024 ||
        !RegExp(
          r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$',
        ).hasMatch(token)) {
      throw const FormatException('Invalid snapshot token');
    }

    return DownloadedSnapshot(
      token: token,
      etag: response.etag,
      notModified: false,
    );
  }

  Future<DownloadedSnapshotBatch> downloadAll({
    SnapshotState? cached,
    bool forceRefresh = false,
  }) async {
    final trust = await download(
      SnapshotKind.trust,
      cached: cached?.trust,
      forceRefresh: forceRefresh,
    );

    final revocations = await download(
      SnapshotKind.revocations,
      cached: cached?.revocations,
      forceRefresh: forceRefresh,
    );

    final directory = await download(
      SnapshotKind.directory,
      cached: cached?.directory,
      forceRefresh: forceRefresh,
    );

    return DownloadedSnapshotBatch(
      trust: trust,
      revocations: revocations,
      directory: directory,
    );
  }
}
