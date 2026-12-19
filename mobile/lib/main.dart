import 'package:flutter/services.dart';
import 'package:flutter_foreground_task/flutter_foreground_task.dart';
import 'package:material_ui/material_ui.dart';
import 'package:nearby/nearby.dart';

import 'app_controller.dart';
import 'l10n/app_localizations.dart';
import 'relay_link.dart';
import 'relay_protocol.dart';
import 'relay_store.dart';

const navy = Color(0xff142b3e);
const green = Color(0xff076b50);
const red = Color(0xffc01f29);
const background = Color(0xfff3f6f8);
const muted = Color(0xff526371);

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  FlutterForegroundTask.initCommunicationPort();
  runApp(const RescueLinkBootstrap());
}

ThemeData appTheme(bool burmese) {
  final base = ThemeData(
    useMaterial3: true,
    colorScheme: ColorScheme.fromSeed(seedColor: green),
    scaffoldBackgroundColor: background,
  );
  final coloredText = base.textTheme.apply(bodyColor: navy, displayColor: navy);
  // Some Material text styles inherit their font size. Scale explicit sizes
  // only so Burmese typography works with both inherited and concrete styles.
  TextStyle? scaled(TextStyle? style) {
    final size = style?.fontSize;
    return burmese && size != null
        ? style!.copyWith(fontSize: size * 1.08)
        : style;
  }

  final text = coloredText.copyWith(
    displayLarge: scaled(coloredText.displayLarge),
    displayMedium: scaled(coloredText.displayMedium),
    displaySmall: scaled(coloredText.displaySmall),
    headlineLarge: scaled(coloredText.headlineLarge),
    headlineMedium: scaled(coloredText.headlineMedium),
    headlineSmall: scaled(coloredText.headlineSmall),
    titleLarge: scaled(coloredText.titleLarge),
    titleMedium: scaled(coloredText.titleMedium),
    titleSmall: scaled(coloredText.titleSmall),
    bodyLarge: scaled(coloredText.bodyLarge),
    bodyMedium: scaled(coloredText.bodyMedium),
    bodySmall: scaled(coloredText.bodySmall),
    labelLarge: scaled(coloredText.labelLarge),
    labelMedium: scaled(coloredText.labelMedium),
    labelSmall: scaled(coloredText.labelSmall),
  );
  final height = burmese ? 1.55 : 1.32;
  return base.copyWith(
    textTheme: text.copyWith(
      bodyMedium: text.bodyMedium?.copyWith(height: height),
      bodyLarge: text.bodyLarge?.copyWith(height: height),
      labelLarge: text.labelLarge?.copyWith(height: height),
      titleMedium: text.titleMedium?.copyWith(
        height: height,
        fontWeight: FontWeight.w700,
      ),
      titleLarge: text.titleLarge?.copyWith(
        height: height,
        fontWeight: FontWeight.w800,
      ),
    ),
    appBarTheme: const AppBarTheme(
      backgroundColor: navy,
      foregroundColor: Colors.white,
    ),
    filledButtonTheme: FilledButtonThemeData(
      style: FilledButton.styleFrom(
        minimumSize: const Size(48, 52),
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 12),
      ),
    ),
    outlinedButtonTheme: OutlinedButtonThemeData(
      style: OutlinedButton.styleFrom(
        minimumSize: const Size(48, 50),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      ),
    ),
  );
}

class RescueLinkBootstrap extends StatefulWidget {
  const RescueLinkBootstrap({super.key});
  @override
  State<RescueLinkBootstrap> createState() => _RescueLinkBootstrapState();
}

class _RescueLinkBootstrapState extends State<RescueLinkBootstrap> {
  late Future<AppController> opening;
  AppController? controller;

  Future<AppController> _open() => AppController.open().then((value) {
    controller = value;
    return value;
  });

  @override
  void initState() {
    super.initState();
    opening = _open();
  }

  @override
  void dispose() {
    controller?.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => FutureBuilder<AppController>(
    future: opening,
    builder: (context, snapshot) {
      if (snapshot.hasData) return RescueLinkApp(controller: snapshot.data!);
      return MaterialApp(
        debugShowCheckedModeBanner: false,
        locale: const Locale('my'),
        localizationsDelegates: AppLocalizations.localizationsDelegates,
        supportedLocales: AppLocalizations.supportedLocales,
        theme: appTheme(true),
        home: Scaffold(
          body: Builder(
            builder: (context) {
              final s = AppLocalizations.of(context);
              return Center(
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    mainAxisSize: MainAxisSize.min,
                    children: [
                      const Icon(
                        Icons.health_and_safety,
                        size: 56,
                        color: green,
                      ),
                      const SizedBox(height: 20),
                      Text(
                        snapshot.hasError ? s.error : s.loading,
                        textAlign: TextAlign.center,
                      ),
                      const SizedBox(height: 18),
                      if (snapshot.hasError)
                        FilledButton(
                          onPressed: () => setState(() => opening = _open()),
                          child: Text(s.reload),
                        )
                      else
                        const CircularProgressIndicator(),
                    ],
                  ),
                ),
              );
            },
          ),
        ),
      );
    },
  );
}

class RescueLinkApp extends StatelessWidget {
  const RescueLinkApp({super.key, required this.controller});
  final AppController controller;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: controller,
    builder: (context, _) => MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'RescueLink',
      locale: Locale(controller.language),
      localizationsDelegates: AppLocalizations.localizationsDelegates,
      supportedLocales: AppLocalizations.supportedLocales,
      theme: appTheme(controller.language == 'my'),
      home: RescueHome(controller: controller),
    ),
  );
}

class RescueHome extends StatefulWidget {
  const RescueHome({super.key, required this.controller});
  final AppController controller;
  @override
  State<RescueHome> createState() => _RescueHomeState();
}

class _RescueHomeState extends State<RescueHome> {
  int tab = 0;
  AppController get c => widget.controller;

  void _snack(String message) {
    if (mounted) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text(message)));
    }
  }

  Future<void> _action(
    Future<void> Function() action, [
    String? success,
  ]) async {
    try {
      await action();
      if (success != null) _snack(success);
    } catch (_) {
      if (mounted) _snack(AppLocalizations.of(context).error);
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = AppLocalizations.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Row(
          children: [
            const Icon(
              Icons.health_and_safety_outlined,
              color: Color(0xff9ce6c7),
            ),
            const SizedBox(width: 10),
            Text(
              s.appTitle,
              style: const TextStyle(fontWeight: FontWeight.w800),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () =>
                _action(() => c.setLanguage(c.language == 'my' ? 'en' : 'my')),
            child: Text(
              c.language == 'my' ? 'EN' : 'မြန်မာ',
              style: const TextStyle(color: Colors.white),
            ),
          ),
        ],
      ),
      body: SafeArea(
        top: false,
        child: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 640),
            child: ListView(
              key: PageStorageKey(tab),
              padding: const EdgeInsets.all(18),
              children: [
                Text(
                  [s.citizen, s.rescueTeam, s.settings][tab],
                  style: Theme.of(context).textTheme.headlineSmall?.copyWith(
                    fontWeight: FontWeight.w800,
                  ),
                ),
                const SizedBox(height: 6),
                Text(
                  s.testBuild,
                  style: const TextStyle(color: muted, fontSize: 12),
                ),
                const SizedBox(height: 16),
                if (tab == 0) ..._citizen(s),
                if (tab == 1) ..._rescue(s),
                if (tab == 2) ..._settings(s),
              ],
            ),
          ),
        ),
      ),
      bottomNavigationBar: NavigationBar(
        selectedIndex: tab,
        onDestinationSelected: (value) => setState(() => tab = value),
        destinations: [
          NavigationDestination(icon: const Icon(Icons.sos), label: s.citizen),
          NavigationDestination(
            icon: const Icon(Icons.health_and_safety_outlined),
            label: s.rescueTeam,
          ),
          NavigationDestination(
            icon: const Icon(Icons.settings_outlined),
            label: s.settings,
          ),
        ],
      ),
    );
  }

  List<Widget> _citizen(AppLocalizations s) {
    final requests = c.incidents.where((item) => !item.incoming).toList();
    return [
      _card([
        _heading(s.needHelp),
        Text(s.sosHelp),
        const SizedBox(height: 14),
        SizedBox(
          width: double.infinity,
          child: FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: red,
              foregroundColor: Colors.white,
              minimumSize: const Size(0, 120),
              shape: RoundedRectangleBorder(
                borderRadius: BorderRadius.circular(22),
              ),
            ),
            onPressed: c.busy ? null : () => _action(c.sendSos, s.saved),
            child: Padding(
              padding: const EdgeInsets.symmetric(vertical: 12),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Text(
                    'SOS',
                    style: TextStyle(
                      fontSize: 42,
                      fontWeight: FontWeight.w900,
                      height: 1.2,
                    ),
                  ),
                  Text(
                    s.sendSos,
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
        if (c.team == null) ...[
          const SizedBox(height: 12),
          Text(s.teamSetupHelp, style: const TextStyle(color: muted)),
          OutlinedButton(
            onPressed: () => setState(() => tab = 2),
            child: Text(s.teamSetup),
          ),
        ],
      ]),
      _locationCard(s),
      _relayCard(s),
      const SizedBox(height: 8),
      _heading(s.requestHistory),
      if (requests.isEmpty) _empty(Icons.history, s.emptyHistory),
      for (final incident in requests) _incidentCard(s, incident),
    ];
  }

  List<Widget> _rescue(AppLocalizations s) {
    final requests = c.incidents.where((item) => item.incoming).toList();
    requests.sort((a, b) {
      final stage = a.rescueStage.index.compareTo(b.rescueStage.index);
      return stage == 0 ? b.createdAt.compareTo(a.createdAt) : stage;
    });
    final newCount = requests
        .where((item) => item.rescueStage == RescueStage.unconfirmed)
        .length;
    final rescuedCount = requests
        .where((item) => item.rescueStage == RescueStage.rescued)
        .length;
    final respondingCount = requests.length - newCount - rescuedCount;
    return [
      _relayCard(s),
      _card([
        _heading(s.teamCode),
        OutlinedButton.icon(
          onPressed: () => _action(
            () => Clipboard.setData(
              ClipboardData(text: c.identity.public.teamCode),
            ),
            s.copied,
          ),
          icon: const Icon(Icons.copy_outlined),
          label: Text(s.copyTeam),
        ),
      ]),
      _heading(s.rescueInbox),
      Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Expanded(child: _metric('$newCount', s.newRequests)),
          const SizedBox(width: 8),
          Expanded(child: _metric('$respondingCount', s.responding)),
          const SizedBox(width: 8),
          Expanded(child: _metric('$rescuedCount', s.rescued)),
        ],
      ),
      if (requests.isEmpty) _empty(Icons.inbox_outlined, s.emptyInbox),
      for (final incident in requests) _incidentCard(s, incident),
    ];
  }

  Widget _relayCard(AppLocalizations s) {
    final phase = switch (c.phase) {
      LinkPhase.off => c.networkCode == null ? s.relaySetup : s.relayOff,
      LinkPhase.searching => s.relaySearching,
      LinkPhase.resting => s.relayRest,
      LinkPhase.available => s.relayReady,
      LinkPhase.error => s.relayError,
    };
    return _card([
      Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const CircleAvatar(
            backgroundColor: Color(0xffd7eee4),
            foregroundColor: green,
            child: Icon(Icons.bluetooth_connected),
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                _heading(s.offlineRelay),
                Text(phase, style: const TextStyle(color: muted)),
              ],
            ),
          ),
        ],
      ),
      const SizedBox(height: 12),
      Row(
        children: [
          Expanded(child: _metric('${c.connectedCount}', s.connected)),
          const SizedBox(width: 10),
          Expanded(child: _metric('${c.queued}', s.forwardQueue)),
        ],
      ),
      const SizedBox(height: 8),
      Text(
        c.serviceRunning ? s.backgroundActive : s.backgroundInactive,
        style: const TextStyle(color: muted, fontSize: 12),
      ),
      if (c.serviceRunning)
        Text(s.helpFooter, style: const TextStyle(color: muted, fontSize: 12)),
      if (c.networkCode == null || c.phase == LinkPhase.error)
        OutlinedButton(
          onPressed: () => setState(() => tab = 2),
          child: Text(s.settings),
        )
      else if (c.relayEnabled)
        TextButton.icon(
          onPressed: c.searchNow,
          icon: const Icon(Icons.radar),
          label: Text(s.scanNow),
        ),
    ]);
  }

  Widget _metric(String number, String label) => Container(
    padding: const EdgeInsets.all(12),
    decoration: BoxDecoration(
      color: background,
      borderRadius: BorderRadius.circular(12),
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          number,
          style: const TextStyle(
            color: green,
            fontSize: 23,
            fontWeight: FontWeight.w800,
          ),
        ),
        Text(label, style: const TextStyle(fontSize: 12)),
      ],
    ),
  );

  Widget _locationCard(AppLocalizations s) => _card([
    _heading(s.location),
    if (c.fix == null)
      Text(c.locationDenied ? s.locationDenied : s.locationNone)
    else
      _fixDetails(s, c.fix!, showCopy: false),
    if (c.locationFailed)
      Text(s.locationFailed, style: const TextStyle(color: muted)),
    if (c.locating) const LinearProgressIndicator(),
    OutlinedButton.icon(
      onPressed: c.locating ? null : () => _action(c.updateLocation),
      icon: const Icon(Icons.my_location),
      label: Text(c.locating ? s.locationWait : s.locationUpdate),
    ),
  ]);

  Widget _fixDetails(
    AppLocalizations s,
    LocationFix fix, {
    bool showCopy = true,
  }) {
    final coordinates =
        '${fix.latitude.toStringAsFixed(5)}, ${fix.longitude.toStringAsFixed(5)}';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(s.locationSaved),
        SelectableText(coordinates, textDirection: TextDirection.ltr),
        Text(
          '${s.accuracy} ±${fix.accuracy.toStringAsFixed(0)} ${s.meters} · ${_time(fix.capturedAt)}',
          style: const TextStyle(fontSize: 12, color: muted),
        ),
        if (fix.isStale)
          Text(
            s.staleLocation,
            style: const TextStyle(color: Color(0xff875000)),
          ),
        if (showCopy)
          TextButton.icon(
            onPressed: () => _action(
              () => Clipboard.setData(ClipboardData(text: coordinates)),
              s.copied,
            ),
            icon: const Icon(Icons.copy_outlined, size: 16),
            label: Text(s.copyCoords),
          ),
      ],
    );
  }

  String _time(int milliseconds) {
    final date = DateTime.fromMillisecondsSinceEpoch(milliseconds).toLocal();
    final l = MaterialLocalizations.of(context);
    return '${l.formatShortDate(date)} · ${l.formatTimeOfDay(TimeOfDay.fromDateTime(date))}';
  }

  Widget _incidentCard(AppLocalizations s, Incident item) {
    final delivery = switch (item.delivery) {
      DeliveryStage.pending => s.pending,
      DeliveryStage.relayed => s.relayed,
      DeliveryStage.delivered => s.delivered,
    };
    final nextStage = switch (item.rescueStage) {
      RescueStage.unconfirmed => RescueStage.acknowledged,
      RescueStage.acknowledged => RescueStage.onTheWay,
      RescueStage.onTheWay => RescueStage.rescued,
      RescueStage.rescued => null,
    };
    return _card([
      Row(
        children: [
          Expanded(child: _heading(s.incident)),
          Text(
            item.id.substring(0, 8).toUpperCase(),
            style: const TextStyle(color: muted, fontWeight: FontWeight.w700),
          ),
        ],
      ),
      Text(_time(item.createdAt), style: const TextStyle(color: muted)),
      const Divider(height: 24),
      _status(s.delivery, delivery, item.delivery == DeliveryStage.delivered),
      const SizedBox(height: 8),
      _status(
        s.response,
        _rescueStatusLabel(s, item.rescueStage),
        item.rescueStage != RescueStage.unconfirmed,
      ),
      if (item.expired && item.rescueStage == RescueStage.unconfirmed)
        Text(s.expired, style: const TextStyle(color: red)),
      if (item.updates.isNotEmpty)
        ExpansionTile(
          key: PageStorageKey('updates-${item.id}'),
          tilePadding: EdgeInsets.zero,
          title: Text(s.statusHistory),
          children: [
            for (final update in item.updates)
              ListTile(
                contentPadding: EdgeInsets.zero,
                leading: const Icon(Icons.check_circle_outline, color: green),
                title: Text(_rescueStatusLabel(s, update.stage)),
                subtitle: Text(
                  update.reportedAt == null
                      ? s.updateTimeUnknown
                      : _time(update.reportedAt!),
                ),
              ),
          ],
        ),
      const SizedBox(height: 10),
      if (item.location != null)
        _fixDetails(s, item.location!)
      else
        Text(s.locationUnavailable, style: const TextStyle(color: muted)),
      if (item.incoming && nextStage != null)
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            onPressed: c.isUpdatingIncident(item.id)
                ? null
                : () => _reportStatus(s, item.id, nextStage),
            icon: Icon(
              nextStage == RescueStage.onTheWay
                  ? Icons.directions
                  : Icons.check_circle_outline,
            ),
            label: Text(switch (nextStage) {
              RescueStage.acknowledged => s.ackAction,
              RescueStage.onTheWay => s.onTheWayAction,
              RescueStage.rescued => s.rescuedAction,
              RescueStage.unconfirmed => s.waitingRescue,
            }),
          ),
        ),
    ]);
  }

  String _rescueStatusLabel(AppLocalizations s, RescueStage stage) =>
      switch (stage) {
        RescueStage.unconfirmed => s.waitingRescue,
        RescueStage.acknowledged => s.acknowledged,
        RescueStage.onTheWay => s.onTheWay,
        RescueStage.rescued => s.rescued,
      };

  Future<void> _reportStatus(
    AppLocalizations s,
    String id,
    RescueStage stage,
  ) async {
    if (stage == RescueStage.rescued) {
      final confirmed = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(s.rescuedAction),
          content: Text(s.rescuedConfirm),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(s.cancel),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(s.rescuedAction),
            ),
          ],
        ),
      );
      if (confirmed != true || !mounted) return;
    }
    await _action(
      () => c.updateRescueStatus(id, stage),
      _rescueStatusLabel(s, stage),
    );
  }

  Widget _status(String title, String value, bool positive) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(title, style: const TextStyle(fontSize: 12, color: muted)),
      Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Icon(
            positive ? Icons.check_circle : Icons.schedule,
            size: 18,
            color: positive ? green : const Color(0xff875000),
          ),
          const SizedBox(width: 7),
          Expanded(
            child: Text(
              value,
              style: TextStyle(
                color: positive ? green : navy,
                fontWeight: FontWeight.w600,
              ),
            ),
          ),
        ],
      ),
    ],
  );

  List<Widget> _settings(AppLocalizations s) => [
    _card([
      _heading(s.language),
      Wrap(
        spacing: 10,
        children: [
          ChoiceChip(
            label: Text(s.burmese),
            selected: c.language == 'my',
            onSelected: (_) => _action(() => c.setLanguage('my')),
          ),
          ChoiceChip(
            label: Text(s.english),
            selected: c.language == 'en',
            onSelected: (_) => _action(() => c.setLanguage('en')),
          ),
        ],
      ),
    ]),
    _card([
      _heading(s.nearbyNetwork),
      Text(s.networkHelp),
      const SizedBox(height: 8),
      Text(
        c.networkCode == null ? s.relaySetup : s.settingsSaved,
        style: const TextStyle(color: muted),
      ),
      OutlinedButton(
        onPressed: () => _editValue(
          title: s.networkKey,
          hint: s.networkHelp,
          actionLabel: s.saveNetwork,
          secret: true,
          action: c.configureNetwork,
          invalid: s.networkInvalid,
        ),
        child: Text(s.saveNetwork),
      ),
      const Divider(height: 24),
      SwitchListTile(
        contentPadding: EdgeInsets.zero,
        title: Text(s.offlineRelay),
        subtitle: Text(s.relayHelp),
        value: c.relayEnabled,
        onChanged: (value) => _action(() => c.setRelay(value)),
      ),
      SwitchListTile(
        contentPadding: EdgeInsets.zero,
        title: Text(s.lowPower),
        subtitle: Text(s.lowPowerHelp),
        value: c.lowPower,
        onChanged: (value) => _action(() => c.setLowPower(value)),
      ),
      Text(s.radioMode),
      Wrap(
        spacing: 8,
        children: [
          ChoiceChip(
            label: Text(s.bleOnly),
            selected: c.strategy == DiscoveryStrategy.bleOnly,
            onSelected: (_) =>
                _action(() => c.setStrategy(DiscoveryStrategy.bleOnly)),
          ),
          ChoiceChip(
            label: Text(s.hybrid),
            selected: c.strategy == DiscoveryStrategy.hybrid,
            onSelected: (_) =>
                _action(() => c.setStrategy(DiscoveryStrategy.hybrid)),
          ),
        ],
      ),
    ]),
    _card([
      _heading(s.teamCode),
      Text(c.team == null ? s.noTeam : s.teamTrusted),
      if (c.team != null)
        SelectableText(c.team!.id.substring(0, 12).toUpperCase()),
      OutlinedButton(
        onPressed: () => _editValue(
          title: s.pasteTeam,
          hint: s.teamHint,
          actionLabel: s.saveTeam,
          action: c.setTeam,
          invalid: s.invalidTeam,
        ),
        child: Text(s.pasteTeam),
      ),
      TextButton.icon(
        onPressed: () => _action(
          () => Clipboard.setData(
            ClipboardData(text: c.identity.public.teamCode),
          ),
          s.copied,
        ),
        icon: const Icon(Icons.copy_outlined),
        label: Text(s.copyTeam),
      ),
    ]),
    _card([
      _heading(s.diagnostics),
      TextButton.icon(
        onPressed: () => _action(
          () => Clipboard.setData(
            ClipboardData(text: c.events.reversed.join('\n')),
          ),
          s.copied,
        ),
        icon: const Icon(Icons.copy_outlined),
        label: Text(s.copyLog),
      ),
      for (final event in c.events.take(12))
        Padding(
          padding: const EdgeInsets.only(bottom: 5),
          child: SelectableText(
            event,
            style: const TextStyle(fontSize: 11, color: muted),
          ),
        ),
    ]),
  ];

  Future<void> _editValue({
    required String title,
    required String hint,
    required String actionLabel,
    required Future<void> Function(String) action,
    required String invalid,
    bool secret = false,
  }) async {
    final s = AppLocalizations.of(context);
    var value = '';
    final result = await showDialog<String>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(title),
        content: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(hint),
              const SizedBox(height: 12),
              TextField(
                onChanged: (text) => value = text,
                obscureText: secret,
                autocorrect: false,
                enableSuggestions: false,
                maxLines: secret ? 1 : 4,
                decoration: InputDecoration(
                  border: const OutlineInputBorder(),
                  labelText: title,
                ),
              ),
            ],
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: Text(s.cancel),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, value),
            child: Text(actionLabel),
          ),
        ],
      ),
    );
    if (result == null || !mounted) return;
    try {
      await action(result);
      _snack(s.settingsSaved);
    } on FormatException {
      _snack(invalid);
    } catch (_) {
      _snack(s.error);
    }
  }

  Widget _heading(String text) =>
      Text(text, style: Theme.of(context).textTheme.titleLarge);

  Widget _card(List<Widget> children) => Container(
    width: double.infinity,
    margin: const EdgeInsets.only(bottom: 14),
    padding: const EdgeInsets.all(16),
    decoration: BoxDecoration(
      color: Colors.white,
      borderRadius: BorderRadius.circular(18),
      border: Border.all(color: const Color(0xffdfe7eb)),
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: children,
    ),
  );

  Widget _empty(IconData icon, String label) => _card([
    Center(
      child: Column(
        children: [
          Icon(icon, color: muted, size: 36),
          const SizedBox(height: 8),
          Text(
            label,
            textAlign: TextAlign.center,
            style: const TextStyle(color: muted),
          ),
        ],
      ),
    ),
  ]);
}
