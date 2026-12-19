// ignore: unused_import
import 'package:intl/intl.dart' as intl;
import 'app_localizations.dart';

// ignore_for_file: type=lint

/// The translations for English (`en`).
class AppLocalizationsEn extends AppLocalizations {
  AppLocalizationsEn([String locale = 'en']) : super(locale);

  @override
  String get appTitle => 'RescueLink';

  @override
  String get citizen => 'Citizen';

  @override
  String get rescueTeam => 'Rescue team';

  @override
  String get settings => 'Settings';

  @override
  String get needHelp => 'Need emergency help?';

  @override
  String get sos => 'SOS';

  @override
  String get sendSos => 'Request help';

  @override
  String get sosHelp => 'Tap to save and send SOS';

  @override
  String get testBuild => 'Pilot test • Use sample incidents only';

  @override
  String get offlineRelay => 'Offline relay';

  @override
  String get relayOn => 'Relay enabled';

  @override
  String get relayOff => 'Relay off';

  @override
  String get relayReady => 'Nearby transfer ready';

  @override
  String get relaySearching => 'Looking for nearby phones';

  @override
  String get relayRest => 'Power-saving pause';

  @override
  String get relayError => 'Nearby connection needs attention';

  @override
  String get relaySetup => 'Set up the test network to send and relay';

  @override
  String get connected => 'Connected phones';

  @override
  String get forwardQueue => 'Stored relay messages';

  @override
  String get locationUnavailable => 'Location unavailable';

  @override
  String get location => 'Location';

  @override
  String get locationNone => 'No saved location. You can still send an SOS.';

  @override
  String get locationSaved => 'Last known location';

  @override
  String get locationUpdate => 'Update location';

  @override
  String get accuracy => 'Accuracy';

  @override
  String get meters => 'm';

  @override
  String get requestHistory => 'My SOS requests';

  @override
  String get emptyHistory => 'No requests saved yet';

  @override
  String get saved => 'SOS saved on this phone.';

  @override
  String get savedPending => 'Saved; waiting for a nearby path';

  @override
  String get pending => 'Pending';

  @override
  String get relayed => 'Relayed';

  @override
  String get delivered => 'Saved by rescue team';

  @override
  String get acknowledged => 'Acknowledged';

  @override
  String get onTheWay => 'On the way';

  @override
  String get rescued => 'Rescued';

  @override
  String get responding => 'Responding';

  @override
  String get onTheWayAction => 'Mark on the way';

  @override
  String get rescuedAction => 'Mark rescued';

  @override
  String get rescuedConfirm =>
      'Confirm that the rescue is complete. This SOS will be marked as rescued.';

  @override
  String get statusHistory => 'Rescue status history';

  @override
  String get updateTimeUnknown => 'Original time unavailable';

  @override
  String get waitingRescue => 'Awaiting team response';

  @override
  String get delivery => 'Delivery';

  @override
  String get response => 'Rescue response';

  @override
  String get incident => 'SOS request';

  @override
  String get rescueInbox => 'Rescue inbox';

  @override
  String get newRequests => 'New requests';

  @override
  String get emptyInbox => 'No SOS received yet';

  @override
  String get ackAction => 'Acknowledge SOS';

  @override
  String get teamSetup => 'Add rescue team key';

  @override
  String get teamSetupHelp => 'No team key — SOS will be saved on this phone.';

  @override
  String get teamTrusted => 'Test rescue team configured';

  @override
  String get language => 'Language';

  @override
  String get burmese => 'မြန်မာ';

  @override
  String get english => 'English';

  @override
  String get nearbyNetwork => 'Offline network';

  @override
  String get networkKey => 'Shared test passphrase';

  @override
  String get networkHelp =>
      'Use the same 12+ characters on participating phones.';

  @override
  String get saveNetwork => 'Save and connect';

  @override
  String get networkInvalid => 'Enter at least 12 characters.';

  @override
  String get relayHelp =>
      'This phone can carry requests and replies while the screen is off. Turn relay off to stop the service.';

  @override
  String get lowPower => 'Power-saving discovery';

  @override
  String get lowPowerHelp =>
      'Use Android\'s low-power Bluetooth scanning. Battery endurance depends on the phone.';

  @override
  String get scanNow => 'Search now';

  @override
  String get teamCode => 'Test team key';

  @override
  String get copyTeam => 'Copy my rescue team key';

  @override
  String get pasteTeam => 'Paste rescue team key';

  @override
  String get saveTeam => 'Save team key';

  @override
  String get teamHint => 'Paste the key shared by the rescue phone.';

  @override
  String get copied => 'Copied to clipboard';

  @override
  String get invalidTeam => 'The team key is invalid.';

  @override
  String get error => 'Something went wrong. Try again.';

  @override
  String get diagnostics => 'Connection details';

  @override
  String get copyLog => 'Copy connection log';

  @override
  String get none => 'None';

  @override
  String get locationDenied =>
      'Location permission unavailable. SOS is still available.';

  @override
  String get locationWait => 'Getting location…';

  @override
  String get locationFailed => 'No new fix; the last saved location is kept.';

  @override
  String get staleLocation => 'Old location • Check the time before using it';

  @override
  String get gatewayLater => 'Gateway upload is planned with the server.';

  @override
  String get settingsSaved => 'Settings saved';

  @override
  String get loading => 'Loading RescueLink…';

  @override
  String get reload => 'Retry';

  @override
  String get copyCoords => 'Copy coordinates';

  @override
  String get radioMode => 'Connection mode';

  @override
  String get bleOnly => 'Bluetooth LE';

  @override
  String get hybrid => 'Bluetooth + local Wi-Fi';

  @override
  String get noTeam => 'No test team selected';

  @override
  String get readyNoGps => 'SOS can be sent without location';

  @override
  String get helpFooter =>
      'The relay service can continue with the screen locked.';

  @override
  String get backgroundActive => 'Background relay service active';

  @override
  String get backgroundInactive => 'Background relay service stopped';

  @override
  String get loadingRequests => 'Loading saved requests…';

  @override
  String get expired => 'Request expired';

  @override
  String get cancel => 'Cancel';
}
