import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart';
import 'package:material_ui/material_ui.dart' show GlobalMaterialLocalizations;
import 'package:intl/intl.dart' as intl;

import 'app_localizations_en.dart';
import 'app_localizations_my.dart';

// ignore_for_file: type=lint

/// Callers can lookup localized strings with an instance of AppLocalizations
/// returned by `AppLocalizations.of(context)`.
///
/// Applications need to include `AppLocalizations.delegate()` in their app's
/// `localizationDelegates` list, and the locales they support in the app's
/// `supportedLocales` list. For example:
///
/// ```dart
/// import 'l10n/app_localizations.dart';
///
/// return MaterialApp(
///   localizationsDelegates: AppLocalizations.localizationsDelegates,
///   supportedLocales: AppLocalizations.supportedLocales,
///   home: MyApplicationHome(),
/// );
/// ```
///
/// ## Update pubspec.yaml
///
/// Please make sure to update your pubspec.yaml to include the following
/// packages:
///
/// ```yaml
/// dependencies:
///   # Internationalization support.
///   flutter_localizations:
///     sdk: flutter
///   intl: any # Use the pinned version from flutter_localizations
///
///   # Rest of dependencies
/// ```
///
/// ## iOS Applications
///
/// iOS applications define key application metadata, including supported
/// locales, in an Info.plist file that is built into the application bundle.
/// To configure the locales supported by your app, you’ll need to edit this
/// file.
///
/// First, open your project’s ios/Runner.xcworkspace Xcode workspace file.
/// Then, in the Project Navigator, open the Info.plist file under the Runner
/// project’s Runner folder.
///
/// Next, select the Information Property List item, select Add Item from the
/// Editor menu, then select Localizations from the pop-up menu.
///
/// Select and expand the newly-created Localizations item then, for each
/// locale your application supports, add a new item and select the locale
/// you wish to add from the pop-up menu in the Value field. This list should
/// be consistent with the languages listed in the AppLocalizations.supportedLocales
/// property.
abstract class AppLocalizations {
  AppLocalizations(String locale)
    : localeName = intl.Intl.canonicalizedLocale(locale.toString());

  final String localeName;

  static AppLocalizations of(BuildContext context) {
    return Localizations.of<AppLocalizations>(context, AppLocalizations)!;
  }

  static const LocalizationsDelegate<AppLocalizations> delegate =
      _AppLocalizationsDelegate();

  /// A list of this localizations delegate along with the default localizations
  /// delegates.
  ///
  /// Returns a list of localizations delegates containing this delegate along with
  /// GlobalMaterialLocalizations.delegates.
  ///
  /// Additional delegates can be added by appending to this list in
  /// MaterialApp. This list does not have to be used at all if a custom list
  /// of delegates is preferred or required.
  static const List<LocalizationsDelegate<dynamic>> localizationsDelegates =
      <LocalizationsDelegate<dynamic>>[
        delegate,
        ...GlobalMaterialLocalizations.delegates,
      ];

  /// A list of this localizations delegate's supported locales.
  static const List<Locale> supportedLocales = <Locale>[
    Locale('en'),
    Locale('my'),
  ];

  /// No description provided for @appTitle.
  ///
  /// In en, this message translates to:
  /// **'RescueLink'**
  String get appTitle;

  /// No description provided for @citizen.
  ///
  /// In en, this message translates to:
  /// **'Citizen'**
  String get citizen;

  /// No description provided for @rescueTeam.
  ///
  /// In en, this message translates to:
  /// **'Rescue team'**
  String get rescueTeam;

  /// No description provided for @settings.
  ///
  /// In en, this message translates to:
  /// **'Settings'**
  String get settings;

  /// No description provided for @needHelp.
  ///
  /// In en, this message translates to:
  /// **'Need emergency help?'**
  String get needHelp;

  /// No description provided for @sos.
  ///
  /// In en, this message translates to:
  /// **'SOS'**
  String get sos;

  /// No description provided for @sendSos.
  ///
  /// In en, this message translates to:
  /// **'Request help'**
  String get sendSos;

  /// No description provided for @sosHelp.
  ///
  /// In en, this message translates to:
  /// **'Tap to save and send SOS'**
  String get sosHelp;

  /// No description provided for @testBuild.
  ///
  /// In en, this message translates to:
  /// **'Pilot test • Use sample incidents only'**
  String get testBuild;

  /// No description provided for @offlineRelay.
  ///
  /// In en, this message translates to:
  /// **'Offline relay'**
  String get offlineRelay;

  /// No description provided for @relayOn.
  ///
  /// In en, this message translates to:
  /// **'Relay enabled'**
  String get relayOn;

  /// No description provided for @relayOff.
  ///
  /// In en, this message translates to:
  /// **'Relay off'**
  String get relayOff;

  /// No description provided for @relayReady.
  ///
  /// In en, this message translates to:
  /// **'Nearby transfer ready'**
  String get relayReady;

  /// No description provided for @relaySearching.
  ///
  /// In en, this message translates to:
  /// **'Looking for nearby phones'**
  String get relaySearching;

  /// No description provided for @relayRest.
  ///
  /// In en, this message translates to:
  /// **'Power-saving pause'**
  String get relayRest;

  /// No description provided for @relayError.
  ///
  /// In en, this message translates to:
  /// **'Nearby connection needs attention'**
  String get relayError;

  /// No description provided for @relaySetup.
  ///
  /// In en, this message translates to:
  /// **'Set up the test network to send and relay'**
  String get relaySetup;

  /// No description provided for @connected.
  ///
  /// In en, this message translates to:
  /// **'Connected phones'**
  String get connected;

  /// No description provided for @forwardQueue.
  ///
  /// In en, this message translates to:
  /// **'Stored relay messages'**
  String get forwardQueue;

  /// No description provided for @locationUnavailable.
  ///
  /// In en, this message translates to:
  /// **'Location unavailable'**
  String get locationUnavailable;

  /// No description provided for @location.
  ///
  /// In en, this message translates to:
  /// **'Location'**
  String get location;

  /// No description provided for @locationNone.
  ///
  /// In en, this message translates to:
  /// **'No saved location. You can still send an SOS.'**
  String get locationNone;

  /// No description provided for @locationSaved.
  ///
  /// In en, this message translates to:
  /// **'Last known location'**
  String get locationSaved;

  /// No description provided for @locationUpdate.
  ///
  /// In en, this message translates to:
  /// **'Update location'**
  String get locationUpdate;

  /// No description provided for @accuracy.
  ///
  /// In en, this message translates to:
  /// **'Accuracy'**
  String get accuracy;

  /// No description provided for @meters.
  ///
  /// In en, this message translates to:
  /// **'m'**
  String get meters;

  /// No description provided for @requestHistory.
  ///
  /// In en, this message translates to:
  /// **'My SOS requests'**
  String get requestHistory;

  /// No description provided for @emptyHistory.
  ///
  /// In en, this message translates to:
  /// **'No requests saved yet'**
  String get emptyHistory;

  /// No description provided for @saved.
  ///
  /// In en, this message translates to:
  /// **'SOS saved on this phone.'**
  String get saved;

  /// No description provided for @savedPending.
  ///
  /// In en, this message translates to:
  /// **'Saved; waiting for a nearby path'**
  String get savedPending;

  /// No description provided for @pending.
  ///
  /// In en, this message translates to:
  /// **'Pending'**
  String get pending;

  /// No description provided for @relayed.
  ///
  /// In en, this message translates to:
  /// **'Relayed'**
  String get relayed;

  /// No description provided for @delivered.
  ///
  /// In en, this message translates to:
  /// **'Saved by rescue team'**
  String get delivered;

  /// No description provided for @acknowledged.
  ///
  /// In en, this message translates to:
  /// **'Acknowledged'**
  String get acknowledged;

  /// No description provided for @onTheWay.
  ///
  /// In en, this message translates to:
  /// **'On the way'**
  String get onTheWay;

  /// No description provided for @rescued.
  ///
  /// In en, this message translates to:
  /// **'Rescued'**
  String get rescued;

  /// No description provided for @responding.
  ///
  /// In en, this message translates to:
  /// **'Responding'**
  String get responding;

  /// No description provided for @onTheWayAction.
  ///
  /// In en, this message translates to:
  /// **'Mark on the way'**
  String get onTheWayAction;

  /// No description provided for @rescuedAction.
  ///
  /// In en, this message translates to:
  /// **'Mark rescued'**
  String get rescuedAction;

  /// No description provided for @rescuedConfirm.
  ///
  /// In en, this message translates to:
  /// **'Confirm that the rescue is complete. This SOS will be marked as rescued.'**
  String get rescuedConfirm;

  /// No description provided for @statusHistory.
  ///
  /// In en, this message translates to:
  /// **'Rescue status history'**
  String get statusHistory;

  /// No description provided for @updateTimeUnknown.
  ///
  /// In en, this message translates to:
  /// **'Original time unavailable'**
  String get updateTimeUnknown;

  /// No description provided for @waitingRescue.
  ///
  /// In en, this message translates to:
  /// **'Awaiting team response'**
  String get waitingRescue;

  /// No description provided for @delivery.
  ///
  /// In en, this message translates to:
  /// **'Delivery'**
  String get delivery;

  /// No description provided for @response.
  ///
  /// In en, this message translates to:
  /// **'Rescue response'**
  String get response;

  /// No description provided for @incident.
  ///
  /// In en, this message translates to:
  /// **'SOS request'**
  String get incident;

  /// No description provided for @rescueInbox.
  ///
  /// In en, this message translates to:
  /// **'Rescue inbox'**
  String get rescueInbox;

  /// No description provided for @newRequests.
  ///
  /// In en, this message translates to:
  /// **'New requests'**
  String get newRequests;

  /// No description provided for @emptyInbox.
  ///
  /// In en, this message translates to:
  /// **'No SOS received yet'**
  String get emptyInbox;

  /// No description provided for @ackAction.
  ///
  /// In en, this message translates to:
  /// **'Acknowledge SOS'**
  String get ackAction;

  /// No description provided for @teamSetup.
  ///
  /// In en, this message translates to:
  /// **'Add rescue team key'**
  String get teamSetup;

  /// No description provided for @teamSetupHelp.
  ///
  /// In en, this message translates to:
  /// **'No team key — SOS will be saved on this phone.'**
  String get teamSetupHelp;

  /// No description provided for @teamTrusted.
  ///
  /// In en, this message translates to:
  /// **'Test rescue team configured'**
  String get teamTrusted;

  /// No description provided for @language.
  ///
  /// In en, this message translates to:
  /// **'Language'**
  String get language;

  /// No description provided for @burmese.
  ///
  /// In en, this message translates to:
  /// **'မြန်မာ'**
  String get burmese;

  /// No description provided for @english.
  ///
  /// In en, this message translates to:
  /// **'English'**
  String get english;

  /// No description provided for @nearbyNetwork.
  ///
  /// In en, this message translates to:
  /// **'Offline network'**
  String get nearbyNetwork;

  /// No description provided for @networkKey.
  ///
  /// In en, this message translates to:
  /// **'Shared test passphrase'**
  String get networkKey;

  /// No description provided for @networkHelp.
  ///
  /// In en, this message translates to:
  /// **'Use the same 12+ characters on participating phones.'**
  String get networkHelp;

  /// No description provided for @saveNetwork.
  ///
  /// In en, this message translates to:
  /// **'Save and connect'**
  String get saveNetwork;

  /// No description provided for @networkInvalid.
  ///
  /// In en, this message translates to:
  /// **'Enter at least 12 characters.'**
  String get networkInvalid;

  /// No description provided for @relayHelp.
  ///
  /// In en, this message translates to:
  /// **'This phone can carry requests and replies while the screen is off. Turn relay off to stop the service.'**
  String get relayHelp;

  /// No description provided for @lowPower.
  ///
  /// In en, this message translates to:
  /// **'Power-saving discovery'**
  String get lowPower;

  /// No description provided for @lowPowerHelp.
  ///
  /// In en, this message translates to:
  /// **'Use Android\'s low-power Bluetooth scanning. Battery endurance depends on the phone.'**
  String get lowPowerHelp;

  /// No description provided for @scanNow.
  ///
  /// In en, this message translates to:
  /// **'Search now'**
  String get scanNow;

  /// No description provided for @teamCode.
  ///
  /// In en, this message translates to:
  /// **'Test team key'**
  String get teamCode;

  /// No description provided for @copyTeam.
  ///
  /// In en, this message translates to:
  /// **'Copy my rescue team key'**
  String get copyTeam;

  /// No description provided for @pasteTeam.
  ///
  /// In en, this message translates to:
  /// **'Paste rescue team key'**
  String get pasteTeam;

  /// No description provided for @saveTeam.
  ///
  /// In en, this message translates to:
  /// **'Save team key'**
  String get saveTeam;

  /// No description provided for @teamHint.
  ///
  /// In en, this message translates to:
  /// **'Paste the key shared by the rescue phone.'**
  String get teamHint;

  /// No description provided for @copied.
  ///
  /// In en, this message translates to:
  /// **'Copied to clipboard'**
  String get copied;

  /// No description provided for @invalidTeam.
  ///
  /// In en, this message translates to:
  /// **'The team key is invalid.'**
  String get invalidTeam;

  /// No description provided for @error.
  ///
  /// In en, this message translates to:
  /// **'Something went wrong. Try again.'**
  String get error;

  /// No description provided for @diagnostics.
  ///
  /// In en, this message translates to:
  /// **'Connection details'**
  String get diagnostics;

  /// No description provided for @copyLog.
  ///
  /// In en, this message translates to:
  /// **'Copy connection log'**
  String get copyLog;

  /// No description provided for @none.
  ///
  /// In en, this message translates to:
  /// **'None'**
  String get none;

  /// No description provided for @locationDenied.
  ///
  /// In en, this message translates to:
  /// **'Location permission unavailable. SOS is still available.'**
  String get locationDenied;

  /// No description provided for @locationWait.
  ///
  /// In en, this message translates to:
  /// **'Getting location…'**
  String get locationWait;

  /// No description provided for @locationFailed.
  ///
  /// In en, this message translates to:
  /// **'No new fix; the last saved location is kept.'**
  String get locationFailed;

  /// No description provided for @staleLocation.
  ///
  /// In en, this message translates to:
  /// **'Old location • Check the time before using it'**
  String get staleLocation;

  /// No description provided for @gatewayLater.
  ///
  /// In en, this message translates to:
  /// **'Gateway upload is planned with the server.'**
  String get gatewayLater;

  /// No description provided for @settingsSaved.
  ///
  /// In en, this message translates to:
  /// **'Settings saved'**
  String get settingsSaved;

  /// No description provided for @loading.
  ///
  /// In en, this message translates to:
  /// **'Loading RescueLink…'**
  String get loading;

  /// No description provided for @reload.
  ///
  /// In en, this message translates to:
  /// **'Retry'**
  String get reload;

  /// No description provided for @copyCoords.
  ///
  /// In en, this message translates to:
  /// **'Copy coordinates'**
  String get copyCoords;

  /// No description provided for @radioMode.
  ///
  /// In en, this message translates to:
  /// **'Connection mode'**
  String get radioMode;

  /// No description provided for @bleOnly.
  ///
  /// In en, this message translates to:
  /// **'Bluetooth LE'**
  String get bleOnly;

  /// No description provided for @hybrid.
  ///
  /// In en, this message translates to:
  /// **'Bluetooth + local Wi-Fi'**
  String get hybrid;

  /// No description provided for @noTeam.
  ///
  /// In en, this message translates to:
  /// **'No test team selected'**
  String get noTeam;

  /// No description provided for @readyNoGps.
  ///
  /// In en, this message translates to:
  /// **'SOS can be sent without location'**
  String get readyNoGps;

  /// No description provided for @helpFooter.
  ///
  /// In en, this message translates to:
  /// **'The relay service can continue with the screen locked.'**
  String get helpFooter;

  /// No description provided for @backgroundActive.
  ///
  /// In en, this message translates to:
  /// **'Background relay service active'**
  String get backgroundActive;

  /// No description provided for @backgroundInactive.
  ///
  /// In en, this message translates to:
  /// **'Background relay service stopped'**
  String get backgroundInactive;

  /// No description provided for @loadingRequests.
  ///
  /// In en, this message translates to:
  /// **'Loading saved requests…'**
  String get loadingRequests;

  /// No description provided for @expired.
  ///
  /// In en, this message translates to:
  /// **'Request expired'**
  String get expired;

  /// No description provided for @cancel.
  ///
  /// In en, this message translates to:
  /// **'Cancel'**
  String get cancel;
}

class _AppLocalizationsDelegate
    extends LocalizationsDelegate<AppLocalizations> {
  const _AppLocalizationsDelegate();

  @override
  Future<AppLocalizations> load(Locale locale) {
    return SynchronousFuture<AppLocalizations>(lookupAppLocalizations(locale));
  }

  @override
  bool isSupported(Locale locale) =>
      <String>['en', 'my'].contains(locale.languageCode);

  @override
  bool shouldReload(_AppLocalizationsDelegate old) => false;
}

AppLocalizations lookupAppLocalizations(Locale locale) {
  // Lookup logic when only language code is specified.
  switch (locale.languageCode) {
    case 'en':
      return AppLocalizationsEn();
    case 'my':
      return AppLocalizationsMy();
  }

  throw FlutterError(
    'AppLocalizations.delegate failed to load unsupported locale "$locale". This is likely '
    'an issue with the localizations generation tool. Please file an issue '
    'on GitHub with a reproducible sample app and the gen-l10n configuration '
    'that was used.',
  );
}
