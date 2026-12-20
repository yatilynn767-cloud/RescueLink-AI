import '../relay_protocol.dart';
import 'enrollment_crypto.dart';

EnrollmentIdentity adaptRelayIdentity(RelayIdentity relay) {
  final identity = EnrollmentIdentity(
    signingPublicKey: relay.public.signing,
    exchangePublicKey: relay.public.exchange,
    sign: relay.sign,
    exchange: relay.enrollmentSharedSecret,
  );

  if (identity.deviceId != relay.public.id) {
    throw const FormatException('Relay identity mismatch');
  }

  return identity;
}
