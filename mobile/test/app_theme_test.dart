import 'package:flutter_test/flutter_test.dart';
import 'package:rescuelink/main.dart';

void main() {
  test(
    'Burmese and English themes can initialize with inherited font sizes',
    () {
      expect(() => appTheme(false), returnsNormally);
      expect(() => appTheme(true), returnsNormally);
    },
  );
}
