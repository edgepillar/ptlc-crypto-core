import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import '../dart/lib/ptlc_crypto_core.dart';

void main(List<String> args) {
  if (args.length != 2) {
    throw ArgumentError('Expected the library and conformance fixture paths');
  }
  const recordBytes = 229;
  const legacyCases = 18;
  const extendedCases = 36;
  final data = File(args[1]).readAsBytesSync();
  if (data.length != legacyCases * recordBytes &&
      data.length != extendedCases * recordBytes) {
    throw StateError('Invalid conformance fixture size');
  }
  final verifier = PtlcVerifier(DynamicLibrary.open(args[0]));
  final cases = data.length ~/ recordBytes;
  for (var index = 0; index < cases; index++) {
    final start = index * recordBytes;
    final request = PtlcVerification(
      preSignature: Uint8List.sublistView(data, start + 2, start + 67),
      publicKey: Uint8List.sublistView(data, start + 67, start + 99),
      adaptorPoint: Uint8List.sublistView(data, start + 99, start + 132),
      message: Uint8List.sublistView(data, start + 132, start + 164),
    );
    final status = data[start + 1];
    if ((index >= legacyCases) != (data[start] == 3)) {
      throw StateError('Unexpected operation at case $index');
    }
    switch (data[start]) {
      case 1:
        if (verifier.verify(request).index != status) {
          throw StateError('Dart verification status mismatch at case $index');
        }
      case 2:
        final result = verifier.importLegacy(request);
        if (result.status.index != status) {
          throw StateError('Dart import status mismatch at case $index');
        }
        for (var i = 0; i < 65; i++) {
          if (result.preSignature[i] != data[start + 164 + i]) {
            throw StateError('Dart import result mismatch at case $index');
          }
        }
      case 3:
        final signature = Uint8List.sublistView(data, start + 164, start + 228);
        if (data[start + 228] != 0 ||
            verifier.verifyCompletion(request, signature).index != status) {
          throw StateError('Dart completion status mismatch at case $index');
        }
      default:
        throw StateError('Unknown operation at case $index');
    }
  }
  final shortWire = PtlcVerification(
    preSignature: Uint8List(64),
    publicKey: Uint8List(32),
    adaptorPoint: Uint8List(33),
    message: Uint8List(32),
  );
  try {
    verifier.verify(shortWire);
    throw StateError('A short wire reached the native verifier');
  } on ArgumentError {
    // The typed client checks the byte width before calling the C ABI.
  }
  stdout.writeln('Passed $cases Dart FFI ABI cases');
}
