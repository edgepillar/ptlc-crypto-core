import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import '../dart/lib/ptlc_crypto_core.dart';

bool verifyOriginal(PtlcVerifier verifier, Uint8List frame) {
  final selection = NoMUnlockSelection(
    originalDigest: Uint8List.sublistView(frame, 0, 32),
    blockHash: Uint8List.sublistView(frame, 32, 64),
    chainIdBigEndian: Uint8List.sublistView(frame, 64, 72),
    entryId: Uint8List.sublistView(frame, 72, 104),
    recipient: Uint8List.sublistView(frame, 104, 124),
    preSignature: Uint8List.sublistView(frame, 124, 189),
    entryKey: Uint8List.sublistView(frame, 189, 221),
    adaptorPoint: Uint8List.sublistView(frame, 221, 254),
  );
  final length = ByteData.sublistView(frame).getUint16(254);
  final original = length > maxOriginalBytes
      ? Uint8List(maxOriginalBytes + 1)
      : Uint8List.sublistView(frame, 256, 256 + length);
  return verifier.verifyNoMUnlockOriginal(selection, original);
}

void main(List<String> args) {
  if (args.length != 2) {
    throw ArgumentError('Expected the library and NoM original fixture paths');
  }
  const inputBytes = 8448;
  const recordBytes = 1 + inputBytes;
  const cases = 58;
  final data = File(args[1]).readAsBytesSync();
  if (data.length != cases * recordBytes) {
    throw StateError('Invalid NoM original fixture size');
  }
  final verifier = PtlcVerifier(DynamicLibrary.open(args[0]));
  var accepted = 0;
  for (var index = 0; index < cases; index++) {
    final start = index * recordBytes;
    final input = Uint8List.sublistView(data, start + 1, start + recordBytes);
    final expected = data[start];
    if (expected > 1 || verifyOriginal(verifier, input) != (expected == 1)) {
      throw StateError('Dart FFI NoM original case $index failed');
    }
    accepted += expected;
  }
  if (accepted != 12) {
    throw StateError('Unexpected NoM original accept count');
  }
  stdout.writeln('Passed $accepted Dart FFI NoM original accepts and ${cases - accepted} refusals');
}
