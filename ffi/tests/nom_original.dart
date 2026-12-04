import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

final class NomOriginalInput extends Struct {
  @Array(256)
  external Array<Uint8> contextAndLength;

  @Array(8192)
  external Array<Uint8> original;
}

void main(List<String> args) {
  if (args.length != 2) {
    throw ArgumentError('Expected the library and NoM original fixture paths');
  }
  const inputBytes = 8448;
  const recordBytes = 1 + inputBytes;
  const cases = 58;
  final data = File(args[1]).readAsBytesSync();
  if (data.length != cases * recordBytes || sizeOf<NomOriginalInput>() != inputBytes) {
    throw StateError('Invalid NoM original fixture or C layout');
  }
  final verify = DynamicLibrary.open(args[0]).lookupFunction<
      Uint8 Function(NomOriginalInput),
      int Function(NomOriginalInput)>('ptlc_crypto_core_v1_verify_nom_unlock_original');
  var accepted = 0;
  for (var index = 0; index < cases; index++) {
    final start = index * recordBytes;
    final input = Struct.create<NomOriginalInput>(
      Uint8List.sublistView(data, start + 1, start + recordBytes),
    );
    final expected = data[start];
    if (expected > 1 || verify(input) != expected) {
      throw StateError('Dart FFI NoM original case $index failed');
    }
    accepted += expected;
  }
  if (accepted != 12) {
    throw StateError('Unexpected NoM original accept count');
  }
  stdout.writeln('Passed $accepted Dart FFI NoM original accepts and ${cases - accepted} refusals');
}
