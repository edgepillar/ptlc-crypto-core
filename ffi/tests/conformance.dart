import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

final class VerifyInput extends Struct {
  @Array(65)
  external Array<Uint8> preSignature;

  @Array(32)
  external Array<Uint8> publicKey;

  @Array(33)
  external Array<Uint8> adaptorPoint;

  @Array(32)
  external Array<Uint8> message;
}

final class ImportResult extends Struct {
  @Uint8()
  external int status;

  @Array(65)
  external Array<Uint8> preSignature;
}

final class CompletionInput extends Struct {
  external VerifyInput verification;

  @Array(64)
  external Array<Uint8> signature;
}

void main(List<String> args) {
  if (args.length != 2) {
    throw ArgumentError('Expected the library and conformance fixture paths');
  }
  const recordBytes = 229;
  const legacyCases = 18;
  const extendedCases = 36;
  final data = File(args[1]).readAsBytesSync();
  if ((data.length != legacyCases * recordBytes &&
          data.length != extendedCases * recordBytes) ||
      sizeOf<VerifyInput>() != 162 ||
      sizeOf<ImportResult>() != 66 ||
      sizeOf<CompletionInput>() != 226) {
    throw StateError('C ABI layout or fixture size mismatch');
  }
  final library = DynamicLibrary.open(args[0]);
  final verify = library.lookupFunction<Uint32 Function(VerifyInput),
      int Function(VerifyInput)>('ptlc_crypto_core_v1_verify');
  final importLegacy = library.lookupFunction<ImportResult Function(VerifyInput),
      ImportResult Function(VerifyInput)>('ptlc_crypto_core_v1_musig2_import');
  final cases = data.length ~/ recordBytes;
  final verifyCompletion = cases == extendedCases
      ? library.lookupFunction<Uint32 Function(CompletionInput),
          int Function(CompletionInput)>('ptlc_crypto_core_v1_verify_completion')
      : null;
  for (var index = 0; index < cases; index++) {
    final start = index * recordBytes;
    final input = Struct.create<VerifyInput>(
      Uint8List.sublistView(data, start + 2, start + 164),
    );
    final status = data[start + 1];
    if ((index >= legacyCases) != (data[start] == 3)) {
      throw StateError('Unexpected operation at case $index');
    }
    switch (data[start]) {
      case 1:
        if (verify(input) != status) {
          throw StateError('Dart verification status mismatch at case $index');
        }
      case 2:
        final result = importLegacy(input);
        if (result.status != status) {
          throw StateError('Dart import status mismatch at case $index');
        }
        for (var i = 0; i < 65; i++) {
          if (result.preSignature[i] != data[start + 164 + i]) {
            throw StateError('Dart import result mismatch at case $index');
          }
        }
      case 3:
        final completion = Struct.create<CompletionInput>(
          Uint8List.sublistView(data, start + 2, start + 228),
        );
        if (data[start + 228] != 0 || verifyCompletion!(completion) != status) {
          throw StateError('Dart completion status mismatch at case $index');
        }
      default:
        throw StateError('Unknown operation at case $index');
    }
  }
  stdout.writeln('Passed $cases Dart FFI ABI cases');
}
