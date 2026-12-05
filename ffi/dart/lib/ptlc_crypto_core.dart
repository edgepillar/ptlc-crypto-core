/// Public Zenon PTLC v1 verification through the native C ABI.
library;

import 'dart:ffi';
import 'dart:typed_data';

const int maxOriginalBytes = 8192;

enum PtlcStatus {
  valid,
  invalidEncoding,
  invalidPreSignature,
  invalidCompletion,
  completionNonceMismatch;

  static PtlcStatus _fromCode(int code) {
    if (code < 0 || code >= values.length) {
      throw StateError('Unexpected PTLC verification status');
    }
    return values[code];
  }
}

final class PtlcVerification {
  const PtlcVerification({
    required this.preSignature,
    required this.publicKey,
    required this.adaptorPoint,
    required this.message,
  });

  final Uint8List preSignature;
  final Uint8List publicKey;
  final Uint8List adaptorPoint;
  final Uint8List message;

  void _fill(_VerifyInput input) {
    _copyExact(input.preSignature, preSignature, 65, 'preSignature');
    _copyExact(input.publicKey, publicKey, 32, 'publicKey');
    _copyExact(input.adaptorPoint, adaptorPoint, 33, 'adaptorPoint');
    _copyExact(input.message, message, 32, 'message');
  }
}

/// Expected identities and fixed-recipient terms for one account-block original.
final class NoMUnlockSelection {
  const NoMUnlockSelection({
    required this.originalDigest,
    required this.blockHash,
    required this.chainIdBigEndian,
    required this.entryId,
    required this.recipient,
    required this.preSignature,
    required this.entryKey,
    required this.adaptorPoint,
  });

  final Uint8List originalDigest;
  final Uint8List blockHash;
  final Uint8List chainIdBigEndian;
  final Uint8List entryId;
  final Uint8List recipient;
  final Uint8List preSignature;
  final Uint8List entryKey;
  final Uint8List adaptorPoint;

  void _fill(_NomUnlockInput input) {
    _copyExact(input.originalDigest, originalDigest, 32, 'originalDigest');
    _copyExact(input.blockHash, blockHash, 32, 'blockHash');
    _copyExact(input.chainId, chainIdBigEndian, 8, 'chainIdBigEndian');
    _copyExact(input.entryId, entryId, 32, 'entryId');
    _copyExact(input.recipient, recipient, 20, 'recipient');
    _copyExact(input.preSignature, preSignature, 65, 'preSignature');
    _copyExact(input.entryKey, entryKey, 32, 'entryKey');
    _copyExact(input.adaptorPoint, adaptorPoint, 33, 'adaptorPoint');
  }
}

final class PtlcVerifier {
  PtlcVerifier(this._library) {
    if (sizeOf<_VerifyInput>() != 162 ||
        sizeOf<_ImportResult>() != 66 ||
        sizeOf<_CompletionInput>() != 226 ||
        sizeOf<_NomUnlockInput>() != 256 + maxOriginalBytes) {
      throw StateError('PTLC C ABI layout mismatch');
    }
  }

  final DynamicLibrary _library;

  late final _verify = _library.lookupFunction<
      Uint32 Function(_VerifyInput),
      int Function(_VerifyInput)>('ptlc_crypto_core_v1_verify');
  late final _verifyCompletion = _library.lookupFunction<
      Uint32 Function(_CompletionInput),
      int Function(_CompletionInput)>('ptlc_crypto_core_v1_verify_completion');
  late final _importLegacy = _library.lookupFunction<
      _ImportResult Function(_VerifyInput),
      _ImportResult Function(_VerifyInput)>('ptlc_crypto_core_v1_musig2_import');
  late final _verifyOriginal = _library.lookupFunction<
      Uint8 Function(_NomUnlockInput),
      int Function(_NomUnlockInput)>('ptlc_crypto_core_v1_verify_nom_unlock_original');

  PtlcStatus verify(PtlcVerification request) {
    final input = Struct.create<_VerifyInput>();
    request._fill(input);
    return PtlcStatus._fromCode(_verify(input));
  }

  PtlcStatus verifyCompletion(PtlcVerification request, Uint8List signature) {
    final input = Struct.create<_CompletionInput>();
    request._fill(input.verification);
    _copyExact(input.signature, signature, 64, 'signature');
    return PtlcStatus._fromCode(_verifyCompletion(input));
  }

  /// Verify a legacy encoding and return the canonical v1 wire on success.
  /// The returned wire contains zero bytes on refusal.
  ({PtlcStatus status, Uint8List preSignature}) importLegacy(
    PtlcVerification request,
  ) {
    final input = Struct.create<_VerifyInput>();
    request._fill(input);
    final result = _importLegacy(input);
    final wire = Uint8List(65);
    for (var i = 0; i < wire.length; i++) {
      wire[i] = result.preSignature[i];
    }
    return (status: PtlcStatus._fromCode(result.status), preSignature: wire);
  }

  /// Verify the original and its fixed-recipient completion.
  /// The caller establishes inclusion and timing separately.
  bool verifyNoMUnlockOriginal(NoMUnlockSelection selection, Uint8List original) {
    if (original.isEmpty || original.length > maxOriginalBytes) {
      return false;
    }
    final input = Struct.create<_NomUnlockInput>();
    selection._fill(input);
    input.originalLength[0] = original.length >> 8;
    input.originalLength[1] = original.length & 0xff;
    for (var i = 0; i < original.length; i++) {
      input.original[i] = original[i];
    }
    return _verifyOriginal(input) == 1;
  }
}

void _copyExact(Array<Uint8> target, Uint8List source, int size, String name) {
  if (source.length != size) {
    throw ArgumentError('Expected $size bytes for $name');
  }
  for (var i = 0; i < size; i++) {
    target[i] = source[i];
  }
}

final class _VerifyInput extends Struct {
  @Array(65)
  external Array<Uint8> preSignature;

  @Array(32)
  external Array<Uint8> publicKey;

  @Array(33)
  external Array<Uint8> adaptorPoint;

  @Array(32)
  external Array<Uint8> message;
}

final class _ImportResult extends Struct {
  @Uint8()
  external int status;

  @Array(65)
  external Array<Uint8> preSignature;
}

final class _CompletionInput extends Struct {
  external _VerifyInput verification;

  @Array(64)
  external Array<Uint8> signature;
}

final class _NomUnlockInput extends Struct {
  @Array(32)
  external Array<Uint8> originalDigest;

  @Array(32)
  external Array<Uint8> blockHash;

  @Array(8)
  external Array<Uint8> chainId;

  @Array(32)
  external Array<Uint8> entryId;

  @Array(20)
  external Array<Uint8> recipient;

  @Array(65)
  external Array<Uint8> preSignature;

  @Array(32)
  external Array<Uint8> entryKey;

  @Array(33)
  external Array<Uint8> adaptorPoint;

  @Array(2)
  external Array<Uint8> originalLength;

  @Array(maxOriginalBytes)
  external Array<Uint8> original;
}
