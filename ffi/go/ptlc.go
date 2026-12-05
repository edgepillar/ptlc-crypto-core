// Package ptlc calls the public Zenon PTLC v1 verification library through cgo.
package ptlc

/*
#cgo CFLAGS: -I${SRCDIR}/../include
#cgo LDFLAGS: -lptlc_crypto_core_ffi
#include "ptlc_crypto_core.h"
*/
import "C"

import "encoding/binary"

// Status is the result of a public verification or legacy import.
type Status uint32

const (
	Valid                   Status = C.PTLC_V1_VALID
	InvalidEncoding         Status = C.PTLC_V1_INVALID_ENCODING
	InvalidPreSignature     Status = C.PTLC_V1_INVALID_PRESIGNATURE
	InvalidCompletion       Status = C.PTLC_V1_INVALID_COMPLETION
	CompletionNonceMismatch Status = C.PTLC_V1_COMPLETION_NONCE_MISMATCH
)

// MaxOriginalBytes is the maximum serialized account-block size accepted by the ABI.
const MaxOriginalBytes = C.PTLC_NOM_ORIGINAL_MAX_BYTES

// Verification supplies the public key, full adaptor point and BIP340 digest.
type Verification struct {
	PreSignature [65]byte
	PublicKey    [32]byte
	AdaptorPoint [33]byte
	Message      [32]byte
}

// NoMUnlockSelection binds the expected bytes and hash to the fixed-recipient terms.
type NoMUnlockSelection struct {
	OriginalDigest [32]byte
	BlockHash      [32]byte
	ChainID        uint64
	EntryID        [32]byte
	Recipient      [20]byte
	PreSignature   [65]byte
	EntryKey       [32]byte
	AdaptorPoint   [33]byte
}

func copyBytes(destination []C.uint8_t, source []byte) {
	for i, b := range source {
		destination[i] = C.uint8_t(b)
	}
}

func (request Verification) native() C.ptlc_crypto_core_v1_verify_input {
	var input C.ptlc_crypto_core_v1_verify_input
	copyBytes(input.pre_signature[:], request.PreSignature[:])
	copyBytes(input.public_key[:], request.PublicKey[:])
	copyBytes(input.adaptor_point[:], request.AdaptorPoint[:])
	copyBytes(input.message[:], request.Message[:])
	return input
}

// Verify checks a canonical v1 pre-signature in the supplied context.
func Verify(request Verification) Status {
	return Status(C.ptlc_crypto_core_v1_verify(request.native()))
}

// VerifyCompletion checks a public signature against the verified pre-signature.
func VerifyCompletion(request Verification, signature [64]byte) Status {
	var input C.ptlc_crypto_core_v1_completion_input
	input.verification = request.native()
	copyBytes(input.signature[:], signature[:])
	return Status(C.ptlc_crypto_core_v1_verify_completion(input))
}

// ImportLegacy verifies legacy MuSig2 bytes and returns the canonical v1 wire.
// The returned wire is zero-filled on refusal.
func ImportLegacy(request Verification) (wire [65]byte, status Status) {
	result := C.ptlc_crypto_core_v1_musig2_import(request.native())
	for i, b := range result.pre_signature {
		wire[i] = byte(b)
	}
	return wire, Status(result.status)
}

// VerifyNoMUnlockOriginal checks the exact original and its public completion.
// The caller selects the expected digests and separately establishes inclusion and timing.
func VerifyNoMUnlockOriginal(selection NoMUnlockSelection, original []byte) bool {
	if len(original) == 0 || len(original) > MaxOriginalBytes {
		return false
	}
	var input C.ptlc_crypto_core_v1_nom_unlock_original_input
	var chain [8]byte
	var length [2]byte
	binary.BigEndian.PutUint64(chain[:], selection.ChainID)
	binary.BigEndian.PutUint16(length[:], uint16(len(original)))
	copyBytes(input.original_digest[:], selection.OriginalDigest[:])
	copyBytes(input.block_hash[:], selection.BlockHash[:])
	copyBytes(input.chain_id_be[:], chain[:])
	copyBytes(input.entry_id[:], selection.EntryID[:])
	copyBytes(input.recipient[:], selection.Recipient[:])
	copyBytes(input.pre_signature[:], selection.PreSignature[:])
	copyBytes(input.entry_key[:], selection.EntryKey[:])
	copyBytes(input.adaptor_point[:], selection.AdaptorPoint[:])
	copyBytes(input.original_length_be[:], length[:])
	copyBytes(input.original[:], original)
	return C.ptlc_crypto_core_v1_verify_nom_unlock_original(input) == 1
}
