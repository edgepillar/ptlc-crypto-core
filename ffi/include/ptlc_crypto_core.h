#ifndef PTLC_CRYPTO_CORE_H
#define PTLC_CRYPTO_CORE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t pre_signature[65];
    uint8_t public_key[32];
    uint8_t adaptor_point[33];
    uint8_t message[32];
} ptlc_crypto_core_v1_verify_input;

typedef struct {
    ptlc_crypto_core_v1_verify_input verification;
    uint8_t signature[64];
} ptlc_crypto_core_v1_completion_input;

#define PTLC_NOM_ORIGINAL_MAX_BYTES 8192

typedef struct {
    uint8_t original_digest[32];
    uint8_t block_hash[32];
    uint8_t chain_id_be[8];
    uint8_t entry_id[32];
    uint8_t recipient[20];
    uint8_t pre_signature[65];
    uint8_t entry_key[32];
    uint8_t adaptor_point[33];
    uint8_t original_length_be[2];
    uint8_t original[PTLC_NOM_ORIGINAL_MAX_BYTES];
} ptlc_crypto_core_v1_nom_unlock_original_input;

typedef struct {
    uint8_t status;
    uint8_t pre_signature[65];
} ptlc_crypto_core_v1_import_result;

enum {
    PTLC_V1_VALID = 0,
    PTLC_V1_INVALID_ENCODING = 1,
    PTLC_V1_INVALID_PRESIGNATURE = 2,
    PTLC_V1_INVALID_COMPLETION = 3,
    PTLC_V1_COMPLETION_NONCE_MISMATCH = 4
};

uint32_t ptlc_crypto_core_v1_verify(ptlc_crypto_core_v1_verify_input input);

/* Checks a public BIP340 signature against a verified pre-signature.
 * NONCE_MISMATCH reports unequal nonce bytes before signature verification. */
uint32_t ptlc_crypto_core_v1_verify_completion(ptlc_crypto_core_v1_completion_input input);

/* Returns 1 for a verified original and fixed-recipient completion, or 0 on refusal.
 * Supply the expected SHA-256 of the exact original and the expected NoM block hash
 * independently. Initialize the entire struct. Only the first original_length_be
 * bytes of original participate in verification. Chain inclusion and timing are
 * outside this check. */
uint8_t ptlc_crypto_core_v1_verify_nom_unlock_original(
    ptlc_crypto_core_v1_nom_unlock_original_input input);

/* The input uses the legacy MuSig2 encoding. A successful result uses v1.
 * Errors return a PTLC_V1 status and a zero-filled pre_signature array. */
ptlc_crypto_core_v1_import_result
ptlc_crypto_core_v1_musig2_import(ptlc_crypto_core_v1_verify_input input);

#ifdef __cplusplus
}
#endif

#endif
