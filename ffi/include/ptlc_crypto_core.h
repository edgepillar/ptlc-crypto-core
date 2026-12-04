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

/* The input uses the legacy MuSig2 encoding. A successful result uses v1.
 * Errors return a PTLC_V1 status and a zero-filled pre_signature array. */
ptlc_crypto_core_v1_import_result
ptlc_crypto_core_v1_musig2_import(ptlc_crypto_core_v1_verify_input input);

#ifdef __cplusplus
}
#endif

#endif
