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
    uint8_t status;
    uint8_t pre_signature[65];
} ptlc_crypto_core_v1_import_result;

enum {
    PTLC_V1_VALID = 0,
    PTLC_V1_INVALID_ENCODING = 1,
    PTLC_V1_INVALID_PRESIGNATURE = 2
};

uint32_t ptlc_crypto_core_v1_verify(ptlc_crypto_core_v1_verify_input input);

/* The input uses the legacy MuSig2 encoding. A successful result uses v1.
 * Errors return a PTLC_V1 status and a zero-filled pre_signature array. */
ptlc_crypto_core_v1_import_result
ptlc_crypto_core_v1_musig2_import(ptlc_crypto_core_v1_verify_input input);

#ifdef __cplusplus
}
#endif

#endif
