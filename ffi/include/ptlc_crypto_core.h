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

enum {
    PTLC_V1_VALID = 0,
    PTLC_V1_INVALID_ENCODING = 1,
    PTLC_V1_INVALID_PRESIGNATURE = 2
};

uint32_t ptlc_crypto_core_v1_verify(ptlc_crypto_core_v1_verify_input input);

#ifdef __cplusplus
}
#endif

#endif
