#include "ptlc_crypto_core.h"

#include <stdio.h>

_Static_assert(sizeof(ptlc_crypto_core_v1_verify_input) == 162, "unexpected ABI layout");

int main(int argc, char **argv) {
    if (argc != 2) {
        return 1;
    }
    FILE *fixture = fopen(argv[1], "rb");
    if (fixture == NULL) {
        return 2;
    }
    ptlc_crypto_core_v1_verify_input input;
    int complete = fread(&input, sizeof(input), 1, fixture) == 1
        && fgetc(fixture) == EOF && !ferror(fixture);
    fclose(fixture);
    if (!complete) {
        return 3;
    }
    if (ptlc_crypto_core_v1_verify(input) != PTLC_V1_VALID) {
        return 4;
    }
    input.message[0] ^= 1;
    if (ptlc_crypto_core_v1_verify(input) != PTLC_V1_INVALID_PRESIGNATURE) {
        return 5;
    }
    input.message[0] ^= 1;
    input.pre_signature[0] = 4;
    if (ptlc_crypto_core_v1_verify(input) != PTLC_V1_INVALID_ENCODING) {
        return 6;
    }
    puts("Verified the valid, wrong-message, and invalid-encoding C ABI cases");
    return 0;
}
