#include "ptlc_crypto_core.h"
#include "layout_assert.h"

#include <stddef.h>
#include <stdio.h>

typedef struct {
    uint8_t expected;
    ptlc_crypto_core_v1_nom_unlock_original_input input;
} test_case;

PTLC_LAYOUT_ASSERT(offsetof(ptlc_crypto_core_v1_nom_unlock_original_input, original_length_be) == 254,
    "unexpected length offset");
PTLC_LAYOUT_ASSERT(offsetof(ptlc_crypto_core_v1_nom_unlock_original_input, original) == 256,
    "unexpected data offset");
PTLC_LAYOUT_ASSERT(sizeof(test_case) == 8449, "unexpected fixture record size");

int main(int argc, char **argv) {
    if (argc != 2) {
        return 1;
    }
    FILE *fixture = fopen(argv[1], "rb");
    if (fixture == NULL) {
        return 2;
    }
    test_case test;
    unsigned accepted = 0;
    for (unsigned index = 0; index < 58; ++index) {
        if (fread(&test, 1, sizeof(test), fixture) != sizeof(test) ||
            test.expected > 1 ||
            ptlc_crypto_core_v1_verify_nom_unlock_original(test.input) != test.expected) {
            fprintf(stderr, "C NoM original case %u failed\n", index);
            fclose(fixture);
            return 3;
        }
        accepted += test.expected;
    }
    int complete = fgetc(fixture) == EOF && !ferror(fixture);
    fclose(fixture);
    if (!complete || accepted != 12) {
        return 4;
    }
    printf("Passed %u C NoM original accepts and %u refusals\n", accepted, 58 - accepted);
    return 0;
}
