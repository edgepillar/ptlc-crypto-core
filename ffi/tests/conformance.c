#include "ptlc_crypto_core.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint8_t operation;
    uint8_t status;
    ptlc_crypto_core_v1_verify_input input;
    uint8_t expected[65];
} test_case;

_Static_assert(sizeof(ptlc_crypto_core_v1_verify_input) == 162, "unexpected input size");
_Static_assert(sizeof(ptlc_crypto_core_v1_import_result) == 66, "unexpected result size");
_Static_assert(offsetof(ptlc_crypto_core_v1_import_result, pre_signature) == 1, "unexpected result offset");
_Static_assert(sizeof(test_case) == 229, "unexpected fixture record size");

static int agrees(const test_case *test) {
    switch (test->operation) {
        case 1:
            return ptlc_crypto_core_v1_verify(test->input) == test->status;
        case 2: {
            ptlc_crypto_core_v1_import_result result = ptlc_crypto_core_v1_musig2_import(test->input);
            return result.status == test->status &&
                memcmp(result.pre_signature, test->expected, sizeof(test->expected)) == 0;
        }
        default:
            return 0;
    }
}

int main(int argc, char **argv) {
    if (argc != 2) {
        return 1;
    }
    FILE *fixture = fopen(argv[1], "rb");
    if (fixture == NULL) {
        return 2;
    }
    test_case test;
    for (int index = 0; index < 18; ++index) {
        if (fread(&test, sizeof(test), 1, fixture) != 1 || !agrees(&test)) {
            fprintf(stderr, "C ABI case %d failed\n", index);
            fclose(fixture);
            return 3;
        }
    }
    int complete = fgetc(fixture) == EOF && !ferror(fixture);
    fclose(fixture);
    if (!complete) {
        return 4;
    }
    puts("Passed 18 C ABI cases");
    return 0;
}
