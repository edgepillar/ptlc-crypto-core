#include "ptlc_crypto_core.h"
#include "layout_assert.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint8_t operation;
    uint8_t status;
    ptlc_crypto_core_v1_verify_input input;
    uint8_t payload[65];
} test_case;

PTLC_LAYOUT_ASSERT(sizeof(ptlc_crypto_core_v1_verify_input) == 162, "unexpected input size");
PTLC_LAYOUT_ASSERT(sizeof(ptlc_crypto_core_v1_completion_input) == 226, "unexpected completion size");
PTLC_LAYOUT_ASSERT(offsetof(ptlc_crypto_core_v1_completion_input, signature) == 162, "unexpected signature offset");
PTLC_LAYOUT_ASSERT(sizeof(ptlc_crypto_core_v1_import_result) == 66, "unexpected result size");
PTLC_LAYOUT_ASSERT(offsetof(ptlc_crypto_core_v1_import_result, pre_signature) == 1, "unexpected result offset");
PTLC_LAYOUT_ASSERT(sizeof(test_case) == 229, "unexpected fixture record size");

static int agrees(const test_case *test) {
    switch (test->operation) {
        case 1:
            return ptlc_crypto_core_v1_verify(test->input) == test->status;
        case 2: {
            ptlc_crypto_core_v1_import_result result = ptlc_crypto_core_v1_musig2_import(test->input);
            return result.status == test->status &&
                memcmp(result.pre_signature, test->payload, sizeof(test->payload)) == 0;
        }
        case 3: {
            ptlc_crypto_core_v1_completion_input completion = {.verification = test->input, .signature = {0}};
            memcpy(completion.signature, test->payload, sizeof(completion.signature));
            return test->payload[64] == 0 &&
                ptlc_crypto_core_v1_verify_completion(completion) == test->status;
        }
        default:
            return 0;
    }
}

int main(int argc, char **argv) {
    int spec_refusals = argc == 3 && strcmp(argv[1], "--spec-refusals") == 0;
    if (!spec_refusals && argc != 2) {
        return 1;
    }
    FILE *fixture = fopen(argv[spec_refusals ? 2 : 1], "rb");
    if (fixture == NULL) {
        return 2;
    }
    test_case test;
    int index = 0;
    int limit = spec_refusals ? 7 : 36;
    for (; index < limit; ++index) {
        size_t bytes = fread(&test, 1, sizeof(test), fixture);
        if (!spec_refusals && bytes == 0 && index == 18 && !ferror(fixture)) {
            break;
        }
        int completion = spec_refusals ? index == 6 : index >= 18;
        if (bytes != sizeof(test) || completion != (test.operation == 3) ||
            (spec_refusals && (test.operation != (completion ? 3 : 1) || test.status != (completion ? 4 : 1))) ||
            !agrees(&test)) {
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
    printf("Passed %d C ABI cases\n", index);
    return 0;
}
