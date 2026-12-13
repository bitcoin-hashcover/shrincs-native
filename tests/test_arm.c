/* Compile the scalar verifier here to compare intermediate nodes without
 * exporting its private helpers from the library. */
#include "shrincs_generic.c"
#include <stdio.h>

static uint64_t next_word(void) {
    static uint64_t state = 78931234;
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

static void fill(void *ptr, size_t n) {
    uint8_t *bytes = ptr;
    for (size_t i = 0; i < n; ++i) bytes[i] = (uint8_t)next_word();
}

int main(void) {
    if (!shrincs_backend_supported(SHRINCS_BACKEND_ARM_SHA256)) {
        puts("Skipping Arm kernels (SHA-256 unavailable)");
        return 0;
    }

    /* Offset both inputs and the output to exercise unaligned vector accesses. */
    uint8_t path[FXMSS_HEIGHT * 16 + 1], sig[WOTS_TW_CHAINS_SIZE + 1];
    uint8_t buf[WOTS_TW_CHAINS_SIZE + 2], expected[WOTS_TW_CHAINS_SIZE];
    uint8_t *node = buf + 1;
    uint32_t midstate[8];
    for (unsigned t = 0; t < 4096; ++t) {
        fill(midstate, sizeof(midstate));
        fill(path, sizeof(path));
        fill(sig, sizeof(sig));
        uint32_t depth = t % (FXMSS_HEIGHT + 1);
        uint8_t height = (uint8_t)(FXMSS_HEIGHT - depth);
        uint64_t index = t % 5 ? next_word() : UINT64_MAX;
        memcpy(expected, sig + 1, 16);
        memcpy(node, expected, 16);
        buf[0] = node[16] = 0xae;
        fxmss_root(midstate, expected, path + 1, depth, height, index);
        shrincs_arm_fxmss(midstate, node, path + 1, depth, height, index, SHA256_K);
        if (memcmp(expected, node, 16) || buf[0] != 0xae || node[16] != 0xae) {
            fprintf(stderr, "FXMSS mismatch at case %u, depth %u\n", t, depth);
            return 1;
        }

        /* Exercise every uniform starting step for both layouts, then mixed steps. */
        uint8_t adrs[22], indexes[WOTS_TW_CHAIN_COUNT];
        uint32_t count = t % 2 ? WOTS_TW_CHAIN_COUNT : WOTS_C_CHAIN_COUNT;
        uint8_t type = t % 2 ? ADRS_SL_WOTS_TW_HASH : ADRS_SF_WOTS_C_HASH;
        uint32_t leaf = t % 2 ? next_word() % (1u << SPHX_XMSS_HEIGHT) : 0;
        for (uint32_t i = 0; i < count; ++i) {
            indexes[i] = (uint8_t)(t < 32 ? t / 2 : next_word() % WOTS_C_CHAIN_LEN);
        }
        wots_chains_finish(midstate, height, index, type, leaf, indexes, count, sig + 1, expected);
        pack_adrs(adrs, height, index, type, leaf, 0, 0);
        memcpy(node, sig + 1, count * 16);
        buf[0] = node[count * 16] = 0xae;
        shrincs_arm_wots(midstate, adrs, indexes, count, node, SHA256_K);
        if (memcmp(expected, node, count * 16) || buf[0] != 0xae || node[count * 16] != 0xae) {
            fprintf(stderr, "WOTS mismatch at case %u, count %u\n", t, count);
            return 1;
        }
    }
    puts("Arm SHA-256 matched scalar C for 4096 FXMSS and 4096 WOTS cases");
    return 0;
}
