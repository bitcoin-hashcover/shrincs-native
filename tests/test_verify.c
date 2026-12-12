#include "shrincs_verify.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

typedef struct {
    char *name;
    uint8_t *msg;
    uint32_t msg_len;
    uint8_t *ctx;
    uint32_t ctx_len;
    uint8_t *sig;
    uint32_t sig_len;
    uint8_t *pk;
    uint32_t pk_len;
    uint32_t is_bench;
} test_vec_t;

static int load_vectors(const char *path, test_vec_t **out_vecs, uint32_t *out_count) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror("fopen vectors.bin");
        return 0;
    }
    uint32_t hdr[2];
    if (fread(hdr, sizeof(uint32_t), 2, f) != 2 || hdr[0] != 0x53485256u) {
        fprintf(stderr, "Invalid vectors.bin header\n");
        fclose(f);
        return 0;
    }
    uint32_t n = hdr[1];
    test_vec_t *vecs = calloc(n, sizeof(test_vec_t));
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t meta[6];
        if (fread(meta, sizeof(uint32_t), 6, f) != 6) {
            fclose(f);
            return 0;
        }
        vecs[i].name = malloc(meta[0] + 1);
        vecs[i].msg = malloc(meta[1] ? meta[1] : 1);
        vecs[i].ctx = malloc(meta[2] ? meta[2] : 1);
        vecs[i].sig = malloc(meta[3] ? meta[3] : 1);
        vecs[i].pk  = malloc(meta[4] ? meta[4] : 1);
        vecs[i].msg_len = meta[1];
        vecs[i].ctx_len = meta[2];
        vecs[i].sig_len = meta[3];
        vecs[i].pk_len  = meta[4];
        vecs[i].is_bench = meta[5];

        if (fread(vecs[i].name, 1, meta[0], f) != meta[0]) return 0;
        vecs[i].name[meta[0]] = '\0';
        if (meta[1] && fread(vecs[i].msg, 1, meta[1], f) != meta[1]) return 0;
        if (meta[2] && fread(vecs[i].ctx, 1, meta[2], f) != meta[2]) return 0;
        if (meta[3] && fread(vecs[i].sig, 1, meta[3], f) != meta[3]) return 0;
        if (meta[4] && fread(vecs[i].pk,  1, meta[4], f) != meta[4]) return 0;
    }
    fclose(f);
    *out_vecs = vecs;
    *out_count = n;
    return 1;
}

static int run_backend_tests(shrincs_backend_t backend, const test_vec_t *vecs, uint32_t count) {
    int fails = 0;
    int checks = 0;
    const char *bname = shrincs_backend_name(backend);

    /* 1. Positive tests: all valid vectors must verify */
    for (uint32_t i = 0; i < count; ++i) {
        const test_vec_t *v = &vecs[i];
        int ok = shrincs_verify_with_backend(
            backend, v->msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk, v->pk_len
        );
        checks++;
        if (ok != 1) {
            fprintf(stderr, "[FAIL] %s: valid vector '%s' returned %d\n", bname, v->name, ok);
            fails++;
        }
    }

    /* 2. Negative tests on representative stateful & stateless vectors */
    for (uint32_t i = 0; i < count; ++i) {
        const test_vec_t *v = &vecs[i];
        /* Flip bits at critical signature positions */
        uint32_t sig_flips[] = {
            0, 1, 8, 16, 17, 18, 19, 20, 64, 128,
            v->sig_len / 4, v->sig_len / 2, (3 * v->sig_len) / 4, v->sig_len - 1
        };
        uint8_t *mut_sig = malloc(v->sig_len + 16);
        for (size_t k = 0; k < sizeof(sig_flips)/sizeof(sig_flips[0]); ++k) {
            uint32_t pos = sig_flips[k];
            if (pos >= v->sig_len) continue;
            memcpy(mut_sig, v->sig, v->sig_len);
            mut_sig[pos] ^= (uint8_t)(1u << (k & 7u));
            int ok = shrincs_verify_with_backend(
                backend, v->msg, v->msg_len, mut_sig, v->sig_len, v->ctx, v->ctx_len, v->pk, v->pk_len
            );
            checks++;
            if (ok != 0) {
                fprintf(stderr, "[FAIL] %s: flipped sig byte %u in '%s' accepted!\n", bname, pos, v->name);
                fails++;
            }
        }

        /* Truncated & oversized signature */
        memcpy(mut_sig, v->sig, v->sig_len);
        mut_sig[v->sig_len] = 0;
        if (shrincs_verify_with_backend(backend, v->msg, v->msg_len, mut_sig, v->sig_len - 1, v->ctx, v->ctx_len, v->pk, v->pk_len) != 0) {
            fprintf(stderr, "[FAIL] %s: truncated sig in '%s' accepted!\n", bname, v->name);
            fails++;
        }
        if (shrincs_verify_with_backend(backend, v->msg, v->msg_len, mut_sig, v->sig_len + 1, v->ctx, v->ctx_len, v->pk, v->pk_len) != 0) {
            fprintf(stderr, "[FAIL] %s: oversized sig in '%s' accepted!\n", bname, v->name);
            fails++;
        }
        checks += 2;
        free(mut_sig);

        /* Flip pk_seed, sl_root, sf_root */
        uint32_t pk_flips[] = { 0, 15, 16, 24, 31, 32, 40, 47 };
        for (size_t k = 0; k < sizeof(pk_flips)/sizeof(pk_flips[0]); ++k) {
            uint8_t mut_pk[48];
            memcpy(mut_pk, v->pk, 48);
            mut_pk[pk_flips[k]] ^= 0x04u;
            int ok = shrincs_verify_with_backend(
                backend, v->msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, mut_pk, 48
            );
            checks++;
            if (ok != 0) {
                fprintf(stderr, "[FAIL] %s: flipped pk byte %u in '%s' accepted!\n", bname, pk_flips[k], v->name);
                fails++;
            }
        }

        /* Flip message bit (or append byte if empty) */
        if (v->msg_len > 0) {
            uint8_t *mut_msg = malloc(v->msg_len);
            memcpy(mut_msg, v->msg, v->msg_len);
            mut_msg[0] ^= 0x80u;
            checks++;
            if (shrincs_verify_with_backend(backend, mut_msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk, 48) != 0) {
                fprintf(stderr, "[FAIL] %s: flipped msg[0] in '%s' accepted!\n", bname, v->name);
                fails++;
            }
            mut_msg[0] ^= 0x80u;
            mut_msg[v->msg_len - 1] ^= 0x01u;
            checks++;
            if (shrincs_verify_with_backend(backend, mut_msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk, 48) != 0) {
                fprintf(stderr, "[FAIL] %s: flipped msg[end] in '%s' accepted!\n", bname, v->name);
                fails++;
            }
            free(mut_msg);
        } else {
            uint8_t one = 0;
            checks++;
            if (shrincs_verify_with_backend(backend, &one, 1, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk, 48) != 0) {
                fprintf(stderr, "[FAIL] %s: non-empty msg on empty-msg sig '%s' accepted!\n", bname, v->name);
                fails++;
            }
        }

        /* Context mismatch */
        uint8_t alt_ctx[4] = { 'x', 'y', 'z', '!' };
        checks++;
        if (shrincs_verify_with_backend(backend, v->msg, v->msg_len, v->sig, v->sig_len, alt_ctx, 4, v->pk, 48) != 0) {
            fprintf(stderr, "[FAIL] %s: wrong ctx in '%s' accepted!\n", bname, v->name);
            fails++;
        }
    }

    /* 3. Boundary / malformed API input checks */
    const test_vec_t *v0 = &vecs[0];
    uint8_t big_ctx[256] = {0};
    checks += 5;
    if (shrincs_verify_with_backend(backend, v0->msg, v0->msg_len, v0->sig, v0->sig_len, big_ctx, 256, v0->pk, 48) != 0) fails++;
    if (shrincs_verify_with_backend(backend, v0->msg, v0->msg_len, v0->sig, v0->sig_len, v0->ctx, v0->ctx_len, v0->pk, 47) != 0) fails++;
    if (shrincs_verify_with_backend(backend, v0->msg, v0->msg_len, v0->sig, v0->sig_len, v0->ctx, v0->ctx_len, v0->pk, 49) != 0) fails++;
    if (shrincs_verify_with_backend(backend, v0->msg, v0->msg_len, v0->sig, 0, v0->ctx, v0->ctx_len, v0->pk, 48) != 0) fails++;

    /* Out-of-range leaf_index for leaf_depth=1 (indicator=254 -> only index 0 or 1 valid) */
    uint8_t bad_idx_sig[548];
    memcpy(bad_idx_sig, v0->sig, 548);
    bad_idx_sig[0] = 254;
    bad_idx_sig[17] = 2; /* >= 2^1 */
    if (shrincs_verify_with_backend(backend, v0->msg, v0->msg_len, bad_idx_sig, 548, v0->ctx, v0->ctx_len, v0->pk, 48) != 0) fails++;

    printf("  %-14s : %d/%d checks passed\n", bname, checks - fails, checks);
    return fails;
}

int main(int argc, char **argv) {
    const char *vec_path = (argc > 1) ? argv[1] : "tests/vectors.bin";
    test_vec_t *vecs = NULL;
    uint32_t count = 0;
    if (!load_vectors(vec_path, &vecs, &count) || count == 0) {
        return 1;
    }

    shrincs_backend_t active = shrincs_active_backend();
    printf("Loaded %u test vectors from %s (auto backend: %s)\n",
           count, vec_path, shrincs_backend_name(active));

    if (argc > 2 && strcmp(argv[2], shrincs_backend_name(active)) != 0) {
        fprintf(stderr, "Expected auto to select %s, got %s\n", argv[2], shrincs_backend_name(active));
        return 1;
    }
    if (active == SHRINCS_BACKEND_AUTO || !shrincs_backend_supported(active) ||
        !shrincs_backend_supported(SHRINCS_BACKEND_SCALAR) ||
        !shrincs_backend_supported(SHRINCS_BACKEND_AUTO)) {
        fprintf(stderr, "Inconsistent backend support\n");
        return 1;
    }

    int total_fails = 0;
    for (int i = 0; i < SHRINCS_BACKEND_COUNT; ++i) {
        shrincs_backend_t backend = (shrincs_backend_t)i;
        if (!shrincs_backend_supported(backend)) {
            const test_vec_t *v = &vecs[0];
            if (shrincs_verify_with_backend(backend, v->msg, v->msg_len, v->sig, v->sig_len,
                                            v->ctx, v->ctx_len, v->pk, v->pk_len) != -1) {
                fprintf(stderr, "Unsupported backend %s did not return -1\n", shrincs_backend_name(backend));
                total_fails++;
            }
            printf("  %-14s : skipped (unsupported on this CPU)\n", shrincs_backend_name(backend));
            continue;
        }
        total_fails += run_backend_tests(backend, vecs, count);
    }

    for (uint32_t i = 0; i < count; ++i) {
        const test_vec_t *v = &vecs[i];
        if (shrincs_verify(v->msg, v->msg_len, v->sig, v->sig_len,
                           v->ctx, v->ctx_len, v->pk, v->pk_len) != 1) {
            fprintf(stderr, "shrincs_verify failed for '%s'\n", v->name);
            total_fails++;
        }
        free(vecs[i].name); free(vecs[i].msg); free(vecs[i].ctx);
        free(vecs[i].sig); free(vecs[i].pk);
    }
    free(vecs);

    if (total_fails != 0) {
        fprintf(stderr, "TESTS FAILED (%d failures)\n", total_fails);
        return 1;
    }
    printf("ALL TESTS PASSED!\n");
    return 0;
}
