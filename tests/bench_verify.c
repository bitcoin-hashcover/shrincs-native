#define _GNU_SOURCE
#include "shrincs_verify.h"
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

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
} bench_vec_t;

#ifdef __x86_64__
enum { HAS_TSC = 1 };
static inline uint64_t rdtscp_begin(void) {
    uint32_t lo, hi;
    __asm__ volatile(
        "lfence\n\t"
        "rdtsc\n\t"
        : "=a"(lo), "=d"(hi)
        :
        : "memory"
    );
    return ((uint64_t)hi << 32) | lo;
}

static inline uint64_t rdtscp_end(void) {
    uint32_t lo, hi, aux;
    __asm__ volatile(
        "rdtscp\n\t"
        "lfence\n\t"
        : "=a"(lo), "=d"(hi), "=c"(aux)
        :
        : "memory"
    );
    return ((uint64_t)hi << 32) | lo;
}
#else
enum { HAS_TSC = 0 };
static inline uint64_t rdtscp_begin(void) { return 0; }
static inline uint64_t rdtscp_end(void) { return 0; }
#endif

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static int load_vectors(const char *path, bench_vec_t **out_vecs, uint32_t *out_count) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); return 0; }
    uint32_t hdr[2];
    if (fread(hdr, sizeof(uint32_t), 2, f) != 2 || hdr[0] != 0x53485256u) {
        fclose(f); return 0;
    }
    uint32_t n = hdr[1];
    bench_vec_t *vecs = calloc(n, sizeof(bench_vec_t));
    for (uint32_t i = 0; i < n; ++i) {
        uint32_t meta[6];
        if (fread(meta, sizeof(uint32_t), 6, f) != 6) { fclose(f); return 0; }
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

static int pin_core(int core) {
#ifdef __linux__
    if (core < 0 || core >= CPU_SETSIZE) return 0;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(core, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0;
#else
    (void)core;
    return 0;
#endif
}

static shrincs_backend_t parse_backend(const char *s) {
    if (strcmp(s, "avx512") == 0) return SHRINCS_BACKEND_AVX512_SHANI;
    for (int i = 0; i < SHRINCS_BACKEND_COUNT; ++i) {
        if (strcmp(s, shrincs_backend_name((shrincs_backend_t)i)) == 0) return (shrincs_backend_t)i;
    }
    return SHRINCS_BACKEND_COUNT;
}

int main(int argc, char **argv) {
    const char *vec_path = "tests/vectors.bin";
    shrincs_backend_t backend = SHRINCS_BACKEND_AUTO;
    int core = 2;
    int samples = 200;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
            backend = parse_backend(argv[++i]);
            if (!shrincs_backend_supported(backend)) {
                fprintf(stderr, "Unknown or unsupported backend '%s'\n", argv[i]);
                return 1;
            }
        } else if (strcmp(argv[i], "--core") == 0 && i + 1 < argc) {
            core = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--samples") == 0 && i + 1 < argc) {
            samples = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--vectors") == 0 && i + 1 < argc) {
            vec_path = argv[++i];
        } else {
            fprintf(stderr, "Unknown option or missing value for '%s'\n", argv[i]);
            return 1;
        }
    }

    if (samples <= 0) {
        fprintf(stderr, "Samples must be positive\n");
        return 1;
    }
    int pinned = pin_core(core);

    bench_vec_t *vecs = NULL;
    uint32_t count = 0;
    if (!load_vectors(vec_path, &vecs, &count) || count == 0) return 1;

    /* Warm up CPU boost & I-cache using real verification for ~160ms */
    {
        uint64_t t_end = now_ns() + 160000000ULL;
        volatile int w = 0;
        while (now_ns() < t_end) {
            for (int k = 0; k < 64; ++k) {
                w ^= shrincs_verify_with_backend(backend, vecs[0].msg, vecs[0].msg_len,
                                                 vecs[0].sig, vecs[0].sig_len,
                                                 vecs[0].ctx, vecs[0].ctx_len,
                                                 vecs[0].pk, vecs[0].pk_len);
            }
        }
        (void)w;
    }

    shrincs_backend_t eff = (backend == SHRINCS_BACKEND_AUTO) ? shrincs_active_backend() : backend;
    printf("SHRINCS Single-Signature Verification Benchmark\n");
    printf("Backend: %s | Samples: %d | ", shrincs_backend_name(eff), samples);
    if (pinned) printf("Pinned Core: %d\n", core);
    else printf("Unpinned\n");
    printf("---------------------------------------------------------------------------------------------\n");
    printf("%-24s %6s | %10s %10s %10s |", "Vector", "SigB", "Med (ns)", "p10 (ns)", "p90 (ns)");
    if (HAS_TSC) printf(" %10s %10s |", "Med (tsc)", "p10 (tsc)");
    printf(" %8s\n", "verify/s");
    printf("---------------------------------------------------------------------------------------------\n");

    uint64_t *ns_arr = malloc((size_t)samples * sizeof(uint64_t));
    uint64_t *cy_arr = HAS_TSC ? malloc((size_t)samples * sizeof(uint64_t)) : NULL;

    if (!ns_arr || (HAS_TSC && !cy_arr)) return 1;
    double sl_med_cy_sum = 0.0;
    double sl_med_ns_sum = 0.0;
    int sl_count = 0;

    for (uint32_t i = 0; i < count; ++i) {
        const bench_vec_t *v = &vecs[i];
        if (!v->is_bench) continue;

        /* Warmup & determine batch inner-loop count so each sample >= ~100us */
        volatile int sink = 0;
        uint64_t w0 = now_ns();
        int ok = shrincs_verify_with_backend(backend, v->msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk, v->pk_len);
        uint64_t w1 = now_ns();
        if (ok != 1) {
            fprintf(stderr, "Benchmark vector '%s' FAILED verification!\n", v->name);
            return 1;
        }
        sink ^= ok;

        uint64_t est = (w1 > w0) ? (w1 - w0) : 1000;
        int inner = (int)(150000ULL / est);
        if (inner < 1) inner = 1;
        if (inner > 256) inner = 256;

        /* Warm up CPU boost & caches */
        for (int w = 0; w < 50; ++w) {
            sink ^= shrincs_verify_with_backend(backend, v->msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk, v->pk_len);
        }

        for (int s = 0; s < samples; ++s) {
            uint64_t t0 = now_ns();
            uint64_t c0 = rdtscp_begin();
            int acc = 0;
            for (int r = 0; r < inner; ++r) {
                acc += shrincs_verify_with_backend(backend, v->msg, v->msg_len, v->sig, v->sig_len, v->ctx, v->ctx_len, v->pk, v->pk_len);
            }
            uint64_t c1 = rdtscp_end();
            uint64_t t1 = now_ns();
            if (acc != inner) {
                fprintf(stderr, "Verification failed during benchmark!\n");
                return 1;
            }
            sink ^= acc;
            ns_arr[s] = (t1 - t0) / (uint64_t)inner;
            if (HAS_TSC) cy_arr[s] = (c1 - c0) / (uint64_t)inner;
        }

        qsort(ns_arr, (size_t)samples, sizeof(uint64_t), cmp_u64);
        if (HAS_TSC) qsort(cy_arr, (size_t)samples, sizeof(uint64_t), cmp_u64);

        uint64_t ns_med = ns_arr[samples / 2];
        uint64_t ns_p10 = ns_arr[samples / 10];
        uint64_t ns_p90 = ns_arr[(samples * 9) / 10];
        double vps = (ns_med > 0) ? (1e9 / (double)ns_med) : 0.0;

        printf("%-24s %6u | %10lu %10lu %10lu |", v->name, v->sig_len,
               (unsigned long)ns_med, (unsigned long)ns_p10, (unsigned long)ns_p90);
        if (HAS_TSC) printf(" %10lu %10lu |", (unsigned long)cy_arr[samples / 2], (unsigned long)cy_arr[samples / 10]);
        printf(" %8.0f\n", vps);

        if (strncmp(v->name, "sl_fallback_", 12) == 0) {
            sl_med_ns_sum += (double)ns_med;
            if (HAS_TSC) sl_med_cy_sum += (double)cy_arr[samples / 2];
            sl_count++;
        }
        (void)sink;
    }

    if (sl_count > 0) {
        double avg_ns = sl_med_ns_sum / sl_count;
        double avg_cy = sl_med_cy_sum / sl_count;
        printf("---------------------------------------------------------------------------------------------\n");
        printf("%-24s %6u | %10.0f %10s %10s |", "sl_fallback_AVG(4)", 5777u, avg_ns, "-", "-");
        if (HAS_TSC) printf(" %10.0f %10s |", avg_cy, "-");
        printf(" %8.0f\n", 1e9 / avg_ns);
    }

    free(ns_arr);
    free(cy_arr);
    for (uint32_t i = 0; i < count; ++i) {
        free(vecs[i].name); free(vecs[i].msg); free(vecs[i].ctx);
        free(vecs[i].sig); free(vecs[i].pk);
    }
    free(vecs);
    return 0;
}
