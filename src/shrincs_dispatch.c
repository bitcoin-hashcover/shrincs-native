#include "shrincs_verify.h"
#include "shrincs_internal.h"
#include <cpuid.h>
#include <stdint.h>

typedef struct {
    int initialized;
    int has_avx2;
    int has_shani;
    int has_avx512;
    shrincs_backend_t best;
    shrincs_verify_fn best_fn;
} cpu_caps_t;

static cpu_caps_t g_caps = {0};

static uint64_t read_xcr0(void) {
    uint32_t eax, edx;
    __asm__ volatile("xgetbv" : "=a"(eax), "=d"(edx) : "c"(0));
    return ((uint64_t)edx << 32) | eax;
}

static void detect_cpu_caps(void) {
    if (g_caps.initialized) return;

    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    unsigned int max_leaf = __get_cpuid_max(0, NULL);

    int os_avx = 0;
    int os_avx512 = 0;
    int popcnt = 0;
    if (max_leaf >= 1) {
        __cpuid(1, eax, ebx, ecx, edx);
        popcnt = (ecx >> 23) & 1;
        int osxsave = (ecx >> 27) & 1;
        if (osxsave) {
            uint64_t xcr0 = read_xcr0();
            os_avx = ((xcr0 & 0x6ULL) == 0x6ULL);
            os_avx512 = ((xcr0 & 0xe6ULL) == 0xe6ULL);
        }
    }

    if (max_leaf >= 7) {
        __cpuid_count(7, 0, eax, ebx, ecx, edx);
        int bmi1     = (ebx >> 3) & 1;
        int avx2     = (ebx >> 5) & 1;
        int bmi2     = (ebx >> 8) & 1;
        int shani    = (ebx >> 29) & 1;
        int avx512f     = (ebx >> 16) & 1;
        int avx512dq    = (ebx >> 17) & 1;
        int avx512bw    = (ebx >> 30) & 1;
        int avx512vl    = (ebx >> 31) & 1;
        int avx512vbmi2 = (ecx >> 6)  & 1;

        /* The avx2 and avx512 objects are built with -mbmi -mbmi2 (and -mpopcnt), and
         * sha256_avx512.S uses blsr, shlx and tzcnt, so both need BMI1/BMI2 as well. */
        g_caps.has_avx2   = os_avx && avx2 && bmi1 && bmi2;
        g_caps.has_shani  = shani;
        g_caps.has_avx512 = os_avx512 && avx512f && avx512dq && avx512bw && avx512vl && avx512vbmi2
                            && bmi1 && bmi2 && popcnt;
    }

    if (g_caps.has_avx512 && g_caps.has_shani) {
        g_caps.best = SHRINCS_BACKEND_AVX512_SHANI;
        g_caps.best_fn = shrincs_verify_avx512_shani;
    } else if (g_caps.has_shani) {
        g_caps.best = SHRINCS_BACKEND_SHANI;
        g_caps.best_fn = shrincs_verify_shani;
    } else if (g_caps.has_avx2) {
        g_caps.best = SHRINCS_BACKEND_AVX2;
        g_caps.best_fn = shrincs_verify_avx2;
    } else {
        g_caps.best = SHRINCS_BACKEND_SCALAR;
        g_caps.best_fn = shrincs_verify_scalar;
    }
    g_caps.initialized = 1;
}

int shrincs_backend_supported(shrincs_backend_t backend) {
    detect_cpu_caps();
    switch (backend) {
        case SHRINCS_BACKEND_AUTO:         return 1;
        case SHRINCS_BACKEND_SCALAR:       return 1;
        case SHRINCS_BACKEND_AVX2:         return g_caps.has_avx2;
        case SHRINCS_BACKEND_SHANI:        return g_caps.has_shani;
        case SHRINCS_BACKEND_AVX512_SHANI: return g_caps.has_avx512 && g_caps.has_shani;
        default:                           return 0;
    }
}

shrincs_backend_t shrincs_active_backend(void) {
    detect_cpu_caps();
    return g_caps.best;
}

const char *shrincs_backend_name(shrincs_backend_t backend) {
    switch (backend) {
        case SHRINCS_BACKEND_AUTO:         return "auto";
        case SHRINCS_BACKEND_SCALAR:       return "scalar";
        case SHRINCS_BACKEND_AVX2:         return "avx2";
        case SHRINCS_BACKEND_SHANI:        return "shani";
        case SHRINCS_BACKEND_AVX512_SHANI: return "avx512+shani";
        default:                           return "unknown";
    }
}

int shrincs_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *pubkey, size_t pubkey_len
) {
    detect_cpu_caps();
    return g_caps.best_fn(message, message_len, signature, signature_len, ctx, ctx_len, pubkey, pubkey_len);
}

int shrincs_verify_with_backend(
    shrincs_backend_t backend,
    const uint8_t *message, size_t message_len,
    const uint8_t *signature, size_t signature_len,
    const uint8_t *ctx, size_t ctx_len,
    const uint8_t *pubkey, size_t pubkey_len
) {
    detect_cpu_caps();
    if (backend == SHRINCS_BACKEND_AUTO) {
        return g_caps.best_fn(message, message_len, signature, signature_len, ctx, ctx_len, pubkey, pubkey_len);
    }
    if (!shrincs_backend_supported(backend)) {
        return -1;
    }
    switch (backend) {
        case SHRINCS_BACKEND_SCALAR:
            return shrincs_verify_scalar(message, message_len, signature, signature_len, ctx, ctx_len, pubkey, pubkey_len);
        case SHRINCS_BACKEND_AVX2:
            return shrincs_verify_avx2(message, message_len, signature, signature_len, ctx, ctx_len, pubkey, pubkey_len);
        case SHRINCS_BACKEND_SHANI:
            return shrincs_verify_shani(message, message_len, signature, signature_len, ctx, ctx_len, pubkey, pubkey_len);
        case SHRINCS_BACKEND_AVX512_SHANI:
            return shrincs_verify_avx512_shani(message, message_len, signature, signature_len, ctx, ctx_len, pubkey, pubkey_len);
        default:
            return -1;
    }
}
