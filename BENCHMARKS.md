# SHRINCS x86-64 Verification Benchmarks & Optimization Log

**Target Hardware:** AMD Ryzen 9 9950X3D2 (Zen 5, 16C/32T, 192 MiB L3, SHA-NI + AVX-512F/DQ/BW/VL/VBMI2 + AVX2 + BMI2)  
**Compiler:** GCC 14.2.0 (`-O3 -Wall -Wextra -Werror -std=c11`)  
**Spec Target:** [`SHRINCS/shrincs-bip`](https://github.com/SHRINCS/shrincs-bip) (`main`, draft BIP PR #2407; official vector fingerprint `d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a`)  
**Measurement:** Single physical core pinned (`sched_setaffinity`, Core 2, CPPC preferred core `pref=236`), 160 ms real-verify boost warmup, 200 samples, median wall-clock nanoseconds (`CLOCK_MONOTONIC_RAW`) & `rdtscp`.

---

## Final Multi-Backend Results (Pinned Core 2, Single-Signature Verification)

All 4 runtime-CPUID-dispatched backends pass **591/591** correctness checks (21 positive vectors including all 6 official BIP vectors + edge cases, plus 570 negative tamper/truncation/bounds tests).

| Backend | `sf_uxmss_q0` (548 B) | `sf_uxmss_q10` (709 B) | `sf_bxmss_d5` (612 B) | `sf_uxmss_q100` (2,155 B) | `sf_uxmss_q255` (4,619 B) | `sl_fallback_AVG(4)` (5,777 B) |
|---|---:|---:|---:|---:|---:|---:|
| **`scalar`** (portable C11) | 39,100 ns (25.6k/s) | 40,623 ns (24.6k/s) | 39,723 ns (25.2k/s) | 54,260 ns (18.4k/s) | 77,469 ns (12.9k/s) | 255,497 ns (3.9k/s) |
| **`avx2`** (8-way x86-64 ASM) | 8,109 ns (123.3k/s) | 9,538 ns (104.8k/s) | 8,655 ns (115.5k/s) | 22,318 ns (44.8k/s) | 44,199 ns (22.6k/s) | 54,842 ns (18.2k/s) |
| **`shani`** (2-way SHA-NI ASM) | 4,419 ns (226.3k/s) | 4,800 ns (208.3k/s) | 4,562 ns (219.2k/s) | 7,106 ns (140.7k/s) | 11,189 ns (89.4k/s) | 29,351 ns (34.1k/s) |
| **`avx512+shani`** (16-way + SHA-NI ASM) | **1,856 ns** (**538.8k/s**) | **2,144 ns** (**466.4k/s**) | **2,091 ns** (**478.2k/s**) | **4,502 ns** (**222.1k/s**) | **8,661 ns** (**115.5k/s**) | **12,866 ns** (**77.7k/s**) |

*(Peak single-run medians on Core 2 reached `1,841 ns` / `543.2k verify/s` on `sf_uxmss_q0_548B` and `12,848 ns` / `77.8k verify/s` on `sl_fallback_AVG(4)`.)*

---

## Comparison Against Published & Live-Measured Baselines

| Implementation | Stateful `q=0` (548 B) | Stateless Fallback (5,777 B) | Speedup (Stateful / Stateless) |
|---|---:|---:|---:|
| `AppliedPQC/shrincs-rs` (Rust, portable SHA-256, published) | ~163,000–180,000 ns | ~1,100,000–1,164,000 ns | **~88–97× / ~85–90×** |
| `SHRINCS/libshrincs` (WOTS+C leaf only, live Core 2 `-O3 -march=native`) | 105,807 ns | N/A | **57.0×** |
| `21Fruits/shrincs-c` (portable C, live Core 2 `-O3 -march=native`) | 53,012 ns | 329,011 ns | **28.6× / 25.6×** |
| `shrincs-x86` (`scalar`, portable C11 `-O3`, live Core 2) | 39,100 ns | 255,497 ns | **21.1× / 19.9×** |
| `bitcoin-core/secp256k1` BIP-340 Schnorr (live Core 2, `USE_ASM_X86_64=1`) | 33,800–34,400 ns | — | **18.2–18.5× / 2.6–2.7×** |
| `jonasnick/shrincs-bench` (1-way Bitcoin Core SHA-NI, live Core 2) | 13,270 ns | 82,950 ns | **7.2× / 6.4×** |
| `jonasnick/shrincs-bench` (8-lane SIMD + Bitcoin Core SHA-NI, live Core 2) | 9,750 ns | 66,040 ns | **5.3× / 5.1×** |
| **This repo (`avx512+shani`, live Core 2)** | **1,856 ns (1.86 µs)** | **12,866 ns (12.87 µs)** | **~93–95% of Zen 5 silicon floor** |

---

## Optimization Iteration Log (`avx512+shani`)

| Iter | Key Change | `sf_uxmss_q0` | `sf_bxmss_d5` | `sf_uxmss_q100` | `sf_uxmss_q255` | `sl_fallback_AVG(4)` | Tests |
|---|---|---:|---:|---:|---:|---:|---|
| 0a | Portable Scalar C11 (`scalar`) | 39,280 ns | 39,910 ns | 54,514 ns | 77,950 ns | 257,359 ns | 591/591 |
| 0b | 8-way AVX2 ASM (`avx2`) | 8,246 ns | 8,815 ns | 23,138 ns | 45,950 ns | 55,554 ns | 591/591 |
| 0c | 2-way Interleaved SHA-NI ASM (`shani` v1) | 5,719 ns | 5,936 ns | 9,850 ns | 15,964 ns | 32,192 ns | 591/591 |
| 0d | 16-way AVX-512 + SHA-NI v1 | 2,402 ns | 2,667 ns | 5,437 ns | 10,214 ns | 16,776 ns | 591/591 |
| 1 | 3-cycle critical-path `RND512` (1.68× kernel speedup) + `-mtune=znver5` | 2,001 ns | 2,270 ns | 5,036 ns | 9,806 ns | 14,171 ns | 591/591 |
| 2 | *(Reverted)* 7-add / 4-cycle `RND512` & 32-way L1d-spilled AVX-512 | *(regressed)* | — | — | — | — | reverted |
| 3 | Pure-ASM branchless `pblendvb` FXMSS/XMSS + 2-way `pk_seed\|\|H_msg` + ASM FORS | 1,986 ns | 2,249 ns | 4,615 ns | 8,736 ns | 13,864 ns | 591/591 |
| 4 | Zero-gather/zero-scatter 10-way FORS + BMI1 LPT bucket sort | 1,980 ns | 2,241 ns | 4,619 ns | 8,785 ns | 13,717 ns | 591/591 |
| 5B | Pure-ASM WOTS-LPT scheduler + compact 2×16 L1i loop + `sha256_pack_r4_shani` | 1,960 ns | 2,209 ns | 4,596 ns | 8,760 ns | 13,311 ns | 591/591 |
| 5C | *(Reverted)* Full rounds 32..63 unroll (L1i / Op-Cache overflow) | *(regressed)* | — | — | — | — | reverted |
| 6 | Fused `sha256_sf_prologue_shani` & `sha256_sl_prologue_shani` + `_mm_sad_epu8` nibble sum | 1,957 ns | 2,174 ns | 4,587 ns | 8,738 ns | 13,378 ns | 591/591 |
| 7 | Zero-STLF live `zmm0..5` masked `vpbroadcastd {%k1}` WOTS refills + early `w5hi` | 1,882 ns | 2,112 ns | 4,524 ns | 8,682 ns | 13,115 ns | 591/591 |
| 9 | Zero-STLF `lane_rem` in `xmm15 {%k1}` + 4×4 in-lane init transpose + pre-converted `mid_shani` | 1,872 ns | 2,101 ns | 4,521 ns | 8,674 ns | 13,025 ns | 591/591 |
| 10 | Zero-cross-lane-permute 4×4 FORS transpose + `bswap64` FORS index unpack | 1,866 ns | 2,103 ns | 4,511 ns | 8,673 ns | 13,008 ns | 591/591 |
| 11 | SHA-NI `precomp_r4_both` + fused `T_sf+FXMSS` & `T_sl+XMSS` + zero-`vzeroupper` C wrapper | 1,858 ns | 2,091 ns | 4,502 ns | 8,664 ns | 12,884 ns | 591/591 |
| **12** | **Register-arg `(w01, w23)` zero-STLF `precomp_r4_both` + SSE `bucket_mask` zeroing** | **1,856 ns** | **2,091 ns** | **4,502 ns** | **8,661 ns** | **12,866 ns** | **591/591** |

---

## Key Architectural & Microarchitectural Wins

1. **Zero-Spill 32-ZMM 16-Way SHA-256 (`src/asm/sha256_avx512.S`):** All 8 working state words (`zmm0..7`), all 16 message-schedule words (`zmm8..23`), and scratch (`zmm24..31`) reside in ZMM registers with zero stack spills. Splitting `RND512` to a **3-cycle critical path** on both `e->e` and `a->a` recurrences achieves **`~90.3 ns` per 16 hashes (`5.65 ns/hash`)**, ~95% of Zen 5's 4-wide 512-bit ALU limit.
2. **Domain-Specific SHA-256 Pruning:** Precomputes the single `pk_seed` midstate once per verification, skips rounds `0..3` across WOTS+C, WOTS-TW, FORS `F`/`H`, and all 9 XMSS Merkle levels, prunes `W[10..14]=0` in `F` and `W14=0` in `H`, and shares `.Lf16_core_regs` for FORS level 0 to stay within the 32 KiB L1i / Op Cache.
3. **Pure-ASM Zero-STLF WOTS-LPT Hybrid Scheduler:** Runs 16 chains dynamically via Longest-Processing-Time scheduling inside a single uninterrupted AVX-512 call, patching refilled chains directly into live `zmm0..5` (`vpbroadcastd {%k1}`) and `xmm15` (`vpbroadcastb {%k1}`) with zero narrow-store-to-wide-load STLF stalls, then hands off the final `<= 4` straggler chains to 2-way interleaved SHA-NI.
4. **Fused SHA-NI Pipelines (`src/asm/sha256_shani.S`):** Fuses `pk_seed || H_msg + H_grind` prologues, overlaps `sha256rnds2` round-4 precomputation with GPR message-schedule constant calculation using zero-memory `(w01, w23)` register args, and fuses `T_sf + FXMSS` and `T_sl + XMSS` directly in host-endian XMM registers with branchless `pblendvb` Merkle path hashing.
5. **Clean Zero-`vzeroupper` C Wrapper:** Compiling `src/shrincs_avx512.c` without AVX-512 flags prevents GCC from emitting spurious `ymm`/`zmm` copies, `vzeroupper` transitions, or dynamic 64-byte stack realignments around our hand-written assembly kernels.
