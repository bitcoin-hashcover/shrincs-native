# SHRINCS x86-64 Verification Benchmarks & Optimization Log

**Target Hardware:** AMD Ryzen 9 9950X3D2 (Zen 5, 16C/32T, 192 MiB L3, SHA-NI + AVX-512F/DQ/BW/VL/VBMI2 + AVX2 + BMI2)  
**Compiler:** GCC 14.2.0 (`-O3 -Wall -Wextra -Werror -std=c11`)  
**Spec Target:** [`SHRINCS/shrincs-bip`](https://github.com/SHRINCS/shrincs-bip) (`main`, draft BIP PR #2407; official vector fingerprint `d63891b6bbc7076b8e7b2b7e8c8e6a8ed346d45f1b2f77c2d37f49a9e21c364a`)  
**Measurement:** One core pinned with `sched_setaffinity` (Core 2, CPPC preferred core), wall-clock nanoseconds via `CLOCK_MONOTONIC_RAW`. Re-measured 2026-12-12 after the review that fixed the `avx2` and `shani` portability bugs.

---

## Method and Caveats

- **Shared host.** The benchmark machine runs other workloads, and Core 2's SMT sibling is often busy. Contention slows `libsecp256k1` far more than the AVX-512 path (about 1.6x against about 1.15x), so benchmarks run at different moments give inflated ratios. Earlier versions of this file reported 18x and 2.6x over Schnorr for exactly that reason. The Schnorr comparison below was taken in one process with fine-grained interleaving, and every other figure was accepted only when a Schnorr timing taken immediately before and after showed the core was quiet.
- **Distinct signatures.** `make bench` verifies one signature back to back. With 1,024 distinct stateful and 96 distinct stateless signatures the `avx512+shani` path is up to about 10% slower. Comparisons against Schnorr and other verifiers use distinct signatures; the per-backend table uses `make bench` and says so.
- **Best-case stateful.** Stateful figures are for the first signature of a key (548 B) unless a column says otherwise.
- **Frequency.** The CPU was not at its single-core boost ceiling during these runs, so absolute times on an idle machine should be somewhat lower. Ratios are the more portable figures.
- **Not in the repo.** The Schnorr comparison harness (links `libsecp256k1`, needs about 1,100 reference-signed vectors) is not checked in, so `make bench` does not reproduce the comparison tables.

---

## Against BIP-340 Schnorr (Core 2, Quiet Sibling, Distinct Signatures)

`libsecp256k1` at commit `813a75e`, official CMake Release build (`USE_ASM_X86_64=1`, `ECMULT_WINDOW_SIZE=15`). Its own `bench schnorrsig_verify` reports 20.4-21.3 us on the quiet core.

| Verifier | Stateful first sig (548 B), p5 / median | vs Schnorr | Stateless (5,777 B), p5 / median | vs Schnorr |
|---|---:|---:|---:|---:|
| `schnorrsig_verify`, keys pre-parsed | 19,174 / 19,573 ns | 1.0x | -- | -- |
| `xonly_pubkey_parse` + `schnorrsig_verify` | 20,539 / 20,753 ns | -- | -- | -- |
| `avx512+shani` | **2,128 / 2,146 ns** | **9.1x** | **13,484 / 13,911 ns** | **1.41x** |
| `avx512+shani`, same signature repeated | 1,966 / 2,011 ns | 9.7x | -- | -- |
| `shani` | 4,725 / 4,756 ns | 4.1x | 28,679 / 29,804 ns | 0.66x |
| `avx2` | 8,767 / 8,839 ns | 2.2x | 55,580 / 57,260 ns | 0.34x |
| `scalar` | 41,316 / 41,531 ns | 0.47x | 244,374 / 257,804 ns | 0.08x |

A second quiet core (Core 13) gave 9.4x and 1.44x. With the sibling busy, the same harness measured Schnorr at 30-33 us, `avx512+shani` at 2.4-2.6 us stateful and 15.4-17.1 us stateless, i.e. 12.5-13.6x and 1.9-2.1x. Those contended ratios are an artefact of the host, not a property of the code.

---

## Per-Backend Results (`make bench`, Same Signature Repeated, Quiet Core 2)

All four backends pass **591/591** correctness checks (21 positive vectors including all 6 official BIP vectors and edge cases, plus 570 negative tamper/truncation/bounds tests). The `avx2` and `shani` backends additionally pass under `qemu-x86_64 -cpu Haswell`, `-cpu Denverton` and `-cpu EPYC-Rome`.

| Backend | `sf_uxmss_q0` (548 B) | `sf_uxmss_q10` (709 B) | `sf_bxmss_d5` (612 B) | `sf_uxmss_q100` (2,155 B) | `sf_uxmss_q255` (4,619 B) | `sl_fallback_AVG(4)` (5,777 B) |
|---|---:|---:|---:|---:|---:|---:|
| **`scalar`** (portable C11) | 41,343 ns (24.2k/s) | 42,963 ns (23.3k/s) | 41,996 ns (23.8k/s) | 57,629 ns (17.4k/s) | 82,100 ns (12.2k/s) | 269,919 ns (3.7k/s) |
| **`avx2`** (8-way x86-64 ASM) | 8,560 ns (116.8k/s) | 10,087 ns (99.1k/s) | 9,143 ns (109.4k/s) | 23,616 ns (42.3k/s) | 46,753 ns (21.4k/s) | 58,058 ns (17.2k/s) |
| **`shani`** (2-way SHA-NI ASM) | 4,675 ns (213.9k/s) | 5,081 ns (196.8k/s) | 4,827 ns (207.2k/s) | 7,524 ns (132.9k/s) | 11,848 ns (84.4k/s) | 31,024 ns (32.2k/s) |
| **`avx512+shani`** (16-way + SHA-NI ASM) | **1,956 ns** (**511.2k/s**) | **2,263 ns** (**441.9k/s**) | **2,208 ns** (**452.9k/s**) | **4,751 ns** (**210.5k/s**) | **9,143 ns** (**109.4k/s**) | **13,639 ns** (**73.3k/s**) |

---

## Other SHRINCS Implementations (Core 2, Quiet Sibling)

| Implementation | Stateful first sig (548 B) | Stateless (5,777 B) | `avx512+shani` speedup | Notes |
|---|---:|---:|---:|---|
| `jonasnick/shrincs-bench` (8-lane + Bitcoin Core SHA-NI) | 8,510 ns | 54,780 ns | **4.0x / 3.9x** | its own 64 distinct signatures per set; in-process BIP-340 read 21.3 / 20.8 us |
| `jonasnick/shrincs-bench` (1-way Bitcoin Core SHA-NI) | 11,500 ns | 69,030 ns | 5.3x / 5.0x | as above |
| `21Fruits/shrincs-c` (portable C, `-O3 -march=native`) | 40,867 ns | 268,056 ns | 19.0x / 19.3x | same signature repeated; equal to our `scalar` within noise |
| `SHRINCS/libshrincs` (`-O3 -march=native`) | 72,239 ns | N/A | -- | WOTS+C leaf only, so not a comparable full verification |
| `AppliedPQC/shrincs-rs` (Rust, portable SHA-256) | ~180,000 ns | ~1,100,000 ns | -- | their README, shared 4-vCPU Xeon; different hardware, no ratio given |

`jonasnick/shrincs-bench` is a measurement harness ("nothing here is production code") pinned to an earlier draft revision: the current reference implementation accepts its stateless vectors but rejects its stateful ones. The hashing workload is the same size, so the timing comparison is still meaningful, but it is not the same spec revision.

---

## Optimization Iteration Log (`avx512+shani`)

Historical record from the development session: same-signature medians taken at the time of each change, on the shared host and not re-measured. Use the deltas between rows, not the absolute values; the final row does not match the re-measured tables above.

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

1. **Zero-Spill 32-ZMM 16-Way SHA-256 (`src/asm/sha256_avx512.S`):** All 8 working state words (`zmm0..7`), all 16 message-schedule words (`zmm8..23`), and scratch (`zmm24..31`) reside in ZMM registers with zero stack spills. Splitting `RND512` to a **3-cycle critical path** on both `e->e` and `a->a` recurrences runs at roughly 97-101 ns per 16 hashes (about 6 ns/hash) in a standalone microbenchmark on this host.
2. **Domain-Specific SHA-256 Pruning:** Precomputes the single `pk_seed` midstate once per verification, skips rounds `0..3` across WOTS+C, WOTS-TW, FORS `F`/`H`, and all 9 XMSS Merkle levels, prunes `W[10..14]=0` in `F` and `W14=0` in `H`, and shares `.Lf16_core_regs` for FORS level 0 to stay within the 32 KiB L1i / Op Cache.
3. **Pure-ASM Zero-STLF WOTS-LPT Hybrid Scheduler:** Runs 16 chains dynamically via Longest-Processing-Time scheduling inside a single uninterrupted AVX-512 call, patching refilled chains directly into live `zmm0..5` (`vpbroadcastd {%k1}`) and `xmm15` (`vpbroadcastb {%k1}`) with zero narrow-store-to-wide-load STLF stalls, then hands off the final `<= 4` straggler chains to 2-way interleaved SHA-NI.
4. **Fused SHA-NI Pipelines (`src/asm/sha256_shani.S`):** Fuses `pk_seed || H_msg + H_grind` prologues, overlaps `sha256rnds2` round-4 precomputation with GPR message-schedule constant calculation using zero-memory `(w01, w23)` register args, and fuses `T_sf + FXMSS` and `T_sl + XMSS` directly in host-endian XMM registers with branchless `pblendvb` Merkle path hashing.
5. **Clean Zero-`vzeroupper` C Wrapper:** Compiling `src/shrincs_avx512.c` without AVX-512 flags prevents GCC from emitting spurious `ymm`/`zmm` copies, `vzeroupper` transitions, or dynamic 64-byte stack realignments around our hand-written assembly kernels.
