# shrincs-x86

High-speed native x86-64 signature verifier for [SHRINCS](https://github.com/SHRINCS/shrincs-bip) (draft BIP PR #2407) with a zero-dependency C11 interface and runtime CPUID dispatch.

Verifies a single stateful SHRINCS signature (548 B) in **1.86 us** (**538k sig/s**) and a stateless fallback signature (5,777 B) in **12.87 us** (**77.7k sig/s**) on a single Zen 5 core -- **18x** and **2.6x** faster in raw signatures/sec than `libsecp256k1` BIP-340 Schnorr on the same core, and **>5x faster** than the fastest prior SHRINCS verifier (`jonasnick/shrincs-bench`).

> Experimental research code targeting the `SHRINCS/shrincs-bip` draft specification. Unaudited; do not use in production.

## Benchmarks

Single physical core pinned (`sched_setaffinity`, Core 2, AMD Ryzen 9 9950X3D2, GCC 14.2.0, 200 samples, median wall-clock ns via `CLOCK_MONOTONIC_RAW`).

### Backends (Runtime CPUID Dispatch)

| Backend | `sf_uxmss_q0` (548 B) | `sf_bxmss_d5` (612 B) | `sf_uxmss_q100` (2,155 B) | `sf_uxmss_q255` (4,619 B) | `sl_fallback` (5,777 B) |
|---|---:|---:|---:|---:|---:|
| `scalar` (portable C11) | 39,100 ns (25.6k/s) | 39,723 ns (25.2k/s) | 54,260 ns (18.4k/s) | 77,469 ns (12.9k/s) | 255,497 ns (3.9k/s) |
| `avx2` (8-way ASM) | 8,109 ns (123.3k/s) | 8,655 ns (115.5k/s) | 22,318 ns (44.8k/s) | 44,199 ns (22.6k/s) | 54,842 ns (18.2k/s) |
| `shani` (2-way SHA-NI ASM) | 4,419 ns (226.3k/s) | 4,562 ns (219.2k/s) | 7,106 ns (140.7k/s) | 11,189 ns (89.4k/s) | 29,351 ns (34.1k/s) |
| `avx512+shani` (16-way + SHA-NI ASM) | **1,856 ns (538.8k/s)** | **2,091 ns (478.2k/s)** | **4,502 ns (222.1k/s)** | **8,661 ns (115.5k/s)** | **12,866 ns (77.7k/s)** |

### Comparison Against Other Implementations

Raw per-signature verification time (not per-byte). Every row marked `Core 2` was compiled from source and benchmarked live on the same Ryzen 9 9950X3D2 Core 2.

| Implementation | Backend / Scope | Stateful `q=0` (548 B) | Stateless (5,777 B) | Raw sig/s (1 core) | Notes |
|---|---|---:|---:|---:|---|
| **`shrincs-x86` (`avx512+shani`)** | 16-way AVX-512 + SHA-NI ASM | **1.86 us** | **12.87 us** | **538.8k / 77.7k** | Core 2 |
| **`shrincs-x86` (`shani`)** | 2-way interleaved SHA-NI ASM | **4.42 us** | **29.35 us** | **226.3k / 34.1k** | Core 2 (no AVX-512) |
| **`shrincs-x86` (`avx2`)** | 8-way AVX2 ASM | **8.11 us** | **54.84 us** | **123.3k / 18.2k** | Core 2 (no SHA-NI) |
| **[`jonasnick/shrincs-bench`](https://github.com/jonasnick/shrincs-bench)** | 8-lane C++ SIMD + Bitcoin Core SHA-NI | 9.75 us | 66.04 us | 102.6k / 15.1k | Core 2 (`g++ -O2 -march=native`) |
| **[`jonasnick/shrincs-bench`](https://github.com/jonasnick/shrincs-bench)** | 1-way Bitcoin Core SHA-NI | 13.27 us | 82.95 us | 75.4k / 12.1k | Core 2 (`g++ -O2 -march=native`) |
| **[`bitcoin-core/secp256k1`](https://github.com/bitcoin-core/secp256k1)** | BIP-340 `schnorrsig_verify` (64 B) | 33.8-34.4 us | -- | 29.1k-29.6k | Core 2 (`USE_ASM_X86_64=1`, `INT128`) |
| **[`21Fruits/shrincs-c`](https://github.com/21Fruits/shrincs-c)** | Portable C (`-O3 -march=native`) | 53.01 us | 329.01 us | 18.9k / 3.0k | Core 2 |
| **[`SHRINCS/libshrincs`](https://github.com/SHRINCS/libshrincs)** | Rocq/VST verified C (WOTS+C leaf only) | 105.81 us | N/A | 9.5k | Core 2 (`-O3 -march=native`) |
| **[`AppliedPQC/shrincs-rs`](https://github.com/AppliedPQC/shrincs-rs)** | Rust (portable SHA-256) | ~163-180 us | ~1,100-1,164 us | ~5.6k / ~0.9k | Published repo README |

Speedup of `shrincs-x86` (`avx512+shani`) vs. the fastest prior verifier ([`jonasnick/shrincs-bench`](https://github.com/jonasnick/shrincs-bench) 8-lane SIMD + SHA-NI): **5.2x faster** stateful, **5.1x faster** stateless.

See [BENCHMARKS.md](BENCHMARKS.md) for the full 12-iteration optimization log.

## Architecture

- **Zero-spill 32-ZMM 16-way SHA-256 (`src/asm/sha256_avx512.S`):** All 8 state words and 16 message-schedule words stay register-resident with a 3-cycle critical-path round macro (`RND512`), hitting ~90.3 ns per 16 hashes (5.65 ns/hash, ~95% of Zen 5's 4-wide 512-bit ALU limit).
- **Pure-ASM zero-STLF WOTS-LPT scheduler:** Schedules 32 (WOTS+C) or 35 (WOTS-TW) chains dynamically across 16 AVX-512 lanes using Longest-Processing-Time ordering, patching refilled lanes directly into live `zmm0..5` and `xmm15` via masked broadcasts (`{%k1}`) to avoid store-to-load forwarding stalls, then handing off the final `<= 4` straggler chains to 2-way interleaved SHA-NI.
- **Zero-gather 10-way FORS verifier:** Evaluates all 14 FORS tree levels in a single assembly call using in-lane 4x4 transposes and opmask (`%k1`) left/right swaps.
- **Fused SHA-NI pipelines (`src/asm/sha256_shani.S`):** Overlaps `pk_seed` midstate with `H_msg` block 0, skips rounds `0..3` on all fixed-address hashes, overlaps `sha256rnds2` round-4 precomputation with GPR schedule-constant calculation via register args, and fuses `T_sf + FXMSS` and `T_sl + XMSS` with branchless `pblendvb` Merkle traversal.
- **Runtime CPUID dispatch (`src/shrincs_dispatch.c`):** Automatically selects `avx512+shani` (AVX-512F/DQ/BW/VL/VBMI2 + SHA-NI), `shani`, `avx2`, or portable `scalar`.

## Build, Test & Benchmark

```sh
make all
make test    # 591/591 checks across scalar, avx2, shani, avx512+shani, and auto
make bench   # pinned-core latency & throughput benchmark
```

Select a specific backend or core:

```sh
./build/bench_verify --backend avx512 --core 2 --samples 200
./build/bench_verify --backend shani  --core 2 --samples 200
```

Test vectors (`tests/vectors.bin`) cover all 6 official `SHRINCS/shrincs-bip` vectors (fingerprint `d63891b6...`), edge cases (empty message, 255 B context, 4 KiB message, balanced trees, depth 255), and 570 negative tamper, truncation, oversize, and bounds tests.

## C API

```c
#include "shrincs_verify.h"

int ok = shrincs_verify(
    msg, msg_len,
    sig, sig_len,
    ctx, ctx_len,
    pubkey, SHRINCS_PUBKEY_SIZE /* 48 bytes */
);
```

Link against `build/libshrincs_verify.a`. Explicit backend selection and introspection are available via `shrincs_verify_with_backend()`, `shrincs_active_backend()`, `shrincs_backend_supported()`, and `shrincs_backend_name()` in `include/shrincs_verify.h`.
