# shrincs-x86

High-speed native x86-64 signature verifier for [SHRINCS](https://github.com/SHRINCS/shrincs-bip) (draft BIP PR #2407) with a zero-dependency C11 interface and runtime CPUID dispatch.

Verifies a first stateful SHRINCS signature (548 B) in about **2.1 us** (**~465k sig/s**) and a stateless fallback signature (5,777 B) in about **13.9 us** (**~72k sig/s**) on a single Zen 5 core with AVX-512 and SHA-NI. Measured side by side on the same core, that is about **9x** and **1.4x** the raw signatures/sec of `libsecp256k1` BIP-340 Schnorr verification, and about **4x** faster than `jonasnick/shrincs-bench`, the fastest other SHRINCS verifier we found.

The advantage over Schnorr depends on the backend and the signature type; without AVX-512, stateless verification is slower than Schnorr. See the tables below.

> Experimental research code targeting the `SHRINCS/shrincs-bip` draft specification. Unaudited; do not use in production.

## Benchmarks

AMD Ryzen 9 9950X3D2, GCC 14.2.0, one pinned core, wall-clock ns via `CLOCK_MONOTONIC_RAW`. All figures were taken while the core's SMT sibling was idle; see [BENCHMARKS.md](BENCHMARKS.md) for method, caveats, and what happens under contention.

### Against BIP-340 Schnorr

One process, 1,024 distinct first-leaf stateful signatures, 96 distinct stateless signatures and 1,024 distinct Schnorr signatures, interleaved in sub-millisecond chunks so every row sees the same conditions. Median ns per verification; ratio is Schnorr time divided by SHRINCS time (above 1 means SHRINCS is faster).

| Verifier | Stateful, first signature (548 B) | vs Schnorr | Stateless (5,777 B) | vs Schnorr |
|---|---:|---:|---:|---:|
| `libsecp256k1` `schnorrsig_verify` (64 B) | 19,573 ns | 1.0x | -- | -- |
| `shrincs-x86` `avx512+shani` | **2,146 ns** | **9.1x** | **13,911 ns** | **1.41x** |
| `shrincs-x86` `shani` | 4,756 ns | 4.1x | 29,804 ns | 0.66x |
| `shrincs-x86` `avx2` | 8,839 ns | 2.2x | 57,260 ns | 0.34x |
| `shrincs-x86` `scalar` | 41,531 ns | 0.47x | 257,804 ns | 0.08x |

Things to keep in mind when reading this:

- These are raw verifications per second, not per byte. A SHRINCS signature is 8.6x to 90x larger than a Schnorr signature.
- The stateful figure is for the first signature of a key. Size and cost grow with the signature counter: the 256th signature is 4,619 B and takes about 9.1 us on `avx512+shani`.
- Schnorr is timed without x-only public key parsing; including it adds about 1.2 us and moves the ratios to 9.7x and 1.49x.
- No Schnorr batch verification is considered (`libsecp256k1` does not ship one).

### Backends (same signature repeated)

Output of `make bench`: each vector is verified back to back, which is up to about 10% faster than the distinct-signature figures above because branch history and caches are fully warm. Median ns (verifications/s).

| Backend | `sf_uxmss_q0` (548 B) | `sf_bxmss_d5` (612 B) | `sf_uxmss_q100` (2,155 B) | `sf_uxmss_q255` (4,619 B) | `sl_fallback` (5,777 B) |
|---|---:|---:|---:|---:|---:|
| `scalar` (portable C11) | 41,343 ns (24.2k/s) | 41,996 ns (23.8k/s) | 57,629 ns (17.4k/s) | 82,100 ns (12.2k/s) | 269,919 ns (3.7k/s) |
| `avx2` (8-way ASM) | 8,560 ns (116.8k/s) | 9,143 ns (109.4k/s) | 23,616 ns (42.3k/s) | 46,753 ns (21.4k/s) | 58,058 ns (17.2k/s) |
| `shani` (2-way SHA-NI ASM) | 4,675 ns (213.9k/s) | 4,827 ns (207.2k/s) | 7,524 ns (132.9k/s) | 11,848 ns (84.4k/s) | 31,024 ns (32.2k/s) |
| `avx512+shani` (16-way + SHA-NI ASM) | **1,956 ns (511.2k/s)** | **2,208 ns (452.9k/s)** | **4,751 ns (210.5k/s)** | **9,143 ns (109.4k/s)** | **13,639 ns (73.3k/s)** |

### Other SHRINCS implementations

Each compiled from source and run on the same core while it was quiet. Rows are not strictly like for like: implementations track different revisions of the draft, and `jonasnick/shrincs-bench` describes itself as a measurement harness rather than a production verifier.

| Implementation | Backend / scope | Stateful, first signature | Stateless | Notes |
|---|---|---:|---:|---|
| **`shrincs-x86` (`avx512+shani`)** | 16-way AVX-512 + SHA-NI ASM | **2.15 us** | **13.91 us** | distinct signatures |
| [`jonasnick/shrincs-bench`](https://github.com/jonasnick/shrincs-bench) | 8-lane C++ + Bitcoin Core SHA-NI | 8.51 us | 54.78 us | 64 distinct signatures, `g++ -O2 -march=native`, older draft revision |
| [`jonasnick/shrincs-bench`](https://github.com/jonasnick/shrincs-bench) | 1-way Bitcoin Core SHA-NI | 11.50 us | 69.03 us | as above |
| [`21Fruits/shrincs-c`](https://github.com/21Fruits/shrincs-c) | Portable C (`-O3 -march=native`) | 40.87 us | 268.06 us | same signature repeated; on par with our `scalar` |
| [`SHRINCS/libshrincs`](https://github.com/SHRINCS/libshrincs) | Rocq/VST verified C | 72.24 us | N/A | WOTS+C leaf only, not a full verification |
| [`AppliedPQC/shrincs-rs`](https://github.com/AppliedPQC/shrincs-rs) | Rust (portable SHA-256) | ~180 us | ~1,100 us | from their README, shared Xeon vCPU, not our hardware |

Against `jonasnick/shrincs-bench` (8-lane + SHA-NI) that is 4.0x stateful and 3.9x stateless.

## Architecture

- **Zero-spill 32-ZMM 16-way SHA-256 (`src/asm/sha256_avx512.S`):** All 8 state words and 16 message-schedule words stay register-resident with a 3-cycle critical-path round macro (`RND512`), running at roughly 6 ns per hash on Zen 5.
- **Pure-ASM zero-STLF WOTS-LPT scheduler:** Schedules 32 (WOTS+C) or 35 (WOTS-TW) chains dynamically across 16 AVX-512 lanes using Longest-Processing-Time ordering, patching refilled lanes directly into live `zmm0..5` and `xmm15` via masked broadcasts (`{%k1}`) to avoid store-to-load forwarding stalls, then handing off the final `<= 4` straggler chains to 2-way interleaved SHA-NI.
- **Zero-gather 10-way FORS verifier:** Evaluates all 14 FORS tree levels in a single assembly call using in-lane 4x4 transposes and opmask (`%k1`) left/right swaps.
- **Fused SHA-NI pipelines (`src/asm/sha256_shani.S`):** Overlaps `pk_seed` midstate with `H_msg` block 0, skips rounds `0..3` on all fixed-address hashes, overlaps `sha256rnds2` round-4 precomputation with GPR schedule-constant calculation via register args, and fuses `T_sf + FXMSS` and `T_sl + XMSS` with branchless `pblendvb` Merkle traversal.
- **Runtime CPUID dispatch (`src/shrincs_dispatch.c`):** Automatically selects `avx512+shani` (AVX-512F/DQ/BW/VL/VBMI2 + SHA-NI), `shani`, `avx2`, or portable `scalar`.

## Build, Test & Benchmark

```sh
make all
make test    # 591 checks per backend: scalar, avx2, shani, avx512+shani, and auto
make bench   # pinned-core latency & throughput benchmark (same signature repeated)
```

Select a specific backend or core:

```sh
./build/bench_verify --backend avx512 --core 2 --samples 200
./build/bench_verify --backend shani  --core 2 --samples 200
```

Test vectors (`tests/vectors.bin`) cover all 6 official `SHRINCS/shrincs-bip` vectors (fingerprint `d63891b6...`), edge cases (empty message, 255 B context, 4 KiB message, balanced trees, depth 255), and 570 negative tamper, truncation, oversize, and bounds tests. `make vectors` regenerates them from the reference implementation, which must first be cloned into `ref/shrincs-bip`.

The test binary only exercises the backends the host CPU supports. To cover the others, run it under `qemu-user`; the non-AVX-512 paths pass under `-cpu Haswell` (`avx2`), `-cpu Denverton` (`shani` without AVX or BMI2) and `-cpu EPYC-Rome` (`shani`):

```sh
qemu-x86_64 -cpu Haswell ./build/test_verify tests/vectors.bin
```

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
