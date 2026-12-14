# shrincs-native

High-speed native x86-64 and ARM64 signature verifier for [SHRINCS](https://github.com/SHRINCS/shrincs-bip) (draft BIP PR #2407) with a zero-dependency C11 interface and runtime CPU dispatch.

Verifies a first stateful SHRINCS signature (548 B) in **1.73 us** (**~578k sig/s**) and a stateless fallback signature (5,777 B) in **11.98 us** (**~83.5k sig/s**) on a single quiet Zen 5 core with AVX-512 and SHA-NI (`make bench`, same signature repeated). On the same quiet core, `libsecp256k1` BIP-340 Schnorr takes **21.8 us** (45.9k sig/s) and `jonasnick/shrincs-bench` takes **8.12 us** stateful / **52.63 us** stateless (~4.7x / ~4.4x slower).

On this Zen 5 core, only the AVX-512 backend verified stateless signatures faster than Schnorr. See the x86-64 tables below.

On an Apple M4, the ARM64 SHA-256 backend verifies a repeated first stateful signature in **3.54 µs** and a repeated stateless fallback in **23.18 µs**. These measurements use warm caches. See [ARM64 benchmarks](BENCHMARKS.md#arm64-on-apple-m4) for the method and an earlier comparison of the intrinsics-only implementation with Schnorr.

> Experimental research code targeting the `SHRINCS/shrincs-bip` draft specification. Unaudited; do not use in production.

## x86-64 benchmarks

AMD Ryzen 9 9950X3D2 (Zen 5), GCC 14.2.0, pinned to Core 2, wall-clock ns via `CLOCK_MONOTONIC_RAW`. All figures below were taken in a single quiet pass (`< 3.5%` host CPU busy); see [BENCHMARKS.md](BENCHMARKS.md) for method, distinct-signature caveats, and optimization history.

### Backends (`make bench`, same signature repeated)

Median ns (verifications/s) across 200 samples per vector (50 for `scalar`). Repeated verification of a single vector keeps caches and branch history warm (distinct-signature verification is roughly 5-10% slower).

| Backend | `sf_uxmss_q0` (548 B) | `sf_bxmss_d5` (612 B) | `sf_uxmss_q100` (2,155 B) | `sf_uxmss_q255` (4,619 B) | `sl_fallback` (5,777 B) |
|---|---:|---:|---:|---:|---:|
| `scalar` (portable C11) | 39,119 ns (25.6k/s) | 39,756 ns (25.2k/s) | 54,294 ns (18.4k/s) | 77,540 ns (12.9k/s) | 255,677 ns (3.9k/s) |
| `avx2` (8-way ASM) | 8,101 ns (123.4k/s) | 8,654 ns (115.6k/s) | 22,310 ns (44.8k/s) | 44,200 ns (22.6k/s) | 54,701 ns (18.3k/s) |
| `shani` (2-way SHA-NI ASM) | 4,298 ns (232.7k/s) | 4,439 ns (225.3k/s) | 6,721 ns (148.8k/s) | 10,408 ns (96.1k/s) | 28,504 ns (35.1k/s) |
| `avx512+shani` (16-way + SHA-NI ASM) | **1,729 ns (578.4k/s)** | **1,928 ns (518.7k/s)** | **4,112 ns (243.2k/s)** | **7,819 ns (127.9k/s)** | **11,976 ns (83.5k/s)** |

### Comparison (same quiet Core 2)

Each reference implementation was compiled from source and run on the same pinned quiet Core 2. Rows are not strictly identical in workload: `jonasnick/shrincs-bench` uses 16-64 distinct signatures from an earlier draft revision, while `shrincs-native`, `21Fruits/shrincs-c`, `libshrincs`, and `libsecp256k1`'s `bench` repeat a single vector.

| Implementation | Backend / scope | Stateful q=0 (548 B) | Stateless (5,777 B) | Notes |
|---|---|---:|---:|---|
| **`shrincs-native` (`avx512+shani`)** | 16-way AVX-512 + SHA-NI ASM | **1.73 us** (578k/s) | **11.98 us** (83.5k/s) | `make bench` median (`p10`: 1.73 / 11.96 us) |
| **`shrincs-native` (`shani`)** | 2-way SHA-NI ASM (no AVX) | 4.30 us (233k/s) | 28.50 us (35.1k/s) | 1.89x / 1.85x faster than `jonasnick` 8-lane |
| [`jonasnick/shrincs-bench`](https://github.com/jonasnick/shrincs-bench) | 8-lane C++ + Bitcoin Core SHA-NI | 8.12 us (123k/s) | 52.63 us (19.0k/s) | distinct sigs, `g++ -O2 -march=native`, older draft |
| [`jonasnick/shrincs-bench`](https://github.com/jonasnick/shrincs-bench) | 1-way Bitcoin Core SHA-NI | 10.99 us (91k/s) | 67.49 us (14.8k/s) | as above |
| `bitcoin-core/secp256k1` (`bench`) | x86-64 ASM (`schnorrsig_verify`, 64 B) | 21.8 us (45.9k/s) | -- | raw sig/s (SHRINCS sigs are 8.6x-90x larger) |
| `bitcoin-core/secp256k1` (`bench`) | x86-64 ASM (`ecdsa_verify`, 71-72 B) | 21.5 us (46.5k/s) | -- | raw sig/s, no batch verification |
| [`21Fruits/shrincs-c`](https://github.com/21Fruits/shrincs-c) | Portable C (`-O3 -march=native`) | 38.86 us (25.7k/s) | 254.92 us (3.9k/s) | on par with our `scalar` backend |
| [`SHRINCS/libshrincs`](https://github.com/SHRINCS/libshrincs) | Rocq/VST verified C (`-O3 -march=native`) | 69.43 us (14.4k/s) | N/A | WOTS+C leaf only, not a full verification |
| [`AppliedPQC/shrincs-rs`](https://github.com/AppliedPQC/shrincs-rs) | Rust (portable SHA-256) | ~180 us | ~1,100 us | from their README, shared Xeon vCPU |

Things to keep in mind:

- Comparisons against Schnorr/ECDSA are raw verifications per second, not per byte. A SHRINCS signature is 8.6x (548 B) to 90x (5,777 B) larger than a 64 B BIP-340 Schnorr signature.
- Stateful cost grows with the signature counter `q`: at `q=255` (4,619 B), `avx512+shani` takes 7.82 us (128k sig/s).
- `libsecp256k1` `schnorrsig_verify` is timed without x-only pubkey parsing (+1.2 us) and without batch verification.

## Architecture

### ARM64

On ARM64, the build compiles [the shared C verifier](src/shrincs_generic.c) once with scalar SHA-256 and once with [Arm SHA-256 intrinsics](src/sha256_arm.h). The accelerated backend also uses [Arm assembly](src/asm/sha256_arm.S) for WOTS chains and the stateful FXMSS authentication path. It computes the first four SHA-256 rounds once per WOTS key and keeps the current FXMSS node in registers between levels. The scalar backend and CPU detection code remain independent of the SHA-2 extension.

On Linux, `auto` checks `HWCAP_SHA2`. On Apple Silicon it checks `hw.optional.arm.FEAT_SHA256`. If the OS cannot confirm support, `auto` uses `scalar`. Requesting an unavailable backend explicitly returns `-1` from `shrincs_verify_with_backend()`.

### x86-64

- **Zero-spill 32-ZMM 16-way SHA-256 with `AHEAD12` scheduling (`src/asm/sha256_avx512.S`):** All 8 state words and 16 message-schedule words stay register-resident, computing `W[r+12]` during round `r` so rounds `4..15` absorb `W[16..27]` in idle shift-pipe slots, rounds `52..63` run pure `RND`-only with zero schedule contention, and shared `.Lrounds20_63_avx512` keeps `sha256_avx512.o` at 15.2 KiB (100% L1i + Op-Cache resident).
- **Fused VBMI2 bucket sort + zero-GPR-crossing WOTS-LPT + fused `tail+T+XMSS/FXMSS` (`src/asm/sha256_shani.S`):** Sorts 32 (WOTS+C) or 35 (WOTS-TW) chains branchlessly via `vpcmpeqb` + `vpcompressb`, bulk-bswaps `sig_chains` and uses memory-broadcast table lookups (`vpbroadcastd {%k1}`) + `vphminposuw` for zero GPR-to-ZMM crossings on refills, and hands the final `<= 7` stragglers into a single uninterrupted SHA-NI call (`sha256_tail_T_and_xmss_shani` / `sha256_tail_T_and_fxmss_shani`) that keeps `T` state live in registers across `T||WOTS` overlap straight into the Merkle path.
- **Algebraic-split `sha256msg2` SHA-NI pipeline (`src/asm/sha256_shani.S`):** Exploits the exact linearity of `sha256msg2` in lane 3 (`((x3 + y0) + s1(res1)) == ((x3 + s1(res1)) + y0) mod 2^32`) to move `psrldq $4` off the critical path and defer lane-3 addition after `sha256msg2`, cutting single-stream chained SHA-NI latency by ~2.2 ns/block (-9%) on Zen 5.
- **Super-pipelined prologues & Merkle paths:** Overlaps `pk_seed` midstate with `H_msg` block 0, overlaps `outer block 0` rounds `0..7` (`R || pk_seed`) inside `inner`'s final block, overlaps next-level FXMSS/XMSS rounds `0..3` inside rounds `48..51`, and uses direct `st0/st1 -> MSG1..3` shuffles with branchless `pblendvb` traversal.
- **Zero-gather 10-way FORS verifier:** Evaluates all 14 FORS levels in one assembly call using in-lane 4x4 transposes, opmask (`%k1`) left/right swaps, and pruned `W14=0`/`W15=944` message schedules.
- **Runtime CPUID dispatch (`src/shrincs_dispatch.c`):** Automatically selects `avx512+shani` (AVX-512F/DQ/BW/VL/VBMI2 + SHA-NI), `shani`, `avx2`, or portable `scalar`.

## Build, Test & Benchmark

Build on Linux x86-64, Linux ARM64 or Apple Silicon macOS. The Makefile selects objects from the compiler target. Use a clean build when switching targets.

```sh
make all
make test    # 591 checks per supported backend, including auto
make bench   # latency and throughput with repeated signatures
```

On ARM64 with SHA-256, `make test` also compares the assembly with scalar C across 4,096 WOTS and 4,096 FXMSS cases. To check that automatic dispatch selected hardware SHA-256 and compare it with scalar C, run the commands below. On a CPU without SHA-256, use `scalar` as the expected backend and skip the accelerated benchmark.

```sh
./build/test_verify tests/vectors.bin arm-sha256
./build/bench_verify --backend arm-sha256 --samples 200
./build/bench_verify --backend scalar --samples 200
```

Linux tries to pin the benchmark to core 2 by default. The benchmark reports `Unpinned` on macOS or if affinity fails. Only x86-64 reports timestamp counter values. To select an x86-64 backend and core on Linux, run

```sh
./build/bench_verify --backend avx512 --core 2 --samples 200
./build/bench_verify --backend shani  --core 2 --samples 200
```

Test vectors (`tests/vectors.bin`) cover all 6 official `SHRINCS/shrincs-bip` vectors (fingerprint `d63891b6...`), edge cases (empty message, 255 B context, 4 KiB message, balanced trees, depth 255), and 570 negative tamper, truncation, oversize, and bounds tests. `make vectors` regenerates them from the reference implementation, which must first be cloned into `ref/shrincs-bip` and have its official vectors generated (`make vectors` in that directory).

The test binary checks that unsupported backends return `-1`. For additional x86-64 coverage under `qemu-user`, the non-AVX-512 paths pass under `-cpu Haswell` (`avx2`), `-cpu Denverton` (`shani` without AVX or BMI2) and `-cpu EPYC-Rome` (`shani`):

```sh
qemu-x86_64 -cpu Haswell ./build/test_verify tests/vectors.bin
```

Builds with GCC 13+ and Clang 18+. `EXTRA_CFLAGS` is appended to every compile, e.g. `make EXTRA_CFLAGS="-O1 -g -fsanitize=address,undefined" test`.

### Continuous integration

`.github/workflows/ci.yml` runs on every push to `master` and on pull requests:

| Job | What it checks |
|---|---|
| `build` | `make all`, `make test` and a benchmark smoke run with GCC 13, GCC 14 and Clang 18; non-executable stack |
| `asan+ubsan` | the test suite under AddressSanitizer and UBSan (GCC 14, Clang 18) |
| `qemu` | the test suite on emulated Nehalem (`scalar`), Haswell (`avx2`), Denverton and EPYC-Rome (`shani`), asserting the backend dispatch picks |
| `sde` | the test suite under Intel SDE on Ice Lake (`avx512+shani`) and Skylake-X (AVX-512 without VBMI2 or SHA-NI, must fall back to `avx2`) |
| `vectors` | `make vectors` against a pinned `SHRINCS/shrincs-bip` commit reproduces the committed `tests/vectors.bin` byte for byte |

Hosted runners do not all have AVX-512, so the `sde` job is what guarantees coverage of the fastest backend.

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
