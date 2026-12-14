CC ?= gcc
# EXTRA_CFLAGS is appended to every compile and link, e.g. for sanitizers.
EXTRA_CFLAGS ?=
CFLAGS := -O3 -Wall -Wextra -Werror -std=c11 -Iinclude -Isrc -fomit-frame-pointer $(EXTRA_CFLAGS)
ASFLAGS := -Isrc

TARGET := $(firstword $(subst -, ,$(shell $(CC) -dumpmachine)))
OBJS := src/shrincs_dispatch.o src/shrincs_scalar.o
ifneq ($(filter arm64 aarch64,$(TARGET)),)
OBJS += src/shrincs_arm_sha256.o src/asm/sha256_arm.o
ARM_TEST := build/test_arm
else ifeq ($(TARGET),x86_64)
OBJS += src/shrincs_avx2.o src/shrincs_shani.o src/shrincs_avx512.o \
        src/asm/sha256_avx2.o src/asm/sha256_shani.o src/asm/sha256_avx512.o
endif

# -mtune=znver5 needs GCC 14 / Clang 19; older compilers build without it.
TUNE_AVX512 := $(shell $(CC) -mtune=znver5 -E -x c /dev/null >/dev/null 2>&1 && echo -mtune=znver5)

.PHONY: all vectors test bench clean

all: build/libshrincs_verify.a build/test_verify build/bench_verify

build:
	mkdir -p build

build/libshrincs_verify.a: $(OBJS) | build
	rm -f $@
	$(AR) rcs $@ $(OBJS)

build/test_verify: tests/test_verify.c build/libshrincs_verify.a | build
	$(CC) $(CFLAGS) $< build/libshrincs_verify.a -o $@

build/test_arm: tests/test_arm.c src/shrincs_generic.c build/libshrincs_verify.a | build
	$(CC) $(CFLAGS) $< build/libshrincs_verify.a -o $@

build/bench_verify: tests/bench_verify.c build/libshrincs_verify.a | build
	$(CC) $(CFLAGS) $< build/libshrincs_verify.a -o $@

src/shrincs_scalar.o: src/shrincs_generic.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -c $< -o $@

src/asm/sha256_arm.o: src/asm/sha256_arm.S
	$(CC) $(ASFLAGS) -march=armv8-a+sha2 -c $< -o $@

src/shrincs_arm_sha256.o: src/shrincs_generic.c src/sha256_arm.h include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -march=armv8-a+sha2 -DSHRINCS_ARM_SHA256 -c $< -o $@

src/shrincs_avx2.o: src/shrincs_avx2.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -mavx2 -mbmi -mbmi2 -c $< -o $@

src/shrincs_shani.o: src/shrincs_shani.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -msha -msse4.2 -c $< -o $@

src/shrincs_avx512.o: src/shrincs_avx512.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -msse4.2 -mbmi -mbmi2 -mpopcnt $(TUNE_AVX512) -c $< -o $@

%.o: %.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -c $< -o $@

%.o: %.S
	$(CC) $(ASFLAGS) -c $< -o $@

# tests/vectors.bin is committed; regenerating needs ref/shrincs-bip (see README).
vectors:
	python3 tests/gen_vectors.py

test: build/test_verify $(ARM_TEST)
	./build/test_verify tests/vectors.bin
	$(ARM_TEST)

bench: build/bench_verify
	./build/bench_verify --vectors tests/vectors.bin

clean:
	rm -rf build $(OBJS)
