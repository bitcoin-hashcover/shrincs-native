CC ?= gcc
CFLAGS := -O3 -Wall -Wextra -Werror -std=c11 -Iinclude -Isrc -fomit-frame-pointer
ASFLAGS := -Isrc

SRCS_C := src/shrincs_dispatch.c src/shrincs_scalar.c src/shrincs_avx2.c src/shrincs_shani.c src/shrincs_avx512.c
SRCS_S := src/asm/sha256_avx2.S src/asm/sha256_shani.S src/asm/sha256_avx512.S

OBJS := $(SRCS_C:.c=.o) $(SRCS_S:.S=.o)

.PHONY: all vectors test bench clean

all: build/libshrincs_verify.a build/test_verify build/bench_verify

build:
	mkdir -p build

build/libshrincs_verify.a: $(OBJS) | build
	rm -f $@
	ar rcs $@ $(OBJS)

build/test_verify: tests/test_verify.c build/libshrincs_verify.a | build
	$(CC) $(CFLAGS) $< build/libshrincs_verify.a -o $@

build/bench_verify: tests/bench_verify.c build/libshrincs_verify.a | build
	$(CC) $(CFLAGS) $< build/libshrincs_verify.a -o $@

src/shrincs_avx2.o: src/shrincs_avx2.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -mavx2 -mbmi -mbmi2 -c $< -o $@

src/shrincs_shani.o: src/shrincs_shani.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -msha -msse4.2 -mbmi2 -c $< -o $@

src/shrincs_avx512.o: src/shrincs_avx512.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -msse4.2 -mbmi -mbmi2 -mpopcnt -mtune=znver5 -c $< -o $@

%.o: %.c include/shrincs_verify.h src/shrincs_internal.h
	$(CC) $(CFLAGS) -c $< -o $@

%.o: %.S
	$(CC) $(ASFLAGS) -c $< -o $@

tests/vectors.bin: tests/gen_vectors.py
	python3 tests/gen_vectors.py

vectors: tests/vectors.bin

test: build/test_verify tests/vectors.bin
	./build/test_verify tests/vectors.bin

bench: build/bench_verify tests/vectors.bin
	./build/bench_verify --vectors tests/vectors.bin

clean:
	rm -rf build $(OBJS)
