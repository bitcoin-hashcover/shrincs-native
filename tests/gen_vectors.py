#!/usr/bin/env python3
"""
Generate binary test & benchmark vector suite directly from the official
SHRINCS BIP Python reference implementation (ref/shrincs-bip/impl/shrincs.py).

Binary format (little-endian):
  uint32 magic = 0x53485256 ('SHRV')
  uint32 count
  For each vector:
    uint32 name_len
    uint32 msg_len
    uint32 ctx_len
    uint32 sig_len
    uint32 pk_len (48)
    uint32 is_bench (0 or 1)
    bytes name[name_len]
    bytes msg[msg_len]
    bytes ctx[ctx_len]
    bytes sig[sig_len]
    bytes pk[pk_len]
"""
import csv
import os
import struct
import sys
from binascii import unhexlify

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ref", "shrincs-bip"))

from impl import shrincs  # noqa: E402


def main():
    vectors = []

    # 1. Load all official BIP signatures_valid.csv vectors
    csv_path = os.path.join(ROOT, "ref", "shrincs-bip", "vectors", "signatures_valid.csv")
    with open(csv_path, "r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for idx, row in enumerate(reader, start=1):
            pk = unhexlify(row["pubkey"])
            msg = unhexlify(row["message"])
            ctx = unhexlify(row["ctx"])
            sig = unhexlify(row["signature"])
            assert shrincs.shrincs_verify(msg, sig, ctx, pk), f"Official vector {idx} failed python verify"
            ctr = row["state_ctr"] if row["state_ctr"] != "" else "stateless"
            name = f"bip_official_{idx}_ctr_{ctr}_len_{len(sig)}"
            vectors.append((name, msg, ctx, sig, pk, 0))

    # 2. Reuse official UXMSS-255 and BXMSS-5 secret keys for fast deterministic test & bench vectors
    sk_ux255 = unhexlify(
        b"da5224d25101b32ec768fe5d206ec439"
        b"c1fd6eedad5b4f07ead77a8a36b1158b"
        b"18c9d2e2458f0582e6c6b00c8730d32e"
        b"4f1e1570c8dba6513f40863fb1182bd0"
        b"00ff"
        b"3f9abe47a311611b9c19528571e21f23"
    )
    pk_ux255 = shrincs.shrincs_pubkey_from_seckey(sk_ux255)

    sk_bx5 = unhexlify(
        b"659f1db58b8e2d879fc3915ba778c93b"
        b"62262cbc144bf4707d0705780ba2e2e8"
        b"fd88bc133af444b91aa77bcd01bd27dd"
        b"a8750154f486a3e00a563d51d96729ad"
        b"0105"
        b"d5dab9e1d2e67006791e40f0a8e5f1a9"
    )
    pk_bx5 = shrincs.shrincs_pubkey_from_seckey(sk_bx5)

    msg32 = shrincs.sha256(b"bitcoin-tx-sighash-benchmark-0")
    msg4k = bytes((i * 131 + 17) & 0xFF for i in range(4096))
    ctx255 = bytes((i * 73 + 5) & 0xFF for i in range(255))

    def add_vec(name, msg, ctx, sk, ctr, opt_rand, is_bench):
        sig = shrincs.shrincs_sign(msg, ctx, sk, ctr, opt_rand)
        assert not isinstance(sig, shrincs.Err), f"Signing failed for {name}: {sig}"
        pk = shrincs.shrincs_pubkey_from_seckey(sk)
        assert shrincs.shrincs_verify(msg, sig, ctx, pk), f"Verify failed for {name}"
        vectors.append((name, msg, ctx, sig, pk, is_bench))

    # Core benchmark vectors (32-byte sighash message, empty ctx)
    add_vec("sf_uxmss_q0_548B",   msg32, b"", sk_ux255, 0,    None, 1)
    add_vec("sf_uxmss_q10_709B",  msg32, b"", sk_ux255, 10,   None, 1)
    add_vec("sf_uxmss_q100_2155B", msg32, b"", sk_ux255, 100, None, 1)
    add_vec("sf_uxmss_q255_4619B", msg32, b"", sk_ux255, 255, None, 1)
    add_vec("sf_bxmss_d5_612B",   msg32, b"", sk_bx5,   19,   None, 1)

    # Stateless benchmark vectors (4 distinct messages/opt_rand to sample average WOTS-TW steps)
    for k in range(4):
        m = shrincs.sha256(f"bitcoin-tx-stateless-bench-{k}".encode())
        r = shrincs.sha256(f"opt-rand-{k}".encode())[:16]
        add_vec(f"sl_fallback_{k}_5777B", m, b"", sk_ux255, None, r, 1)

    # Edge-case correctness vectors (empty msg, max 255B ctx, 4KB msg, balanced leaf 0 & 31)
    add_vec("edge_sf_empty_msg_ctx255", b"",    ctx255,     sk_ux255, 0,    None, 0)
    add_vec("edge_sf_4kb_msg_ctx13",    msg4k,  b"tapscript-c2!", sk_ux255, 3, None, 0)
    add_vec("edge_sf_bxmss_leaf0",      msg32,  b"ctx",     sk_bx5,   0,    None, 0)
    add_vec("edge_sf_bxmss_leaf31",     msg32,  b"ctx",     sk_bx5,   31,   None, 0)
    add_vec("edge_sl_empty_msg_ctx255", b"",    ctx255,     sk_bx5,   None, None, 0)
    add_vec("edge_sl_4kb_msg_ctx13",    msg4k,  b"tapscript-c2!", sk_bx5, None, None, 0)

    out_path = os.path.join(ROOT, "tests", "vectors.bin")
    with open(out_path, "wb") as fh:
        fh.write(struct.pack("<II", 0x53485256, len(vectors)))
        for name, msg, ctx, sig, pk, is_bench in vectors:
            nb = name.encode("utf-8")
            fh.write(struct.pack("<IIIIII", len(nb), len(msg), len(ctx), len(sig), len(pk), is_bench))
            fh.write(nb)
            fh.write(msg)
            fh.write(ctx)
            fh.write(sig)
            fh.write(pk)

    print(f"Wrote {len(vectors)} verified vectors to {out_path} ({os.path.getsize(out_path)} bytes)")


if __name__ == "__main__":
    main()
