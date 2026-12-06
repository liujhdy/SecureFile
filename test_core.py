import ctypes
import math
import os
import secrets
import shutil
import tempfile
import time

import app as ui_app
import crypto_core as cc
import legacy
import legacy_v3
import legacy_v4
import pqc_keys
import shamir_split
import win_security as ws

FAST = (1, 8192, 1)
FAST_STEALTH = (1, 8192, 1, 12, 1000)
d = tempfile.mkdtemp()
pw = bytearray("正确-Horse-9!#v5MAX".encode("utf-8"))
kf = os.path.join(d, "k.key"); cc.generate_keyfile(kf)
kf2 = os.path.join(d, "k2.key"); cc.generate_keyfile(kf2)


def expect_fail(fn, exc_cls, what):
    try:
        fn()
    except exc_cls as e:
        return str(e)
    raise SystemExit("FAIL (did not raise " + exc_cls.__name__ + "): " + what)


def leftovers():
    return [f for f in os.listdir(d) if f.endswith(".part")]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts if c > 0)


# 1. OS 防护、DACL 阻断 PROCESS_VM_READ、反调试、内存锁定清零、文件名清洗、熵估测
h = ws.harden_process()
print("harden_process:", h)
assert h["dacl_locked"] is True, h
k32 = ctypes.windll.kernel32
pid = k32.GetCurrentProcessId()
h_vm_read = k32.OpenProcess(0x0010, False, pid)
assert not h_vm_read, "OpenProcess(PROCESS_VM_READ) should be blocked after harden_process_dacl!"
h_term = k32.OpenProcess(0x0001, False, pid)
assert h_term, "OpenProcess(PROCESS_TERMINATE) should remain allowed!"
k32.CloseHandle(h_term)
assert ws.is_debugger_attached() is False
assert len(ws.self_binary_fingerprint()) == 19

buf = ws.make_locked(b"top-secret-key-material-32bytes!")
assert bytes(buf) == b"top-secret-key-material-32bytes!"
ws.secure_zero(buf)
assert all(b == 0 for b in buf)

assert ui_app.sanitize_filename("../../Windows/System32/cmd.exe") == "cmd.exe"
assert ui_app.sanitize_filename("CON.txt") == "_CON.txt"
assert ui_app.sanitize_filename("a\u202egnp.exe") == "a_gnp.exe"
assert ui_app.estimate_entropy_bits("aaaaaaaaaaaa") < ui_app.estimate_entropy_bits("K9#mP2$vL8!qR4@xZ7&n")
print("ok win_security (DACL + anti-debug + memory lock + sanitize)")

# 2. Shamir (3, 5) 门限分片测试
sh_dir = os.path.join(d, "shares")
os.makedirs(sh_dir)
shares, gid = shamir_split.create_shares(sh_dir, "vault", 3, 5)
assert len(shares) == 5
assert shamir_split.inspect_share(shares[0])["m"] == 3
rec_a = shamir_split.combine_shares([shares[0], shares[2], shares[4]])
rec_b = shamir_split.combine_shares([shares[1], shares[3], shares[4]])
assert bytes(rec_a) == bytes(rec_b) and len(rec_a) == 64
ws.secure_zero(rec_a)
ws.secure_zero(rec_b)
expect_fail(lambda: shamir_split.combine_shares(shares[:2]), ValueError, "2-of-5 insufficient")
expect_fail(lambda: shamir_split.combine_shares([shares[0], shares[0], shares[1]]), ValueError, "duplicate shares")
bad_sh = shares[0] + ".bad"
sh_raw = bytearray(open(shares[0], "rb").read()); sh_raw[-1] ^= 1
open(bad_sh, "wb").write(sh_raw)
expect_fail(lambda: shamir_split.combine_shares([bad_sh, shares[1], shares[2]]), ValueError, "tampered share")
print(f"ok shamir (3, 5) gid={gid}")

# 3. 混合抗量子非对称密钥 (ML-KEM-1024 + X25519 + Ed25519)
pub_a = os.path.join(d, "alice.sfpub"); sec_a = os.path.join(d, "alice.sfsec")
pub_b = os.path.join(d, "bob.sfpub"); sec_b = os.path.join(d, "bob.sfsec")
fp_a = pqc_keys.generate_keypair(pub_a, sec_a, bytearray(b"alice-sec-pw"), fast_kdf=True)
fp_b = pqc_keys.generate_keypair(pub_b, sec_b, bytearray(b"bob-sec-pw"), fast_kdf=True)
assert fp_a == pqc_keys.inspect_pubkey(pub_a)["key_id_hex"]

ss_enc, kem = pqc_keys.hybrid_encapsulate(pub_a)
ss_dec = pqc_keys.hybrid_decapsulate(sec_a, bytearray(b"alice-sec-pw"), kem)
assert bytes(ss_enc) == bytes(ss_dec) and len(ss_enc) == 64
ws.secure_zero(ss_enc); ws.secure_zero(ss_dec)
expect_fail(lambda: pqc_keys.hybrid_decapsulate(sec_a, bytearray(b"wrong-pw"), kem), ValueError, "wrong sec pw")
expect_fail(lambda: pqc_keys.hybrid_decapsulate(sec_b, bytearray(b"bob-sec-pw"), kem), ValueError, "wrong recipient key")

dig64 = secrets.token_bytes(64)
sig = pqc_keys.sign_digest(sec_b, bytearray(b"bob-sec-pw"), dig64)
assert pqc_keys.verify_digest(pub_b, sig, dig64) == fp_b
expect_fail(lambda: pqc_keys.verify_digest(pub_a, sig, dig64), ValueError, "wrong signer pub")
print(f"ok hybrid PQC (ML-KEM-1024 + X25519 + Ed25519) fp={fp_a}")

# 4. 标准 v5 全矩阵：6算法、Shamir、PQC+签名、DPAPI、篡改、尾部追加、截断
combos = [([1, 2, 3, 4, 5, 6], 1), ([1, 2, 3, 4, 5, 6], 3), ([6], 2), ([2, 4, 5], 2)]
for size in [0, 1, 1024 * 1024, 1024 * 1024 * 2 + 13]:
    for algs, layers in combos:
        combo_full = (size == 1 and algs == [1, 2, 3, 4, 5, 6] and layers == 1)
        use_shares = [shares[0], shares[2], shares[4]] if combo_full else None
        use_pqc = pub_a if combo_full else None
        use_sig = (sec_b, bytearray(b"bob-sec-pw")) if combo_full else None
        use_dpapi = combo_full

        src = os.path.join(d, "max_机密.bin")
        data = secrets.token_bytes(size)
        open(src, "wb").write(data)
        enc, dec = src + ".sfenc", src + ".out"
        cc.encrypt_file(
            src, enc, bytearray(pw), None, layers, algs,
            params=FAST, bind_dpapi=use_dpapi, store_orig_name=True, verify_after=True,
            shamir_shares=use_shares, pqc_pub=use_pqc, sign_sec=use_sig,
        )
        info = cc.inspect_file(enc)
        assert info["version"] == 5 and info["layers"] == layers
        assert info["pqc"] == combo_full and info["signed"] == combo_full and info["shamir"] == combo_full

        meta = {}
        n, names = cc.decrypt_file(
            enc, dec, bytearray(pw), None, meta_out=meta,
            shamir_shares=[shares[1], shares[3], shares[4]] if combo_full else None,
            pqc_sec=sec_a if combo_full else None,
            pqc_pw=bytearray(b"alice-sec-pw") if combo_full else None,
            verify_pub=pub_b if combo_full else None,
        )
        assert n == layers and len(names) == len(algs) and meta["orig_name"] == "max_机密.bin"
        if combo_full:
            assert meta["signer_fp"] == fp_b
        assert open(dec, "rb").read() == data
        os.remove(dec)

        expect_fail(
            lambda: cc.decrypt_file(
                enc, dec, bytearray(b"wrong"),
                shamir_shares=[shares[1], shares[3], shares[4]] if combo_full else None,
                pqc_sec=sec_a if combo_full else None,
                pqc_pw=bytearray(b"alice-sec-pw") if combo_full else None,
            ),
            cc.CryptoError, "wrong main pw"
        )

        raw = bytearray(open(enc, "rb").read())
        hdr_end = cc.PUB_LEN + info["dpapi_len"] + (pqc_keys.KEM_BLOB_LEN if combo_full else 0) + 12 + cc.CFG_CT_LEN
        for pos in [7, 8, 25, hdr_end - 5, hdr_end + 6, len(raw) - 85, len(raw) - 1]:
            if pos >= len(raw) or pos < 0:
                continue
            t = bytearray(raw); t[pos] ^= 0x01
            open(enc + "t", "wb").write(t)
            expect_fail(
                lambda: cc.decrypt_file(
                    enc + "t", dec, bytearray(pw),
                    shamir_shares=[shares[1], shares[3], shares[4]] if combo_full else None,
                    pqc_sec=sec_a if combo_full else None,
                    pqc_pw=bytearray(b"alice-sec-pw") if combo_full else None,
                    verify_pub=pub_b if combo_full else None,
                ),
                cc.CryptoError, f"tamper@{pos}"
            )
        open(enc + "x", "wb").write(bytes(raw) + b"\x00")
        expect_fail(
            lambda: cc.decrypt_file(
                enc + "x", dec, bytearray(pw),
                shamir_shares=[shares[1], shares[3], shares[4]] if combo_full else None,
                pqc_sec=sec_a if combo_full else None,
                pqc_pw=bytearray(b"alice-sec-pw") if combo_full else None,
            ),
            cc.CryptoError, "trailing junk"
        )
        assert not os.path.exists(dec) and not leftovers()
    print(f"ok v5 matrix for size={size}")

# 5. 零魔数隐身容器 & 双密码抗胁迫隐蔽容器 (Plausible Deniability)
decoy = os.path.join(d, "shopping_list.txt"); open(decoy, "wb").write(b"apples, bread, milk")
secret = os.path.join(d, "nuclear_codes.txt"); open(secret, "wb").write(b"TOP-SECRET-DATA-" * 500)
den_file = os.path.join(d, "random_blob.dat")

expect_fail(
    lambda: cc.encrypt_dual_deniable(decoy, secret, den_file, bytearray(b"same-pw"), bytearray(b"same-pw"), stealth_params=FAST_STEALTH),
    cc.CryptoError, "same outer/inner password"
)
cc.encrypt_dual_deniable(
    decoy, secret, den_file, bytearray(b"outer-decoy-123"), bytearray(b"inner-real-999"),
    stealth_params=FAST_STEALTH,
)
blob = open(den_file, "rb").read()
assert cc.MAGIC not in blob and cc.STEALTH_MAGIC not in blob
assert cc.is_encrypted(den_file) is False
ent = shannon_entropy(blob)
assert ent > 7.95, f"Entropy too low: {ent}"
print(f"ok dual deniable container: size={len(blob)}B, entropy={ent:.4f} bits/byte, zero magic!")

m_out, m_in = {}, {}
cc.decrypt_file(den_file, os.path.join(d, "d1"), bytearray(b"outer-decoy-123"), meta_out=m_out, stealth_params=FAST_STEALTH)
cc.decrypt_file(den_file, os.path.join(d, "d2"), bytearray(b"inner-real-999"), meta_out=m_in, stealth_params=FAST_STEALTH)
assert open(os.path.join(d, "d1"), "rb").read() == b"apples, bread, milk"
assert m_out["orig_name"] == "shopping_list.txt" and m_out["stealth"] is True
assert open(os.path.join(d, "d2"), "rb").read() == b"TOP-SECRET-DATA-" * 500
assert m_in["orig_name"] == "nuclear_codes.txt" and m_in["stealth"] is True
expect_fail(lambda: cc.decrypt_file(den_file, os.path.join(d, "d3"), bytearray(b"wrong"), stealth_params=FAST_STEALTH),
            cc.CryptoError, "wrong deniable pw")

# 单文件零魔数隐身模式
st_file = os.path.join(d, "solo_stealth.dat")
cc.encrypt_stealth_container(secret, st_file, bytearray(b"solo-stealth-pw"), shamir_shares=shares[:3], stealth_params=FAST_STEALTH)
assert not cc.is_encrypted(st_file)
m_st = {}
cc.decrypt_file(st_file, os.path.join(d, "d4"), bytearray(b"solo-stealth-pw"), shamir_shares=shares[2:], meta_out=m_st, stealth_params=FAST_STEALTH)
assert open(os.path.join(d, "d4"), "rb").read() == b"TOP-SECRET-DATA-" * 500
print("ok stealth & dual plausible deniability")

# 6. v2 / v3 / v4 向下兼容测试
csrc = os.path.join(d, "compat.txt"); open(csrc, "wb").write(b"backward-compat-v2-v3-v4")
legacy.encrypt_file(csrc, csrc + ".v2", bytearray(pw), None, 2, params=FAST)
legacy_v3.encrypt_file(csrc, csrc + ".v3", bytearray(pw), None, 2, [1, 2, 5], params=FAST)
legacy_v4.encrypt_file(csrc, csrc + ".v4", bytearray(pw), None, 2, [1, 2, 3, 4, 5], params=FAST)
for ext in (".v2", ".v3", ".v4"):
    cc.decrypt_file(csrc + ext, csrc + ext + ".out", bytearray(pw))
    assert open(csrc + ext + ".out", "rb").read() == b"backward-compat-v2-v3-v4"
print("ok v2, v3 & v4 backward compatibility")

# 7. 默认安全等级基准与 5MB 三重 KDF 实测
b = cc.benchmark()
est = cc.estimate_seconds(b, 5 * 1024 * 1024, 3, cc.ALL_ALGS, cc.DEFAULT_LEVEL)
m5 = os.path.join(d, "m5.bin"); open(m5, "wb").write(os.urandom(5 * 1024 * 1024))
cc.encrypt_file(m5, m5 + ".e", bytearray(pw), layers=3)
t0 = time.time()
cc.decrypt_file(m5 + ".e", m5 + ".o", bytearray(pw))
real = time.time() - t0
assert open(m5 + ".o", "rb").read() == open(m5, "rb").read()
print(f"ok default level 5MB 3-layer 6-alg triple-KDF: est={est:.1f}s real_dec={real:.1f}s")

shutil.rmtree(d, ignore_errors=True)
print("ALL V5 MAX SECURITY TESTS PASS")
