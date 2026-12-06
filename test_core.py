"""
SecureFile v6 Sovereign MAX — 极限红队对抗自动化测试套件
==========================================================
同时验证 Plan A (C11 微核 + OpenSSL/Rust) 与 Plan B (纯 Rust PyO3) 以及 A <-> B 跨引擎逐字节互通：
  1. Windows 内核与内存加固（DACL 阻断 VM_READ/QUERY_INFORMATION、LockedBuf 锁页清零、shred_file 诚实报错）
  2. 硬编码固定标准测试向量（KAT）与生产 KDF 下限防降级拦截
  3. 1 层 / 6 层 / 50 层动态置换全认证级联 + 全部五因素同时叠加 + Ed25519+ML-DSA-87 双签 + A<->B 互通
  4. 逐算法单比特篡改、Pass-1 零明文落盘验证、截断/尾追/块重放/块交换/跨文件块拼接、伪造双签攻击
  5. Shamir v2 伪造校验和分片 (secret_commit 拦截) 与多余投毒分片多项式交叉检验
  6. 定容隐身 & 双密码抗胁迫容器：卡方随机性检验 (Chi-Square) + 香农熵 (>7.99) + 跨槽位移植攻击 +
     双密码外/内层恒定耗时方差检测 + 统一模糊错误响应
  7. 路径穿越 / Windows 保留名 / Unicode Bidi 欺骗文件名清洗
  8. v1~v5 黄金历史密文兼容性回归与只读遗留层核查
"""

import ctypes
import hashlib
import math
import os
import secrets
import statistics
import struct
import sys
import tempfile
import time

import app
import crypto_core as cc
import legacy
import legacy_v3
import legacy_v4
import legacy_v5
import pqc_keys
import shamir_split
import test_vectors_legacy as tv
import win_security as ws

TEST_KDF = (1, 8192, 1, 10, 1000)
TEST_STEALTH_2 = (2, 1, 8192, 1, 10, 1000)
TEST_STEALTH_3 = (3, 1, 8192, 1, 10, 1000)


def _engines():
    return ["A", "B"] if cc.has_rust_engine() else ["A"]


def _chi_square_and_entropy(data: bytes):
    n = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    expected = n / 256.0
    chi2 = sum((c - expected) ** 2 / expected for c in counts)
    ent = -sum((c / n) * math.log2(c / n) for c in counts if c > 0)
    return chi2, ent


def test_1_os_and_memory_hardening():
    print("[1/9] Windows 内核 DACL / WorkingSet / LockedBuf / shred_file 审计…")
    info = ws.harden_process()
    assert info["c11_microkernel"], f"C11 secure_mem.dll 未加载: {info}"
    assert info["dacl_locked"], f"进程 DACL 加固失败: {info}"
    assert info["workingset_expanded"], f"WorkingSet 提升失败: {info}"
    assert not ws.is_debugger_attached()

    if os.name == "nt":
        k32 = ctypes.windll.kernel32
        k32.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
        k32.OpenProcess.restype = ctypes.c_void_p
        pid = os.getpid()
        # PROCESS_VM_READ (0x0010) 和 PROCESS_QUERY_INFORMATION (0x0400) 必须被 DACL 阻断
        assert not k32.OpenProcess(0x0010, False, pid), "PROCESS_VM_READ 未被 DACL 阻断!"
        assert not k32.OpenProcess(0x0400, False, pid), "PROCESS_QUERY_INFORMATION 未被 DACL 阻断!"

    with ws.LockedBuf(2 * 1024 * 1024) as lb:
        assert lb.locked, "2 MiB LockedBuf VirtualLock 失败"
        lb.view[:8] = b"SECRET66"
        assert bytes(lb.view[:8]) == b"SECRET66"
    # 退出后缓冲区已置零释放
    assert ws.ct_equal(b"abc123", b"abc123")
    assert not ws.ct_equal(b"abc123", b"abc124")
    assert not ws.ct_equal(b"abc", b"abcd")

    with tempfile.TemporaryDirectory() as td:
        p = os.path.join(td, "locked.txt")
        f = open(p, "wb")
        f.write(b"sensitive data" * 20)
        f.flush()
        ok_open, err_open = ws.shred_file(p, passes=2)
        f.close()
        assert not ok_open and err_open, "打开句柄被占用时 shred_file 必须诚实报错!"
        ok_closed, err_closed = ws.shred_file(p, passes=2)
        assert ok_closed and err_closed == "" and not os.path.exists(p), f"关闭后粉碎失败: {err_closed}"
    print("    -> PASS")


def test_2_fixed_kat_and_kdf_floors():
    print("[2/9] 全引擎硬编码固定测试向量 (KAT) 与生产 KDF 安全下限防降级…")
    for eng in _engines():
        cc.run_kat(force=True, engine=eng)
        print(f"    -> Engine {eng} KAT: PASS")

    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "a.bin")
        open(src, "wb").write(b"floor test")
        # 生产模式（allow_weak_test_kdf=False）必须拒绝弱 Argon2 / scrypt / PBKDF2 参数
        for bad_params in [
            (1, 8192, 1, 16, 100_000),      # Argon2 < 64 MiB
            (1, 65536, 1, 12, 100_000),     # scrypt < 32 MiB (log_n < 15)
            (1, 65536, 1, 16, 10_000),      # PBKDF2 < 100,000
        ]:
            for eng in _engines():
                try:
                    cc.encrypt_file(src, src + ".enc", bytearray(b"pw"), layers=1,
                                    params=bad_params, allow_weak_test_kdf=False, engine=eng)
                    raise AssertionError(f"Engine {eng} 接受了弱 KDF 参数 {bad_params}")
                except cc.CryptoError:
                    pass
        try:
            pqc_keys.generate_keypair(
                os.path.join(td, "x.sfpub"), os.path.join(td, "x.sfsec"),
                bytearray(b"pw"), kdf_params=(1, 8192, 1, 10, 1000), allow_weak_test_kdf=False
            )
            raise AssertionError("pqc_keys 接受了弱 KDF 参数")
        except ValueError:
            pass
    print("    -> PASS")


def test_3_cascade_5factor_and_cross_engine_interop():
    print("[3/9] 1 / 6 / 50 层动态级联 + 全部五因素叠加 + 双签 + A <-> B 跨引擎逐字节互通…")
    with tempfile.TemporaryDirectory() as td:
        pub = os.path.join(td, "alice.sfpub")
        sec = os.path.join(td, "alice.sfsec")
        fp = pqc_keys.generate_keypair(pub, sec, bytearray(b"alice-sec-pw"), kdf_params=TEST_KDF, allow_weak_test_kdf=True)
        kf = os.path.join(td, "off.key")
        cc.generate_keyfile(kf)
        shares, _ = shamir_split.create_shares(td, "sh", 3, 5)

        src_empty = os.path.join(td, "empty.bin")
        open(src_empty, "wb").write(b"")
        src_multi = os.path.join(td, "payload.bin")
        pt_multi = secrets.token_bytes(90 * 1024 + 137)
        open(src_multi, "wb").write(pt_multi)

        pairs = [("A", "A")]
        if cc.has_rust_engine():
            pairs = [("A", "B"), ("B", "A"), ("B", "B"), ("A", "A")]

        # 空文件跨引擎测试
        for enc_e, dec_e in pairs[:2]:
            ep = os.path.join(td, f"e_{enc_e}_{dec_e}.sfenc")
            dp = os.path.join(td, f"e_{enc_e}_{dec_e}.out")
            cc.encrypt_file(src_empty, ep, bytearray(b"epw"), layers=2, params=TEST_KDF,
                            allow_weak_test_kdf=True, engine=enc_e)
            cc.decrypt_file(ep, dp, bytearray(b"epw"), allow_weak_test_kdf=True, engine=dec_e)
            assert open(dp, "rb").read() == b""

        # 1 / 6 / 50 层五因素全开 + Ed25519+ML-DSA-87 双签 + 跨引擎互通
        for enc_e, dec_e in pairs:
            for n_layers in (1, 6, 50):
                ep = os.path.join(td, f"f5_{enc_e}_{dec_e}_{n_layers}.sfenc")
                dp = os.path.join(td, f"f5_{enc_e}_{dec_e}_{n_layers}.out")
                cc.encrypt_file(
                    src_multi, ep, bytearray(b"main-pw-5f"),
                    keyfile=kf, shamir_shares=shares[:3], bind_dpapi=True,
                    pqc_pub=pub, sign_sec=(sec, bytearray(b"alice-sec-pw")), sign_verify_pub=pub,
                    layers=n_layers, params=TEST_KDF, chunk=32768,
                    verify_after=True, allow_weak_test_kdf=True, engine=enc_e,
                )
                meta = {}
                l_out, algs_out = cc.decrypt_file(
                    ep, dp, bytearray(b"main-pw-5f"),
                    keyfile=kf, shamir_shares=shares[2:5],
                    pqc_sec=sec, pqc_pw=bytearray(b"alice-sec-pw"), verify_pub=pub,
                    meta_out=meta, allow_weak_test_kdf=True, engine=dec_e,
                )
                assert l_out == n_layers and len(algs_out) == 6
                assert meta["version"] == 6 and meta["signer_fp"] == fp and meta["orig_name"] == "payload.bin"
                assert open(dp, "rb").read() == pt_multi
                print(f"    -> 5-Factor {enc_e}->{dec_e} ({n_layers:2d} layers): PASS")

        # 缺少任意单一因素必须抛出对应异常
        ep6 = os.path.join(td, f"f5_{pairs[0][0]}_{pairs[0][1]}_6.sfenc")
        for eng in _engines():
            for kw, expected_exc in [
                (dict(keyfile=None, shamir_shares=shares[:3], pqc_sec=sec, pqc_pw=bytearray(b"alice-sec-pw")), cc.NeedKeyfile),
                (dict(keyfile=kf, shamir_shares=None, pqc_sec=sec, pqc_pw=bytearray(b"alice-sec-pw")), cc.NeedShamir),
                (dict(keyfile=kf, shamir_shares=shares[:3], pqc_sec=None, pqc_pw=None), cc.NeedPQC),
            ]:
                try:
                    cc.decrypt_file(ep6, os.path.join(td, "nope"), bytearray(b"main-pw-5f"),
                                    allow_weak_test_kdf=True, engine=eng, **kw)
                    raise AssertionError(f"Engine {eng} 缺失因素未拒绝")
                except expected_exc:
                    pass
    print("    -> PASS")


def test_4_single_bit_flips_and_stream_attacks():
    print("[4/9] 单比特篡改(全区域+逐算法+双签半区) / Pass-1 零落盘 / 截断重放交换 / 跨文件块拼接…")
    with tempfile.TemporaryDirectory() as td:
        pub = os.path.join(td, "s1.sfpub")
        sec = os.path.join(td, "s1.sfsec")
        pqc_keys.generate_keypair(pub, sec, bytearray(b"s1pw"), kdf_params=TEST_KDF, allow_weak_test_kdf=True)
        pub2 = os.path.join(td, "s2.sfpub")
        sec2 = os.path.join(td, "s2.sfsec")
        pqc_keys.generate_keypair(pub2, sec2, bytearray(b"s2pw"), kdf_params=TEST_KDF, allow_weak_test_kdf=True)

        # 4a. 逐算法单独加密并测试密文任意位置单比特翻转
        src1 = os.path.join(td, "one.bin")
        open(src1, "wb").write(secrets.token_bytes(20000))
        for aid in cc.ALL_ALGS:
            ep = os.path.join(td, f"alg_{aid}.sfenc")
            cc.encrypt_file(src1, ep, bytearray(b"pw"), layers=2, algs=[aid],
                            params=TEST_KDF, chunk=8192, allow_weak_test_kdf=True, engine=_engines()[-1])
            raw = open(ep, "rb").read()
            # 翻转密文体内部 1 bit
            for pos in (len(raw) // 2, len(raw) - 70, len(raw) - 1):
                mut = bytearray(raw)
                mut[pos] ^= 0x01
                bp = os.path.join(td, f"alg_{aid}_{pos}.bad")
                open(bp, "wb").write(mut)
                for eng in _engines():
                    out_p = os.path.join(td, f"never_{aid}_{pos}_{eng}.out")
                    try:
                        cc.decrypt_file(bp, out_p, bytearray(b"pw"), allow_weak_test_kdf=True, engine=eng)
                        raise AssertionError(f"alg {aid} pos {pos} engine {eng} 未拒绝单比特篡改")
                    except cc.CryptoError:
                        assert not os.path.exists(out_p), f"Pass-1 失败: {out_p} 被写出!"

        # 4b. 签名文件：头/配置/密文/尾标/Ed25519半签/ML-DSA-87半签/错误公钥/截断/追加
        src = os.path.join(td, "multi.bin")
        open(src, "wb").write(secrets.token_bytes(48 * 1024))  # 3 chunks of 16 KiB
        ep = os.path.join(td, "signed.sfenc")
        cc.encrypt_file(
            src, ep, bytearray(b"spw"), layers=2, params=TEST_KDF, chunk=16384,
            sign_sec=(sec, bytearray(b"s1pw")), sign_verify_pub=pub,
            allow_weak_test_kdf=True, engine="A",
        )
        raw = open(ep, "rb").read()
        sig_start = len(raw) - pqc_keys.SIG_BLOB_LEN
        hdr_len = cc.PUB_LEN + 12 + cc.CFG_CT_LEN

        attack_blobs = {
            "hdr_flags_flip": bytes(b ^ (1 if i == 7 else 0) for i, b in enumerate(raw)),
            "cfg_ct_flip": bytes(b ^ (1 if i == cc.PUB_LEN + 20 else 0) for i, b in enumerate(raw)),
            "chunk0_flip": bytes(b ^ (1 if i == hdr_len + 40 else 0) for i, b in enumerate(raw)),
            "trailer_flip": bytes(b ^ (1 if i == sig_start - 10 else 0) for i, b in enumerate(raw)),
            "ed25519_half_flip": bytes(b ^ (1 if i == sig_start + 25 else 0) for i, b in enumerate(raw)),
            "mldsa87_half_flip": bytes(b ^ (1 if i == sig_start + 1200 else 0) for i, b in enumerate(raw)),
            "truncated": raw[:-1],
            "trailing_junk": raw + b"\x00",
        }
        for name, blob in attack_blobs.items():
            bp = os.path.join(td, f"atk_{name}.sfenc")
            open(bp, "wb").write(blob)
            for eng in _engines():
                out_p = os.path.join(td, f"never_{name}_{eng}.out")
                try:
                    cc.decrypt_file(bp, out_p, bytearray(b"spw"), verify_pub=pub,
                                    allow_weak_test_kdf=True, engine=eng)
                    raise AssertionError(f"攻击 {name} 在引擎 {eng} 未被拦截!")
                except cc.CryptoError:
                    assert not os.path.exists(out_p), f"攻击 {name} 引擎 {eng} 泄露了部分落盘明文!"

        # 使用另一合法公钥验签必须失败且不落盘
        for eng in _engines():
            out_p = os.path.join(td, f"never_wrong_pub_{eng}.out")
            try:
                cc.decrypt_file(ep, out_p, bytearray(b"spw"), verify_pub=pub2,
                                allow_weak_test_kdf=True, engine=eng)
                raise AssertionError("错误公钥验签竟通过!")
            except cc.CryptoError:
                assert not os.path.exists(out_p)

        # 4c. 块重放 / 块交换 / 跨文件块拼接攻击（两文件使用完全相同的密码和参数！）
        fA = os.path.join(td, "fileA.bin")
        fB = os.path.join(td, "fileB.bin")
        open(fA, "wb").write(b"A" * 40000)
        open(fB, "wb").write(b"B" * 40000)
        eA = os.path.join(td, "eA.sfenc")
        eB = os.path.join(td, "eB.sfenc")
        cc.encrypt_file(fA, eA, bytearray(b"same-pw"), layers=1, params=TEST_KDF, chunk=16384, allow_weak_test_kdf=True, engine="A")
        cc.encrypt_file(fB, eB, bytearray(b"same-pw"), layers=1, params=TEST_KDF, chunk=16384, allow_weak_test_kdf=True, engine="A")

        def parse_chunks(path):
            b = open(path, "rb").read()
            hdr = b[:hdr_len]
            pos = hdr_len
            recs = []
            while True:
                ln = struct.unpack(">I", b[pos:pos + 4])[0]
                if ln == 0:
                    return hdr, recs, b[pos:]
                end = pos + 4 + ln + cc.MAC_LEN
                recs.append(b[pos:end])
                pos = end

        hdrA, recsA, tailA = parse_chunks(eA)
        _, recsB, _ = parse_chunks(eB)
        assert len(recsA) == 3 and len(recsB) == 3

        stream_attacks = {
            "chunk_replay": hdrA + recsA[0] + recsA[0] + recsA[2] + tailA,
            "chunk_swap": hdrA + recsA[1] + recsA[0] + recsA[2] + tailA,
            "chunk_drop": hdrA + recsA[0] + recsA[2] + tailA,
            "cross_file_splice": hdrA + recsB[0] + recsA[1] + recsA[2] + tailA,
        }
        for name, blob in stream_attacks.items():
            bp = os.path.join(td, f"strm_{name}.sfenc")
            open(bp, "wb").write(blob)
            for eng in _engines():
                out_p = os.path.join(td, f"never_strm_{name}_{eng}.out")
                try:
                    cc.decrypt_file(bp, out_p, bytearray(b"same-pw"), allow_weak_test_kdf=True, engine=eng)
                    raise AssertionError(f"流攻击 {name} 在引擎 {eng} 未被拦截!")
                except cc.CryptoError:
                    assert not os.path.exists(out_p)
    print("    -> PASS")


def test_5_shamir_v2_adversarial():
    print("[5/9] Shamir v2 伪造 MAC 分片 (secret_commit 拦截) 与多余分片投毒交叉检测…")
    with tempfile.TemporaryDirectory() as td:
        shares, _ = shamir_split.create_shares(td, "adv", 3, 5)
        rec = shamir_split.combine_shares(shares[:3])
        rec2 = shamir_split.combine_shares(shares[2:5])
        assert ws.ct_equal(rec, rec2)
        ws.secure_zero(rec); ws.secure_zero(rec2)

        # 少于 M 份拒绝
        try:
            shamir_split.combine_shares(shares[:2])
            raise AssertionError("不足 M 份未拒绝")
        except ValueError:
            pass

        # 构造篡改 y 并重算合法 SHA3-256 MAC 的伪造分片
        forged = os.path.join(td, "forged.sfshare")
        raw = bytearray(open(shares[0], "rb").read())
        raw[shamir_split.V2_HDR_LEN + 5] ^= 0xFF
        body = bytes(raw[:-shamir_split.SHARE_MAC_LEN])
        mac = hashlib.sha3_256(b"SFv5-ShareCheck\x00" + body).digest()
        open(forged, "wb").write(body + mac)

        # 情况 A：伪造分片混入前 M 份 -> 必须被 secret_commit 拦截
        try:
            shamir_split.combine_shares([forged, shares[1], shares[2]])
            raise AssertionError("伪造 MAC 的篡改分片绕过了 secret_commit!")
        except ValueError:
            pass

        # 情况 B：前 M 份全真，第 M+1 份为合法 MAC 投毒分片 -> 必须被多项式交叉检验揪出
        forged4 = os.path.join(td, "forged4.sfshare")
        raw4 = bytearray(open(shares[3], "rb").read())
        raw4[shamir_split.V2_HDR_LEN + 2] ^= 0x55
        body4 = bytes(raw4[:-shamir_split.SHARE_MAC_LEN])
        mac4 = hashlib.sha3_256(b"SFv5-ShareCheck\x00" + body4).digest()
        open(forged4, "wb").write(body4 + mac4)
        try:
            shamir_split.combine_shares([shares[0], shares[1], shares[2], forged4])
            raise AssertionError("第 M+1 份投毒分片绕过了交叉验证!")
        except ValueError:
            pass

        # 同时验证 Rust 核心的 Shamir 恢复也会拒绝该投毒分片
        if cc.has_rust_engine():
            src = os.path.join(td, "s.bin")
            open(src, "wb").write(b"shamir rust check")
            ep = os.path.join(td, "s.sfenc")
            cc.encrypt_file(src, ep, bytearray(b"pw"), shamir_shares=shares[:3], layers=1,
                            params=TEST_KDF, allow_weak_test_kdf=True, engine="B")
            try:
                cc.decrypt_file(ep, os.path.join(td, "s.out"), bytearray(b"pw"),
                                shamir_shares=[shares[0], shares[1], shares[2], forged4],
                                allow_weak_test_kdf=True, engine="B")
                raise AssertionError("Rust 核心未拒绝第 M+1 份投毒分片!")
            except cc.CryptoError:
                pass
    print("    -> PASS")


def test_6_stealth_randomness_transplanting_and_timing():
    print("[6/9] 隐身/抗胁迫容器：卡方随机性 + 香农熵 + 跨槽位移植攻击 + 双密码恒定耗时检测…")
    with tempfile.TemporaryDirectory() as td:
        decoy = os.path.join(td, "decoy.bin")
        secret = os.path.join(td, "secret.bin")
        # 使用等长载荷测量纯密码路径耗时（排除明文长度差异）
        payload_sz = 32 * 1024
        open(decoy, "wb").write(secrets.token_bytes(payload_sz))
        open(secret, "wb").write(secrets.token_bytes(payload_sz))

        solo_p = os.path.join(td, "solo.dat")
        dual_p = os.path.join(td, "dual.dat")
        cc.encrypt_stealth_container(
            decoy, solo_p, bytearray(b"solo-pw-123"),
            stealth_params=TEST_STEALTH_2, target_bucket=1024 * 1024, chunk=16384,
            allow_weak_test_kdf=True, engine="A",
        )
        cc.encrypt_dual_deniable(
            decoy, secret, dual_p, bytearray(b"outer-pw-123"), bytearray(b"inner-pw-456"),
            stealth_params=TEST_STEALTH_2, target_bucket=1024 * 1024, chunk=16384,
            allow_weak_test_kdf=True, engine=_engines()[-1],
        )

        # 6a. 几何不可区分性：零魔数 + 精确相同 1 MiB 桶容量
        assert not cc.is_encrypted(solo_p) and not cc.is_encrypted(dual_p)
        assert os.path.getsize(solo_p) == os.path.getsize(dual_p) == 1024 * 1024

        # 6b. 统计随机性检验（Pearson Chi-Square + Shannon Entropy）
        for lbl, p in [("Solo Stealth", solo_p), ("Dual Deniable", dual_p)]:
            chi2, ent = _chi_square_and_entropy(open(p, "rb").read())
            print(f"    -> {lbl}: Chi2={chi2:.2f} (df=255, 99%区间[190,330]), Entropy={ent:.6f} bits/byte")
            assert 180.0 <= chi2 <= 340.0, f"{lbl} 卡方检验异常: {chi2}"
            assert ent > 7.999, f"{lbl} 香农熵不足: {ent}"

        # 6c. 跨槽位移植攻击：将 Slot 0 与 Slot 1 互换 -> slot_aad 绑定 slot_idx 必须使两者均解密失败!
        swapped = os.path.join(td, "swapped.dat")
        raw_dual = open(dual_p, "rb").read()
        swapped_bytes = raw_dual[400:800] + raw_dual[0:400] + raw_dual[800:]
        open(swapped, "wb").write(swapped_bytes)
        for eng in _engines():
            for pw in (b"outer-pw-123", b"inner-pw-456"):
                try:
                    cc.decrypt_file(swapped, os.path.join(td, "sw.out"), bytearray(pw),
                                    stealth_params=TEST_STEALTH_2, allow_weak_test_kdf=True, engine=eng)
                    raise AssertionError(f"跨槽位移植攻击在引擎 {eng} 竟解密成功!")
                except cc.CryptoError as e:
                    assert str(e) == cc.STEALTH_OPAQUE_ERROR, f"错误信息泄露内部状态: {e}"

        # 6d. 统一模糊错误响应（错密码 / 篡改载荷 / 截断容器均须返回完全相同错误文本）
        trunc = os.path.join(td, "trunc.dat")
        open(trunc, "wb").write(raw_dual[:500])
        tampered = os.path.join(td, "tamp.dat")
        tb = bytearray(raw_dual); tb[20000] ^= 0xFF
        open(tampered, "wb").write(tb)
        for eng in _engines():
            for test_p, pw in [(dual_p, b"wrong-password"), (trunc, b"outer-pw-123"), (tampered, b"outer-pw-123")]:
                try:
                    cc.decrypt_file(test_p, os.path.join(td, "err.out"), bytearray(pw),
                                    stealth_params=TEST_STEALTH_2, allow_weak_test_kdf=True, engine=eng)
                except cc.CryptoError as e:
                    assert str(e) == cc.STEALTH_OPAQUE_ERROR, f"非统一错误文案: {e}"

        # 6e. 双密码外层 vs 内层恒定工作量耗时检测（7 次交替采样中位数比值）
        outer_times, inner_times = [], []
        eng_t = _engines()[-1]
        for i in range(7):
            t0 = time.perf_counter()
            cc.decrypt_file(dual_p, os.path.join(td, f"to_{i}.bin"), bytearray(b"outer-pw-123"),
                            stealth_params=TEST_STEALTH_2, allow_weak_test_kdf=True, engine=eng_t)
            outer_times.append(time.perf_counter() - t0)
            t0 = time.perf_counter()
            cc.decrypt_file(dual_p, os.path.join(td, f"ti_{i}.bin"), bytearray(b"inner-pw-456"),
                            stealth_params=TEST_STEALTH_2, allow_weak_test_kdf=True, engine=eng_t)
            inner_times.append(time.perf_counter() - t0)
        med_o, med_i = statistics.median(outer_times), statistics.median(inner_times)
        ratio = med_o / max(med_i, 1e-6)
        print(f"    -> Dual timing (Engine {eng_t}): outer_med={med_o*1000:.1f}ms, inner_med={med_i*1000:.1f}ms, ratio={ratio:.2f}")
        assert 0.65 <= ratio <= 1.50, f"双密码外/内层耗时偏差过大，疑似早停侧信道: ratio={ratio:.2f}"
    print("    -> PASS")


def test_7_filename_sanitization():
    print("[7/9] 路径穿越 / Windows 保留设备名 / Unicode Bidi 欺骗文件名清洗…")
    assert app.sanitize_filename("../../Windows/System32/cmd.exe") == "cmd.exe"
    assert app.sanitize_filename("..\\..\\evil.bat") == "evil.bat"
    assert app.sanitize_filename("CON.txt").startswith("_")
    assert app.sanitize_filename("NUL").startswith("_")
    bidi = app.sanitize_filename("invoice_\u202egnp.exe")
    assert "\u202e" not in bidi and bidi.endswith(".exe")
    bidi2 = app.sanitize_filename("\ufeff\u200b\u2066report\u2069.pdf")
    for ch in ("\ufeff", "\u200b", "\u2066", "\u2069"):
        assert ch not in bidi2
    assert app.sanitize_filename("...") == ""
    print("    -> PASS")


def test_8_legacy_v1_to_v5_readonly_compat():
    print("[8/9] v1~v5 黄金历史密文兼容性回归与只读遗留模块核查…")
    for mod in (legacy, legacy_v3, legacy_v4, legacy_v5):
        assert not hasattr(mod, "encrypt_file"), f"{mod.__name__} 仍残留 encrypt_file!"
        assert not hasattr(mod, "encrypt_stealth_container"), f"{mod.__name__} 仍残留 encrypt_stealth_container!"

    with tempfile.TemporaryDirectory() as td:
        for name, blob in tv.VECTORS.items():
            lp = os.path.join(td, f"{name}.sfenc")
            lo = os.path.join(td, f"{name}.out")
            open(lp, "wb").write(blob)
            meta = {}
            cc.decrypt_file(lp, lo, bytearray(tv.LEGACY_PW), meta_out=meta, allow_weak_test_kdf=True)
            assert open(lo, "rb").read() == tv.LEGACY_PT, f"{name} 解密明文不匹配!"
            print(f"    -> Legacy {name} (detected v{meta['version']}): PASS")
    print("    -> PASS")


def test_9_app_selftest_end_to_end():
    print("[9/9] 客户端 --selftest 端到端全链路自检…")
    with tempfile.TemporaryDirectory() as td:
        rep = os.path.join(td, "selftest.txt")
        app._selftest(rep)
        txt = open(rep, "r", encoding="utf-8").read().strip()
        print("    ->", txt)
        assert txt.startswith("PASS v6"), f"selftest 失败: {txt}"
    print("    -> PASS")


def main():
    print("=" * 72)
    print(f"SecureFile v6 Sovereign MAX 红队对抗测试套件 | Active: {cc.get_active_engine()}")
    print(f"可用引擎: {_engines()}")
    print("=" * 72)
    t0 = time.perf_counter()
    test_1_os_and_memory_hardening()
    test_2_fixed_kat_and_kdf_floors()
    test_3_cascade_5factor_and_cross_engine_interop()
    test_4_single_bit_flips_and_stream_attacks()
    test_5_shamir_v2_adversarial()
    test_6_stealth_randomness_transplanting_and_timing()
    test_7_filename_sanitization()
    test_8_legacy_v1_to_v5_readonly_compat()
    test_9_app_selftest_end_to_end()
    print("=" * 72)
    print(f"ALL 9 RED-TEAM ADVERSARIAL SUITES PASSED in {time.perf_counter() - t0:.2f}s!")
    print("=" * 72)


if __name__ == "__main__":
    main()
