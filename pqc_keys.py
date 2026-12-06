"""
混合后量子非对称密钥模块 v2 (ML-KEM-1024 + X25519 & ML-DSA-87 + Ed25519)
  - 抗量子混合密钥封装：NIST FIPS 203 ML-KEM-1024 + RFC 7748 X25519，
    经标准 Transcript-Bound HKDF-SHA3-512 组合器派生 64B 锁定共享密钥（显式拒绝 X25519 全零点）。
  - 混合抗量子双签名：RFC 8032 Ed25519 + NIST FIPS 204 ML-DSA-87（Category 5），
    签发与验证均要求经典签名与抗量子签名同时通过。
  - 私钥文件 (.sfsec v2) 采用 Argon2id + scrypt + PBKDF2-HMAC-SHA3-512 三重 KDF + AES-256-GCM-SIV 封装，
    无生产环境低强度降级标记；全部指纹与摘要比较严格恒定时间。
  - 保留对 v1 (SFPUB\x01 / SFSEC\x01) 旧密钥的只读解封装与验签兼容。
"""

import hashlib
import os
import secrets
import struct

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey, MLDSA87PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import win_security as ws

MAGIC_PUB_V1 = b"SFPUB\x01"
MAGIC_SEC_V1 = b"SFSEC\x01"
MAGIC_PUB_V2 = b"SFPUB\x02"
MAGIC_SEC_V2 = b"SFSEC\x02"
PUB_EXT = ".sfpub"
SEC_EXT = ".sfsec"

MLKEM_PK_LEN = 1568
MLKEM_CT_LEN = 1568
MLKEM_SEED_LEN = 64
X25519_LEN = 32
ED25519_LEN = 32
MLDSA_PK_LEN = 2592
MLDSA_SEED_LEN = 32
MLDSA_SIG_LEN = 4627
KEY_ID_LEN = 16

# ---- v1 布局（仅用于兼容 legacy_v5）----
V1_PUB_BODY_FMT = f">6s{KEY_ID_LEN}s{MLKEM_PK_LEN}s{X25519_LEN}s{ED25519_LEN}s"
V1_PUB_BODY_LEN = struct.calcsize(V1_PUB_BODY_FMT)   # 1654
V1_PUB_TOTAL_LEN = V1_PUB_BODY_LEN + 32              # 1686
V1_SEC_AAD_FMT = f">6sB{KEY_ID_LEN}s32s{MLKEM_PK_LEN}s{X25519_LEN}s{ED25519_LEN}s"
V1_SEC_AAD_LEN = struct.calcsize(V1_SEC_AAD_FMT)     # 1687
V1_SEC_PT_LEN = MLKEM_SEED_LEN + X25519_LEN + ED25519_LEN  # 128
V1_SEC_CT_LEN = V1_SEC_PT_LEN + 16                   # 144

# ---- v2 布局（SFENC v6 混合后量子完整密钥对）----
V2_PUB_BODY_FMT = f">6s{KEY_ID_LEN}s{MLKEM_PK_LEN}s{X25519_LEN}s{ED25519_LEN}s{MLDSA_PK_LEN}s"
V2_PUB_BODY_LEN = struct.calcsize(V2_PUB_BODY_FMT)   # 4246
V2_PUB_TOTAL_LEN = V2_PUB_BODY_LEN + 64              # 4310 (SHA3-512 校验)

# magic(6) | scrypt_log_n(1) | argon_t(4) | argon_m_kib(4) | pbkdf2_iters(4) | argon_p(1) | key_id(16) | salt(32) | 4 PKs
V2_SEC_AAD_FMT = f">6sBIIIB{KEY_ID_LEN}s32s{MLKEM_PK_LEN}s{X25519_LEN}s{ED25519_LEN}s{MLDSA_PK_LEN}s"
V2_SEC_AAD_LEN = struct.calcsize(V2_SEC_AAD_FMT)     # 4292
V2_SEC_PT_LEN = MLKEM_SEED_LEN + X25519_LEN + ED25519_LEN + MLDSA_SEED_LEN  # 160
V2_SEC_CT_LEN = V2_SEC_PT_LEN + 16                   # 176

KEM_BLOB_LEN = KEY_ID_LEN + MLKEM_CT_LEN + X25519_LEN               # 1616
SIG_BLOB_LEN_V1 = KEY_ID_LEN + 64                                   # 80 (legacy v5)
SIG_BLOB_LEN = KEY_ID_LEN + 64 + MLDSA_SIG_LEN                      # 4707 (v6 Ed25519 + ML-DSA-87)

# 生产私钥保护默认与下限参数
SEC_DEFAULT_KDF = (3, 256 * 1024, 4, 16, 100_000)
SEC_MIN_M_KIB = 64 * 1024
SEC_MIN_SCRYPT_LOG_N = 15
SEC_MIN_PBKDF2 = 100_000


def _fmt_fp(key_id: bytes) -> str:
    hx = key_id[:8].hex().upper()
    return f"{hx[0:4]}-{hx[4:8]}-{hx[8:12]}-{hx[12:16]}"


def _compute_key_id_v1(mlkem_pk: bytes, x25519_pk: bytes, ed25519_pk: bytes) -> bytes:
    return hashlib.sha3_256(b"SFv5-KeyID\x00" + mlkem_pk + x25519_pk + ed25519_pk).digest()[:KEY_ID_LEN]


def _compute_key_id_v2(mlkem_pk: bytes, x25519_pk: bytes, ed25519_pk: bytes, mldsa_pk: bytes) -> bytes:
    return hashlib.sha3_512(
        b"SFv6-KeyID\x00" + mlkem_pk + x25519_pk + ed25519_pk + mldsa_pk
    ).digest()[:KEY_ID_LEN]


def _hkdf_sha3_locked(ikm, salt: bytes, info: bytes, n: int) -> bytearray:
    raw = HKDF(algorithm=hashes.SHA3_512(), length=n, salt=salt, info=info).derive(memoryview(ikm))
    return ws.make_locked(raw)


def _derive_sec_key_v1(password: bytearray, salt: bytes, fast_kdf: bool) -> bytearray:
    ws.lock_bytearray(password)
    t, m, p, sn = (1, 8192, 1, 1 << 12) if fast_kdf else (3, 256 * 1024, 4, 1 << 16)
    a_salt = hashlib.sha256(b"SFv5-sec-argon2" + salt).digest()
    s_salt = hashlib.sha256(b"SFv5-sec-scrypt" + salt).digest()
    a_out = s_out = comb = None
    try:
        a_out = ws.make_locked(hash_secret_raw(bytes(password), a_salt, t, m, p, 32, Type.ID))
        s_out = ws.make_locked(Scrypt(salt=s_salt, length=32, n=sn, r=8, p=1).derive(memoryview(password)))
        comb = bytearray(64)
        ws.lock_bytearray(comb)
        comb[:32] = a_out
        comb[32:] = s_out
        raw_k = HKDF(algorithm=hashes.SHA512(), length=32, salt=salt, info=b"SFv5 sec wrap").derive(memoryview(comb))
        return ws.make_locked(raw_k)
    finally:
        ws.secure_zero(a_out)
        ws.secure_zero(s_out)
        ws.secure_zero(comb)


def _derive_sec_key_v2(password: bytearray, salt: bytes, aad: bytes,
                       t: int, m: int, p: int, scrypt_log_n: int, pbkdf2_iters: int) -> bytearray:
    """三重异构 KDF (Argon2id -> scrypt -> PBKDF2-SHA3-512) 派生私钥封装密钥。"""
    ws.lock_bytearray(password)
    a_salt = hashlib.sha3_512(b"SFv6-SecArgon2\x00" + salt).digest()[:32]
    s_salt = hashlib.sha3_512(b"SFv6-SecScrypt\x00" + salt).digest()[:32]
    p_salt = hashlib.sha3_512(b"SFv6-SecPBKDF2\x00" + salt).digest()[:32]
    pw_commit = ws.make_locked(hashlib.sha3_512(b"SFv6-SecPW\x00" + memoryview(password)).digest())
    a_out = s_in = s_out = p_in = p_out = comb = None
    try:
        a_out = ws.make_locked(hash_secret_raw(bytes(password), a_salt, t, m, p, 64, Type.ID))
        s_in = _hkdf_sha3_locked(a_out + pw_commit, s_salt, b"SFv6-SecScryptIn", 64)
        s_out = ws.make_locked(Scrypt(salt=s_salt, length=64, n=1 << scrypt_log_n, r=8, p=1).derive(memoryview(s_in)))
        p_in = _hkdf_sha3_locked(a_out + s_out + pw_commit, p_salt, b"SFv6-SecPBKDF2In", 64)
        p_out = ws.make_locked(
            PBKDF2HMAC(algorithm=hashes.SHA3_512(), length=64, salt=p_salt, iterations=pbkdf2_iters).derive(memoryview(p_in))
        )
        comb = bytearray(64 * 4)
        ws.lock_bytearray(comb)
        comb[0:64] = a_out
        comb[64:128] = s_out
        comb[128:192] = p_out
        comb[192:256] = pw_commit
        aad_h = hashlib.sha3_512(aad).digest()
        return _hkdf_sha3_locked(comb, salt, b"SFv6-SecWrap\x00" + aad_h, 32)
    finally:
        for b in (pw_commit, a_out, s_in, s_out, p_in, p_out, comb):
            ws.secure_zero(b)


def generate_keypair(pub_path: str, sec_path: str, password: bytearray,
                     kdf_params=None, allow_weak_test_kdf: bool = False) -> str:
    """生成 v2 混合后量子完整密钥对 (ML-KEM-1024 + X25519 + Ed25519 + ML-DSA-87)。"""
    if not password:
        raise ValueError("私钥保护密码不能为空")
    ws.lock_bytearray(password)
    t, m, p, scrypt_log_n, pbkdf2_iters = kdf_params or SEC_DEFAULT_KDF
    if not allow_weak_test_kdf:
        if m < SEC_MIN_M_KIB or scrypt_log_n < SEC_MIN_SCRYPT_LOG_N or pbkdf2_iters < SEC_MIN_PBKDF2:
            raise ValueError("私钥 KDF 参数低于生产安全下限")

    ml_sk = MLKEM1024PrivateKey.generate()
    ml_pk = ml_sk.public_key().public_bytes_raw()
    x_sk = X25519PrivateKey.generate()
    x_pk = x_sk.public_key().public_bytes_raw()
    ed_sk = Ed25519PrivateKey.generate()
    ed_pk = ed_sk.public_key().public_bytes_raw()
    dsa_sk = MLDSA87PrivateKey.generate()
    dsa_pk = dsa_sk.public_key().public_bytes_raw()

    key_id = _compute_key_id_v2(ml_pk, x_pk, ed_pk, dsa_pk)
    pub_body = struct.pack(V2_PUB_BODY_FMT, MAGIC_PUB_V2, key_id, ml_pk, x_pk, ed_pk, dsa_pk)
    pub_chk = hashlib.sha3_512(b"SFv6-PubCheck\x00" + pub_body).digest()

    salt = secrets.token_bytes(32)
    aad = struct.pack(
        V2_SEC_AAD_FMT, MAGIC_SEC_V2, scrypt_log_n, t, m, pbkdf2_iters, p,
        key_id, salt, ml_pk, x_pk, ed_pk, dsa_pk
    )
    nonce = secrets.token_bytes(12)

    pt = bytearray(V2_SEC_PT_LEN)
    ws.lock_bytearray(pt)
    wrap_k = None
    try:
        pt[0:64] = ml_sk.private_bytes_raw()
        pt[64:96] = x_sk.private_bytes_raw()
        pt[96:128] = ed_sk.private_bytes_raw()
        pt[128:160] = dsa_sk.private_bytes_raw()
        wrap_k = _derive_sec_key_v2(password, salt, aad, t, m, p, scrypt_log_n, pbkdf2_iters)
        ct = AESGCMSIV(wrap_k).encrypt(nonce, pt, aad)

        pub_tmp = pub_path + "." + secrets.token_hex(6) + ".part"
        sec_tmp = sec_path + "." + secrets.token_hex(6) + ".part"
        try:
            with open(pub_tmp, "wb") as fp:
                fp.write(pub_body + pub_chk)
                fp.flush()
                os.fsync(fp.fileno())
            with open(sec_tmp, "wb") as fs:
                fs.write(aad + nonce + ct)
                fs.flush()
                os.fsync(fs.fileno())
            os.replace(pub_tmp, pub_path)
            os.replace(sec_tmp, sec_path)
        except Exception:
            ws.shred_file(pub_tmp, passes=1)
            ws.shred_file(sec_tmp, passes=1)
            raise
        return _fmt_fp(key_id)
    finally:
        ws.secure_zero(pt)
        ws.secure_zero(wrap_k)
        ws.secure_zero(password)


def _read_pubkey(pub_path: str):
    with open(pub_path, "rb") as f:
        raw = f.read(V2_PUB_TOTAL_LEN + 1)
    if len(raw) >= 6 and raw[:6] == MAGIC_PUB_V2:
        if len(raw) != V2_PUB_TOTAL_LEN:
            raise ValueError("v2 公钥文件长度无效")
        body = raw[:V2_PUB_BODY_LEN]
        chk = raw[V2_PUB_BODY_LEN:]
        if not ws.ct_equal(hashlib.sha3_512(b"SFv6-PubCheck\x00" + body).digest(), chk):
            raise ValueError("公钥文件 SHA3-512 完整性校验失败（可能已被篡改）")
        _, key_id, mlkem_pk, x25519_pk, ed25519_pk, mldsa_pk = struct.unpack(V2_PUB_BODY_FMT, body)
        if not ws.ct_equal(_compute_key_id_v2(mlkem_pk, x25519_pk, ed25519_pk, mldsa_pk), key_id):
            raise ValueError("公钥指纹自检失败")
        return 2, key_id, mlkem_pk, x25519_pk, ed25519_pk, mldsa_pk

    if len(raw) == V1_PUB_TOTAL_LEN and raw[:6] == MAGIC_PUB_V1:
        body = raw[:V1_PUB_BODY_LEN]
        chk = raw[V1_PUB_BODY_LEN:]
        if not ws.ct_equal(hashlib.sha3_256(b"SFv5-PubCheck\x00" + body).digest(), chk):
            raise ValueError("v1 公钥文件完整性校验失败")
        _, key_id, mlkem_pk, x25519_pk, ed25519_pk = struct.unpack(V1_PUB_BODY_FMT, body)
        if not ws.ct_equal(_compute_key_id_v1(mlkem_pk, x25519_pk, ed25519_pk), key_id):
            raise ValueError("v1 公钥指纹自检失败")
        return 1, key_id, mlkem_pk, x25519_pk, ed25519_pk, None

    raise ValueError("不是有效的 SecureFile 公钥文件")


def _read_seckey_header(sec_path: str):
    with open(sec_path, "rb") as f:
        raw = f.read(V2_SEC_AAD_LEN + 12 + V2_SEC_CT_LEN + 1)
    if len(raw) >= 6 and raw[:6] == MAGIC_SEC_V2:
        if len(raw) != V2_SEC_AAD_LEN + 12 + V2_SEC_CT_LEN:
            raise ValueError("v2 私钥文件长度无效")
        aad = raw[:V2_SEC_AAD_LEN]
        nonce = raw[V2_SEC_AAD_LEN:V2_SEC_AAD_LEN + 12]
        ct = raw[V2_SEC_AAD_LEN + 12:]
        _, scrypt_log_n, t, m, pbkdf2_iters, p, key_id, salt, ml_pk, x_pk, ed_pk, dsa_pk = struct.unpack(
            V2_SEC_AAD_FMT, aad
        )
        if not ws.ct_equal(_compute_key_id_v2(ml_pk, x_pk, ed_pk, dsa_pk), key_id):
            raise ValueError("v2 私钥公钥指纹校验失败")
        return {
            "ver": 2, "key_id": key_id, "salt": salt,
            "kdf": (t, m, p, scrypt_log_n, pbkdf2_iters),
            "mlkem_pk": ml_pk, "x25519_pk": x_pk, "ed25519_pk": ed_pk, "mldsa_pk": dsa_pk,
            "aad": aad, "nonce": nonce, "ct": ct,
        }

    if len(raw) == V1_SEC_AAD_LEN + 12 + V1_SEC_CT_LEN and raw[:6] == MAGIC_SEC_V1:
        aad = raw[:V1_SEC_AAD_LEN]
        nonce = raw[V1_SEC_AAD_LEN:V1_SEC_AAD_LEN + 12]
        ct = raw[V1_SEC_AAD_LEN + 12:]
        _, flags, key_id, salt, ml_pk, x_pk, ed_pk = struct.unpack(V1_SEC_AAD_FMT, aad)
        if not ws.ct_equal(_compute_key_id_v1(ml_pk, x_pk, ed_pk), key_id):
            raise ValueError("v1 私钥公钥指纹校验失败")
        return {
            "ver": 1, "flags": flags, "key_id": key_id, "salt": salt,
            "mlkem_pk": ml_pk, "x25519_pk": x_pk, "ed25519_pk": ed_pk, "mldsa_pk": None,
            "aad": aad, "nonce": nonce, "ct": ct,
        }

    raise ValueError("不是有效的 SecureFile 私钥文件")


def inspect_pubkey(pub_path: str) -> dict:
    ver, key_id, _, _, _, mldsa_pk = _read_pubkey(pub_path)
    return {"version": ver, "key_id_hex": _fmt_fp(key_id), "has_mldsa87": mldsa_pk is not None}


def inspect_seckey(sec_path: str) -> dict:
    info = _read_seckey_header(sec_path)
    return {"version": info["ver"], "key_id_hex": _fmt_fp(info["key_id"]), "has_mldsa87": info["mldsa_pk"] is not None}


def _unlock_seckey(sec_path: str, sec_password: bytearray, allow_weak_test_kdf: bool = False):
    if not sec_password:
        raise ValueError("请输入私钥保护密码")
    info = _read_seckey_header(sec_path)
    if info["ver"] == 2:
        t, m, p, scrypt_log_n, pbkdf2_iters = info["kdf"]
        if not allow_weak_test_kdf:
            if m < SEC_MIN_M_KIB or scrypt_log_n < SEC_MIN_SCRYPT_LOG_N or pbkdf2_iters < SEC_MIN_PBKDF2:
                raise ValueError("私钥文件 KDF 参数低于安全下限，拒绝解封")
        if not (1 <= t <= 64 and 8192 <= m <= 4 * 1024 * 1024 and 1 <= p <= 64
                and 10 <= scrypt_log_n <= 20 and 100 <= pbkdf2_iters <= 10_000_000):
            raise ValueError("私钥文件 KDF 参数越界")
        wrap_k = _derive_sec_key_v2(sec_password, info["salt"], info["aad"], t, m, p, scrypt_log_n, pbkdf2_iters)
        expect_len = V2_SEC_PT_LEN
    else:
        wrap_k = _derive_sec_key_v1(sec_password, info["salt"], bool(info["flags"] & 0x01))
        expect_len = V1_SEC_PT_LEN

    try:
        try:
            pt = AESGCMSIV(wrap_k).decrypt(info["nonce"], info["ct"], info["aad"])
        except InvalidTag:
            raise ValueError("私钥保护密码错误，或私钥文件已被篡改")
        if len(pt) != expect_len:
            raise ValueError("私钥明文长度异常")
        return info, ws.make_locked(pt)
    finally:
        ws.secure_zero(wrap_k)


# ======================================================== Transcript-Bound Hybrid KEM Combiner
def _kem_combiner_v2(ss_pq: bytes, ss_cl: bytes, ct_pq: bytes, eph_pk: bytes,
                     mlkem_pk: bytes, x25519_pk: bytes, key_id: bytes) -> bytearray:
    """SPEC.md §6.3 标准 Transcript-Bound HKDF-SHA3-512 混合 KEM 组合器。"""
    if len(ss_pq) != 32 or len(ss_cl) != 32 or ws.ct_equal(ss_cl, bytes(32)):
        raise ValueError("混合 KEM 共享秘密异常（检测到非法全零点或长度不符）")
    tr = hashlib.sha3_512(b"SFv6-KEM-Transcript\x00")
    for item in (ct_pq, eph_pk, mlkem_pk, x25519_pk, key_id):
        tr.update(struct.pack(">I", len(item)))
        tr.update(item)
    salt = tr.digest()
    ikm = bytearray(64)
    ws.lock_bytearray(ikm)
    try:
        ikm[:32] = ss_pq
        ikm[32:] = ss_cl
        return _hkdf_sha3_locked(ikm, salt, b"SFv6-HybridKEM-MLKEM1024-X25519", 64)
    finally:
        ws.secure_zero(ikm)


def hybrid_encapsulate(pub_path: str, protocol_ver: int = 6):
    """封装生成 64B 混合抗量子共享密钥与 1616B KEM 载荷。"""
    ver, key_id, mlkem_pk, x25519_pk, _, _ = _read_pubkey(pub_path)
    if protocol_ver >= 6 and ver < 2:
        raise ValueError("v6 加密要求使用 v2 混合后量子公钥（请用密钥工坊重新生成含 ML-DSA-87 的密钥对）")
    ml_pub = MLKEM1024PublicKey.from_public_bytes(mlkem_pk)
    ss_pq, ct_pq = ml_pub.encapsulate()

    eph_sk = X25519PrivateKey.generate()
    eph_pk = eph_sk.public_key().public_bytes_raw()
    ss_cl = eph_sk.exchange(X25519PublicKey.from_public_bytes(x25519_pk))

    kem_blob = key_id + ct_pq + eph_pk
    if protocol_ver >= 6:
        return _kem_combiner_v2(ss_pq, ss_cl, ct_pq, eph_pk, mlkem_pk, x25519_pk, key_id), kem_blob
    # legacy v5 兼容路径
    raw_ss = hashlib.sha3_512(
        b"SFv5-Hybrid-PQC-KEM\x00" + ss_pq + ss_cl + ct_pq + eph_pk + x25519_pk
        + hashlib.sha3_512(mlkem_pk).digest()
    ).digest()
    return ws.make_locked(raw_ss), kem_blob


def hybrid_decapsulate(sec_path: str, sec_password: bytearray, kem_blob: bytes,
                       protocol_ver: int = 5, allow_weak_test_kdf: bool = False) -> bytearray:
    """解封装混合 KEM；先恒定时间校验密钥指纹，防止无效 KDF 运算。"""
    if len(kem_blob) != KEM_BLOB_LEN:
        raise ValueError("混合密钥封装数据长度异常")
    target_kid = kem_blob[:KEY_ID_LEN]
    ct_pq = kem_blob[KEY_ID_LEN:KEY_ID_LEN + MLKEM_CT_LEN]
    eph_pk = kem_blob[KEY_ID_LEN + MLKEM_CT_LEN:]

    hdr = _read_seckey_header(sec_path)
    if not ws.ct_equal(hdr["key_id"], target_kid):
        raise ValueError("后量子私钥与加密文件不匹配（密钥指纹不一致）")

    info, pt = _unlock_seckey(sec_path, sec_password, allow_weak_test_kdf=allow_weak_test_kdf)
    try:
        ml_sk = MLKEM1024PrivateKey.from_seed_bytes(memoryview(pt)[:MLKEM_SEED_LEN])
        x_sk = X25519PrivateKey.from_private_bytes(memoryview(pt)[MLKEM_SEED_LEN:MLKEM_SEED_LEN + X25519_LEN])
        ss_pq = ml_sk.decapsulate(ct_pq)
        ss_cl = x_sk.exchange(X25519PublicKey.from_public_bytes(eph_pk))
        if protocol_ver >= 6:
            return _kem_combiner_v2(
                ss_pq, ss_cl, ct_pq, eph_pk, info["mlkem_pk"], info["x25519_pk"], info["key_id"]
            )
        raw_ss = hashlib.sha3_512(
            b"SFv5-Hybrid-PQC-KEM\x00" + ss_pq + ss_cl + ct_pq + eph_pk + info["x25519_pk"]
            + hashlib.sha3_512(info["mlkem_pk"]).digest()
        ).digest()
        return ws.make_locked(raw_ss)
    finally:
        ws.secure_zero(pt)


# ======================================================== 混合抗量子双签名 (Ed25519 + ML-DSA-87)
def sign_digest_v2(sec_path: str, sec_password: bytearray, digest64: bytes,
                   allow_weak_test_kdf: bool = False) -> bytes:
    """使用 Ed25519 + ML-DSA-87 执行混合双签名，返回 4707B 签名块。"""
    if len(digest64) != 64:
        raise ValueError("签名摘要长度必须为 64 字节")
    info, pt = _unlock_seckey(sec_path, sec_password, allow_weak_test_kdf=allow_weak_test_kdf)
    try:
        if info["ver"] < 2:
            raise ValueError("该私钥为旧版 v1 格式（缺少 ML-DSA-87 抗量子签名密钥），请生成新版密钥对")
        msg = b"SFv6-HybridSig\x00" + info["key_id"] + digest64
        ed_sk = Ed25519PrivateKey.from_private_bytes(memoryview(pt)[96:128])
        dsa_sk = MLDSA87PrivateKey.from_seed_bytes(memoryview(pt)[128:160])
        sig_ed = ed_sk.sign(msg)
        sig_dsa = dsa_sk.sign(msg)
        if len(sig_ed) != 64 or len(sig_dsa) != MLDSA_SIG_LEN:
            raise ValueError("混合签名输出长度异常")
        return info["key_id"] + sig_ed + sig_dsa
    finally:
        ws.secure_zero(pt)


def verify_digest_v2(pub_path: str, sig_blob: bytes, digest64: bytes) -> str:
    """严格同时校验 Ed25519 与 ML-DSA-87 双签，任意一个失败立即拒绝。"""
    if len(sig_blob) != SIG_BLOB_LEN or len(digest64) != 64:
        raise ValueError("混合数字签名格式或长度无效")
    ver, key_id, _, _, ed25519_pk, mldsa_pk = _read_pubkey(pub_path)
    if ver < 2 or mldsa_pk is None:
        raise ValueError("公钥文件缺少 ML-DSA-87 抗量子验签公钥")
    if not ws.ct_equal(sig_blob[:KEY_ID_LEN], key_id):
        raise ValueError("签名公钥指纹与文件内发送方签名不匹配")
    msg = b"SFv6-HybridSig\x00" + key_id + digest64
    sig_ed = sig_blob[KEY_ID_LEN:KEY_ID_LEN + 64]
    sig_dsa = sig_blob[KEY_ID_LEN + 64:]
    try:
        Ed25519PublicKey.from_public_bytes(ed25519_pk).verify(sig_ed, msg)
        MLDSA87PublicKey.from_public_bytes(mldsa_pk).verify(sig_dsa, msg)
    except InvalidSignature:
        raise ValueError("混合抗量子双签名（Ed25519 + ML-DSA-87）校验失败：身份伪造或文件被篡改")
    return _fmt_fp(key_id)


# ---- legacy v5 单签验签兼容接口 ----
def verify_digest(pub_path: str, sig_blob: bytes, digest64: bytes) -> str:
    if len(sig_blob) != SIG_BLOB_LEN_V1 or len(digest64) != 64:
        raise ValueError("数字签名格式或长度无效")
    _, key_id, _, _, ed25519_pk, _ = _read_pubkey(pub_path)
    if not ws.ct_equal(sig_blob[:KEY_ID_LEN], key_id):
        raise ValueError("签名公钥指纹与文件内发送方签名不匹配")
    try:
        Ed25519PublicKey.from_public_bytes(ed25519_pk).verify(
            sig_blob[KEY_ID_LEN:], b"SFv5-SenderSig\x00" + digest64
        )
    except InvalidSignature:
        raise ValueError("Ed25519 数字签名校验失败（发送方身份无效或文件已被篡改）")
    return _fmt_fp(key_id)
