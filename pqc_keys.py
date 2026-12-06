"""
混合后量子非对称密钥模块 (ML-KEM-1024 + X25519 + Ed25519)
  - 密钥封装（抗量子 + 经典双重保障）：NIST FIPS 203 ML-KEM-1024 (NIST Level 5) ⊕ X25519
    即使未来大型量子计算机攻破椭圆曲线，ML-KEM-1024 仍保护会话密钥；
    即使格密码出现未知数学突破，X25519 仍然保护会话密钥。
  - 数字签名防掉包/防冒充：Ed25519
  - 私钥文件 (.sfsec) 使用 Argon2id + scrypt 融合 KDF + AES-256-GCM-SIV 加密保护
"""

import hashlib
import os
import secrets
import struct

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey, MLKEM1024PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCMSIV
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import win_security as ws

MAGIC_PUB = b"SFPUB\x01"
MAGIC_SEC = b"SFSEC\x01"
PUB_EXT = ".sfpub"
SEC_EXT = ".sfsec"

MLKEM_PK_LEN = 1568
MLKEM_CT_LEN = 1568
MLKEM_SEED_LEN = 64
X25519_LEN = 32
ED25519_LEN = 32
KEY_ID_LEN = 16

PUB_BODY_FMT = f">6s{KEY_ID_LEN}s{MLKEM_PK_LEN}s{X25519_LEN}s{ED25519_LEN}s"
PUB_BODY_LEN = struct.calcsize(PUB_BODY_FMT)   # 1654
PUB_TOTAL_LEN = PUB_BODY_LEN + 32              # 1686

SEC_AAD_FMT = f">6sB{KEY_ID_LEN}s32s{MLKEM_PK_LEN}s{X25519_LEN}s{ED25519_LEN}s"
SEC_AAD_LEN = struct.calcsize(SEC_AAD_FMT)     # 1687
SEC_PT_LEN = MLKEM_SEED_LEN + X25519_LEN + ED25519_LEN  # 128
SEC_CT_LEN = SEC_PT_LEN + 16                   # 144

KEM_BLOB_LEN = KEY_ID_LEN + MLKEM_CT_LEN + X25519_LEN   # 1616
SIG_BLOB_LEN = KEY_ID_LEN + 64                          # 80

FLAG_FAST_KDF = 0x01


def _fmt_fp(key_id: bytes) -> str:
    hx = key_id[:8].hex().upper()
    return f"{hx[0:4]}-{hx[4:8]}-{hx[8:12]}-{hx[12:16]}"


def _compute_key_id(mlkem_pk: bytes, x25519_pk: bytes, ed25519_pk: bytes) -> bytes:
    return hashlib.sha3_256(b"SFv5-KeyID\x00" + mlkem_pk + x25519_pk + ed25519_pk).digest()[:KEY_ID_LEN]


def _derive_sec_key(password: bytearray, salt: bytes, fast_kdf: bool) -> bytearray:
    ws.lock_bytearray(password)
    if fast_kdf:
        t, m, p, sn = 1, 8192, 1, 1 << 12
    else:
        t, m, p, sn = 3, 256 * 1024, 4, 1 << 16

    a_salt = hashlib.sha256(b"SFv5-sec-argon2" + salt).digest()
    s_salt = hashlib.sha256(b"SFv5-sec-scrypt" + salt).digest()
    a_out = None
    s_out = None
    comb = None
    try:
        a_out = ws.make_locked(hash_secret_raw(bytes(password), a_salt, t, m, p, 32, Type.ID))
        s_out = ws.make_locked(Scrypt(salt=s_salt, length=32, n=sn, r=8, p=1).derive(bytes(password)))
        comb = bytearray(64)
        ws.lock_bytearray(comb)
        comb[:32] = a_out
        comb[32:] = s_out
        raw_k = HKDF(algorithm=hashes.SHA512(), length=32, salt=salt, info=b"SFv5 sec wrap").derive(bytes(comb))
        return ws.make_locked(raw_k)
    finally:
        ws.secure_zero(a_out)
        ws.secure_zero(s_out)
        ws.secure_zero(comb)


def generate_keypair(pub_path: str, sec_path: str, password: bytearray, fast_kdf: bool = False) -> str:
    """生成 ML-KEM-1024 + X25519 + Ed25519 混合密钥对，返回 16 进制指纹。"""
    if not password:
        raise ValueError("私钥保护密码不能为空")
    ws.lock_bytearray(password)

    ml_sk = MLKEM1024PrivateKey.generate()
    ml_pk_bytes = ml_sk.public_key().public_bytes_raw()
    x_sk = X25519PrivateKey.generate()
    x_pk_bytes = x_sk.public_key().public_bytes_raw()
    ed_sk = Ed25519PrivateKey.generate()
    ed_pk_bytes = ed_sk.public_key().public_bytes_raw()

    key_id = _compute_key_id(ml_pk_bytes, x_pk_bytes, ed_pk_bytes)

    pub_body = struct.pack(PUB_BODY_FMT, MAGIC_PUB, key_id, ml_pk_bytes, x_pk_bytes, ed_pk_bytes)
    pub_chk = hashlib.sha3_256(b"SFv5-PubCheck\x00" + pub_body).digest()

    salt = secrets.token_bytes(32)
    flags = FLAG_FAST_KDF if fast_kdf else 0
    aad = struct.pack(SEC_AAD_FMT, MAGIC_SEC, flags, key_id, salt, ml_pk_bytes, x_pk_bytes, ed_pk_bytes)
    nonce = secrets.token_bytes(12)

    pt = bytearray(SEC_PT_LEN)
    ws.lock_bytearray(pt)
    wrap_k = None
    try:
        pt[:MLKEM_SEED_LEN] = ml_sk.private_bytes_raw()
        pt[MLKEM_SEED_LEN:MLKEM_SEED_LEN + X25519_LEN] = x_sk.private_bytes_raw()
        pt[MLKEM_SEED_LEN + X25519_LEN:] = ed_sk.private_bytes_raw()
        wrap_k = _derive_sec_key(password, salt, fast_kdf)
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
        raw = f.read(PUB_TOTAL_LEN + 1)
    if len(raw) != PUB_TOTAL_LEN:
        raise ValueError("公钥文件格式或长度无效")
    body = raw[:PUB_BODY_LEN]
    chk = raw[PUB_BODY_LEN:]
    if hashlib.sha3_256(b"SFv5-PubCheck\x00" + body).digest() != chk:
        raise ValueError("公钥文件完整性校验失败（可能已被篡改）")
    magic, key_id, mlkem_pk, x25519_pk, ed25519_pk = struct.unpack(PUB_BODY_FMT, body)
    if magic != MAGIC_PUB:
        raise ValueError("不是有效的 SecureFile 公钥文件")
    if _compute_key_id(mlkem_pk, x25519_pk, ed25519_pk) != key_id:
        raise ValueError("公钥指纹自检失败")
    return key_id, mlkem_pk, x25519_pk, ed25519_pk


def _read_seckey_header(sec_path: str):
    with open(sec_path, "rb") as f:
        raw = f.read(SEC_AAD_LEN + 12 + SEC_CT_LEN + 1)
    if len(raw) != SEC_AAD_LEN + 12 + SEC_CT_LEN:
        raise ValueError("私钥文件格式或长度无效")
    aad = raw[:SEC_AAD_LEN]
    nonce = raw[SEC_AAD_LEN:SEC_AAD_LEN + 12]
    ct = raw[SEC_AAD_LEN + 12:]
    magic, flags, key_id, salt, mlkem_pk, x25519_pk, ed25519_pk = struct.unpack(SEC_AAD_FMT, aad)
    if magic != MAGIC_SEC:
        raise ValueError("不是有效的 SecureFile 私钥文件")
    if _compute_key_id(mlkem_pk, x25519_pk, ed25519_pk) != key_id:
        raise ValueError("私钥文件公钥指纹校验失败")
    return flags, key_id, salt, mlkem_pk, x25519_pk, ed25519_pk, aad, nonce, ct


def inspect_pubkey(pub_path: str) -> dict:
    key_id, _, _, _ = _read_pubkey(pub_path)
    return {"key_id_hex": _fmt_fp(key_id)}


def inspect_seckey(sec_path: str) -> dict:
    _, key_id, _, _, _, _, _, _, _ = _read_seckey_header(sec_path)
    return {"key_id_hex": _fmt_fp(key_id)}


def _unlock_seckey(sec_path: str, sec_password: bytearray):
    if not sec_password:
        raise ValueError("请输入私钥保护密码")
    flags, key_id, salt, mlkem_pk, x25519_pk, ed25519_pk, aad, nonce, ct = _read_seckey_header(sec_path)
    fast_kdf = bool(flags & FLAG_FAST_KDF)
    wrap_k = _derive_sec_key(sec_password, salt, fast_kdf)
    try:
        try:
            pt = AESGCMSIV(wrap_k).decrypt(nonce, ct, aad)
        except InvalidTag:
            raise ValueError("私钥保护密码错误，或私钥文件已被篡改")
        if len(pt) != SEC_PT_LEN:
            raise ValueError("私钥明文长度异常")
        return key_id, mlkem_pk, x25519_pk, ed25519_pk, ws.make_locked(pt)
    finally:
        ws.secure_zero(wrap_k)


def hybrid_encapsulate(pub_path: str):
    """使用接收方公钥生成 64B 混合抗量子共享密钥与 1616B KEM 密文载荷。"""
    key_id, mlkem_pk, x25519_pk, _ = _read_pubkey(pub_path)
    ml_pub = MLKEM1024PublicKey.from_public_bytes(mlkem_pk)
    ss_pq, ct_pq = ml_pub.encapsulate()

    eph_sk = X25519PrivateKey.generate()
    eph_pk = eph_sk.public_key().public_bytes_raw()
    ss_cl = eph_sk.exchange(X25519PublicKey.from_public_bytes(x25519_pk))

    raw_ss = hashlib.sha3_512(
        b"SFv5-Hybrid-PQC-KEM\x00"
        + ss_pq
        + ss_cl
        + ct_pq
        + eph_pk
        + x25519_pk
        + hashlib.sha3_512(mlkem_pk).digest()
    ).digest()
    kem_blob = key_id + ct_pq + eph_pk
    return ws.make_locked(raw_ss), kem_blob


def hybrid_decapsulate(sec_path: str, sec_password: bytearray, kem_blob: bytes) -> bytearray:
    """用私钥解封装 KEM 载荷，先比对指纹避免无效 KDF 计算。"""
    if len(kem_blob) != KEM_BLOB_LEN:
        raise ValueError("混合密钥封装数据长度异常")
    target_kid = kem_blob[:KEY_ID_LEN]
    ct_pq = kem_blob[KEY_ID_LEN:KEY_ID_LEN + MLKEM_CT_LEN]
    eph_pk = kem_blob[KEY_ID_LEN + MLKEM_CT_LEN:]

    _, sec_kid, _, _, _, _, _, _, _ = _read_seckey_header(sec_path)
    if sec_kid != target_kid:
        raise ValueError("后量子私钥与加密文件不匹配（密钥指纹不一致）")

    _, mlkem_pk, x25519_pk, _, pt = _unlock_seckey(sec_path, sec_password)
    try:
        ml_seed = bytes(pt[:MLKEM_SEED_LEN])
        x_raw = bytes(pt[MLKEM_SEED_LEN:MLKEM_SEED_LEN + X25519_LEN])
        ml_sk = MLKEM1024PrivateKey.from_seed_bytes(ml_seed)
        x_sk = X25519PrivateKey.from_private_bytes(x_raw)

        ss_pq = ml_sk.decapsulate(ct_pq)
        ss_cl = x_sk.exchange(X25519PublicKey.from_public_bytes(eph_pk))
        raw_ss = hashlib.sha3_512(
            b"SFv5-Hybrid-PQC-KEM\x00"
            + ss_pq
            + ss_cl
            + ct_pq
            + eph_pk
            + x25519_pk
            + hashlib.sha3_512(mlkem_pk).digest()
        ).digest()
        return ws.make_locked(raw_ss)
    finally:
        ws.secure_zero(pt)


def sign_digest(sec_path: str, sec_password: bytearray, digest64: bytes) -> bytes:
    """使用私钥中的 Ed25519 签名密钥对 64 字节摘要签名，返回 80B 签名块。"""
    if len(digest64) != 64:
        raise ValueError("签名摘要长度必须为 64 字节")
    key_id, _, _, _, pt = _unlock_seckey(sec_path, sec_password)
    try:
        ed_raw = bytes(pt[MLKEM_SEED_LEN + X25519_LEN:])
        ed_sk = Ed25519PrivateKey.from_private_bytes(ed_raw)
        sig = ed_sk.sign(b"SFv5-SenderSig\x00" + digest64)
        return key_id + sig
    finally:
        ws.secure_zero(pt)


def verify_digest(pub_path: str, sig_blob: bytes, digest64: bytes) -> str:
    """验证 80B Ed25519 签名，验证成功返回签名者指纹，否则抛出 ValueError。"""
    if len(sig_blob) != SIG_BLOB_LEN or len(digest64) != 64:
        raise ValueError("数字签名格式或长度无效")
    key_id, _, _, ed25519_pk = _read_pubkey(pub_path)
    if sig_blob[:KEY_ID_LEN] != key_id:
        raise ValueError("签名公钥指纹与文件内发送方签名不匹配")
    try:
        Ed25519PublicKey.from_public_bytes(ed25519_pk).verify(
            sig_blob[KEY_ID_LEN:], b"SFv5-SenderSig\x00" + digest64
        )
    except InvalidSignature:
        raise ValueError("Ed25519 数字签名校验失败（发送方身份无效或文件已被篡改）")
    return _fmt_fp(key_id)
