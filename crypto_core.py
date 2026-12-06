"""
SecureFile 加密核心 v6 (Sovereign MAX · Plan A / Plan B 双引擎协议实现)
==========================================================================
严格遵循 SPEC.md 字节级规范（向下 100% 只读兼容 v1 / v2 / v3 / v4 / v5）：
  1. 零弱层全认证动态级联：
       内封 AES-256-GCM-SIV -> 1~50 层动态 Fisher-Yates 置换全认证级联（6 大算法族，
       所有非 AEAD 层强制独立 64B 密钥 Encrypt-then-MAC HMAC-SHA3-512，
       每个 (layer_idx, alg_id, chunk_idx) 派生独立密钥与独立 Nonce/IV）
       -> 外封 XChaCha20-Poly1305 (HChaCha20 + ChaCha20-Poly1305，零 PyCryptodome 依赖)
       -> 块级 64B HMAC-SHA3-512 -> 全局滚动 64B HMAC-SHA3-512 尾标
  2. 三重异构内存硬化 KDF 链 + 五因素同时叠加：
       Argon2id (L 层串行) -> scrypt -> PBKDF2-HMAC-SHA3-512，全链路 SHA3-512 / HKDF-SHA3-512 强融合；
       口令 + 离线密钥文件 + Shamir (M,N) 分片 + 混合抗量子公钥 + 本机 DPAPI 可全部同时叠加。
  3. 混合抗量子双签名 (Ed25519 + ML-DSA-87) + Pass-1 零落盘只读全流预验证。
  4. 定容随机槽位全盲隐身 & 双密码抗胁迫容器（固定容量桶、随机槽位号绑定 AAD、
     4 KiB 对齐随机非重叠偏移、双槽恒定工作量与统一模糊错误响应）。
  5. 双引擎自动桥接：若存在 Plan B 纯 Rust PyO3 扩展 `securefile_rust`，自动切换至 Rust 核心执行。
"""

import hashlib
import hmac
import os
import secrets
import struct
import time

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
from cryptography.hazmat.primitives import hashes, padding as sym_padding
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM1024PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import legacy
import legacy_v3
import legacy_v4
import legacy_v5
import pqc_keys
import shamir_split
import win_security as ws

try:
    import securefile_rust as _rust_mod
except ImportError:
    _rust_mod = None

MAGIC = b"SFENC\x00"
EXTENSION = ".sfenc"
STEALTH_EXTENSION = ".dat"
VERSION = 6

FLAG_KEYFILE = 0x01
FLAG_DPAPI = 0x02
FLAG_PQC = 0x04
FLAG_SIGNED = 0x08
FLAG_SHAMIR = 0x10

# magic(6) | ver(1)=6 | flags(1) | layers(1) | scrypt_log_n(1) | t(4) | m_kib(4) | pbkdf2_iters(4) | p(1) | dpapi_len(2) | salt(32)
PUB_FMT = ">6sBBBBIIIBH32s"
PUB_LEN = struct.calcsize(PUB_FMT)  # 57
CFG_PT_LEN = 320
CFG_CT_LEN = CFG_PT_LEN + 16        # 336
MAC_LEN = 64                        # 512-bit HMAC-SHA3-512 per chunk
TRAILER_LEN = 64                    # 512-bit global rolling HMAC-SHA3-512
ETM_TAG_LEN = 32                    # 256-bit truncated HMAC-SHA3-512 per non-AEAD layer

# 定容隐身 / 双密码抗胁迫常量
STEALTH_MAGIC = b"SFST6\x00"
STEALTH_CFG_PT_LEN = 340
STEALTH_CFG_CT_LEN = STEALTH_CFG_PT_LEN + 16       # 356
STEALTH_SLOT_LEN = 32 + 12 + STEALTH_CFG_CT_LEN    # 400
STEALTH_ARENA_START = STEALTH_SLOT_LEN * 2         # 800
STEALTH_ALIGN = 4096
STEALTH_OPAQUE_ERROR = "无法解密容器：密码/密钥不匹配或文件无效"

STEALTH_BUCKETS = [
    ("自动匹配标准桶（推荐）", 0),
    ("1 MiB 隐身容器", 1 * 1024 * 1024),
    ("4 MiB 隐身容器", 4 * 1024 * 1024),
    ("16 MiB 隐身容器", 16 * 1024 * 1024),
    ("64 MiB 隐身容器", 64 * 1024 * 1024),
    ("256 MiB 隐身容器", 256 * 1024 * 1024),
]
_AUTO_BUCKET_SIZES = [1 << 20, 4 << 20, 16 << 20, 64 << 20, 256 << 20, 1024 << 20]

# (layers, t, m_kib, p, scrypt_log_n, pbkdf2_iters)
STEALTH_PROFILES = {
    "标准隐身档（2层 · 256 MiB + scrypt 64 MiB）": (2, 3, 256 * 1024, 4, 16, 100_000),
    "极限隐身档（3层 · 512 MiB + scrypt 64 MiB）": (3, 3, 512 * 1024, 4, 16, 100_000),
}
DEFAULT_STEALTH_PROFILE = "标准隐身档（2层 · 256 MiB + scrypt 64 MiB）"
STEALTH_LAYERS = 2

MIN_PAD = 256
MAX_PAD = 65536
DEFAULT_PBKDF2_ITERS = 100_000

# 等级名 -> (argon_t, argon_m_kib, argon_p, scrypt_log_n, pbkdf2_iters)
SECURITY_LEVELS = {
    "标准（256 MiB + scrypt 64 MiB + PBKDF2 10万）": (3, 256 * 1024, 4, 16, 100_000),
    "高（512 MiB + scrypt 64 MiB + PBKDF2 10万）": (3, 512 * 1024, 4, 16, 100_000),
    "极高（1 GiB + scrypt 64 MiB + PBKDF2 15万）": (4, 1024 * 1024, 4, 16, 150_000),
    "极限 MAX（1.5 GiB + scrypt 128 MiB + PBKDF2 20万）": (4, 1536 * 1024, 4, 17, 200_000),
}
DEFAULT_LEVEL = "标准（256 MiB + scrypt 64 MiB + PBKDF2 10万）"
DEFAULT_CHUNK = 1024 * 1024
MAX_LAYERS = 50
TIME_LIMIT = 600

# 生产强下限与安全上限
PROD_MIN_M_KIB = 64 * 1024
PROD_MIN_SCRYPT_LOG_N = 15
PROD_MIN_PBKDF2 = 100_000
MAX_T, MIN_M_KIB_TEST, MAX_M_KIB, MAX_P, MAX_CHUNK = 64, 8 * 1024, 4 * 1024 * 1024, 64, 64 * 1024 * 1024
MAX_PBKDF2 = 10_000_000
MAX_DPAPI_LEN = 4096

_KAT_DONE = False


class CryptoError(Exception):
    pass


class NeedKeyfile(CryptoError):
    pass


class NeedShamir(CryptoError):
    pass


class NeedPQC(CryptoError):
    pass


def _use_rust(engine=None) -> bool:
    if engine == "A":
        return False
    if engine == "B":
        if _rust_mod is None:
            raise CryptoError("未加载 Plan B Rust 核心模块 (securefile_rust)")
        return True
    if os.environ.get("SF_FORCE_ENGINE") == "A":
        return False
    return _rust_mod is not None


def get_active_engine(engine=None) -> str:
    if _use_rust(engine):
        return f"Plan-B (Rust PyO3 · {_rust_mod.engine_info()})"
    return "Plan-A (C11 微核 + OpenSSL/Rust)"


def has_rust_engine() -> bool:
    return _rust_mod is not None


# ======================================================== 独立文件与安全内存工具（零 legacy 反向依赖）
def _wipe(buf):
    ws.secure_zero(buf)


def _secure_delete(path: str):
    return ws.shred_file(path, passes=2)


def _tmp_path(out_path: str) -> str:
    d = os.path.dirname(os.path.abspath(out_path))
    return os.path.join(d, "." + secrets.token_hex(12) + ".part")


def generate_keyfile(path: str) -> None:
    """原子生成 4096 字节 CSPRNG 离线密钥文件并刷盘。"""
    tmp = _tmp_path(path)
    try:
        with open(tmp, "wb") as f:
            f.write(secrets.token_bytes(4096))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except Exception:
        ws.shred_file(tmp, passes=1)
        raise


def hash_keyfile_locked(path: str) -> bytearray:
    if os.path.getsize(path) == 0:
        raise CryptoError("密钥文件不能为空")
    h = hashlib.sha3_512()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(blk)
    return ws.make_locked(h.digest())


def _hkdf_sha3_locked(ikm, salt: bytes, info: bytes, n: int) -> bytearray:
    raw = HKDF(algorithm=hashes.SHA3_512(), length=n, salt=salt, info=info).derive(memoryview(ikm))
    return ws.make_locked(raw)


def _check_anti_debug():
    if ws.is_debugger_attached():
        raise CryptoError("安全拦截：检测到调试器附加进程，已拒绝派生密钥")


# ======================================================== 六种全认证对称算法 (SPEC.md §3)
def _xchacha_enc(k: bytearray, n24: bytes, data: bytes, aad: bytes) -> bytes:
    subk = ws.hchacha20(k, n24[:16])
    try:
        return ChaCha20Poly1305(subk).encrypt(b"\x00\x00\x00\x00" + n24[16:], data, aad)
    finally:
        _wipe(subk)


def _xchacha_dec(k: bytearray, n24: bytes, data: bytes, aad: bytes) -> bytes:
    subk = ws.hchacha20(k, n24[:16])
    try:
        return ChaCha20Poly1305(subk).decrypt(b"\x00\x00\x00\x00" + n24[16:], data, aad)
    finally:
        _wipe(subk)


def _etm_tag32(mac_k: bytearray, aad: bytes, iv_or_nonce: bytes, ct: bytes) -> bytes:
    h = hmac.new(mac_k, aad, hashlib.sha3_512)
    h.update(iv_or_nonce)
    h.update(ct)
    return h.digest()[:ETM_TAG_LEN]


def _alg_encrypt(alg_id: int, enc_k: bytearray, mac_k: bytearray, nonce: bytes,
                 data: bytes, layer_aad: bytes) -> bytes:
    if alg_id == 1:  # AES-256-GCM
        return AESGCM(enc_k).encrypt(nonce, data, layer_aad)
    if alg_id == 2:  # XChaCha20-Poly1305 (HChaCha20 + ChaCha20-Poly1305)
        return _xchacha_enc(enc_k, nonce, data, layer_aad)
    if alg_id == 3:  # Salsa20/20 + EtM-HMAC-SHA3-512
        buf = bytearray(data)
        ws.salsa20_xor_inplace(enc_k, nonce, buf)
        ct = bytes(buf)
        _wipe(buf)
        return ct + _etm_tag32(mac_k, layer_aad, nonce, ct)
    if alg_id == 4:  # Camellia-256-CBC (PKCS#7) + EtM-HMAC-SHA3-512
        padder = sym_padding.PKCS7(128).padder()
        padded = padder.update(data) + padder.finalize()
        enc = Cipher(Camellia(enc_k), modes.CBC(nonce)).encryptor()
        ct = enc.update(padded) + enc.finalize()
        return ct + _etm_tag32(mac_k, layer_aad, nonce, ct)
    if alg_id == 5:  # SM4-CTR + EtM-HMAC-SHA3-512
        iv16 = nonce + b"\x00\x00\x00\x00"
        enc = Cipher(algorithms.SM4(enc_k), modes.CTR(iv16)).encryptor()
        ct = enc.update(data) + enc.finalize()
        return ct + _etm_tag32(mac_k, layer_aad, iv16, ct)
    if alg_id == 6:  # AES-256-GCM-SIV
        return AESGCMSIV(enc_k).encrypt(nonce, data, layer_aad)
    raise CryptoError(f"未知算法编号：{alg_id}")


def _alg_decrypt(alg_id: int, enc_k: bytearray, mac_k: bytearray, nonce: bytes,
                 data: bytes, layer_aad: bytes) -> bytes:
    if alg_id == 1:
        return AESGCM(enc_k).decrypt(nonce, data, layer_aad)
    if alg_id == 2:
        return _xchacha_dec(enc_k, nonce, data, layer_aad)
    if alg_id == 3:
        if len(data) < ETM_TAG_LEN:
            raise InvalidTag()
        ct, tag = data[:-ETM_TAG_LEN], data[-ETM_TAG_LEN:]
        if not ws.ct_equal(_etm_tag32(mac_k, layer_aad, nonce, ct), tag):
            raise InvalidTag()
        buf = bytearray(ct)
        ws.salsa20_xor_inplace(enc_k, nonce, buf)
        out = bytes(buf)
        _wipe(buf)
        return out
    if alg_id == 4:
        if len(data) < ETM_TAG_LEN + 16:
            raise InvalidTag()
        ct, tag = data[:-ETM_TAG_LEN], data[-ETM_TAG_LEN:]
        if not ws.ct_equal(_etm_tag32(mac_k, layer_aad, nonce, ct), tag):
            raise InvalidTag()
        if len(ct) % 16 != 0:
            raise InvalidTag()
        dec = Cipher(Camellia(enc_k), modes.CBC(nonce)).decryptor()
        padded = dec.update(ct) + dec.finalize()
        unp = sym_padding.PKCS7(128).unpadder()
        try:
            return unp.update(padded) + unp.finalize()
        except ValueError as e:
            raise InvalidTag() from e
    if alg_id == 5:
        if len(data) < ETM_TAG_LEN:
            raise InvalidTag()
        ct, tag = data[:-ETM_TAG_LEN], data[-ETM_TAG_LEN:]
        iv16 = nonce + b"\x00\x00\x00\x00"
        if not ws.ct_equal(_etm_tag32(mac_k, layer_aad, iv16, ct), tag):
            raise InvalidTag()
        dec = Cipher(algorithms.SM4(enc_k), modes.CTR(iv16)).decryptor()
        return dec.update(ct) + dec.finalize()
    if alg_id == 6:
        return AESGCMSIV(enc_k).decrypt(nonce, data, layer_aad)
    raise CryptoError(f"未知算法编号：{alg_id}")


# id: (名称, 说明, 密钥长度, Nonce长度, 最大附加开销)
ALGORITHMS = {
    1: ("AES-256-GCM", "SPN 分组 AEAD · NIST FIPS-197", 32, 12, 16),
    2: ("XChaCha20-Poly1305", "ARX 真192位Nonce AEAD (HChaCha20)", 32, 24, 16),
    3: ("Salsa20/20 + EtM", "ARX 流密码 + 强制 HMAC-SHA3-512", 32, 8, ETM_TAG_LEN),
    4: ("Camellia-256-CBC + EtM", "ISO Feistel + PKCS#7 + 强制 HMAC-SHA3-512", 32, 16, 16 + ETM_TAG_LEN),
    5: ("SM4-CTR + EtM", "国密 GB/T 32907 + 强制 HMAC-SHA3-512", 16, 12, ETM_TAG_LEN),
    6: ("AES-256-GCM-SIV", "RFC 8452 抗Nonce误用 AEAD", 32, 12, 16),
}
ALL_ALGS = sorted(ALGORITHMS)


def max_chunk_overhead(algs, layers: int) -> int:
    # 内封 AES-GCM-SIV(16) + 外封 XChaCha20-Poly1305(16) + 中间 L 层最大开销
    return 32 + layers * sum(ALGORITHMS[a][4] for a in algs)


def min_chunk_overhead(algs, layers: int) -> int:
    # Camellia PKCS#7 至少 +1B，其余为精确开销
    per_layer = sum((1 + ETM_TAG_LEN) if a == 4 else ALGORITHMS[a][4] for a in algs)
    return 32 + layers * per_layer


# ======================================================== 硬编码固定测试向量真 KAT
_KAT_VECTORS = {
    "hchacha20": "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
    "aes_gcm":   "e1adcc2ea63d75dd2e34b2d0279efb3ce8e96df6a512c5e873fd40e39f63a84c82de90855b763abb6bd15c62221341c8",
    "aes_siv":   "1a045b04d01ba01f2e6982d2e037bcc269da7ce690d293b58a81cc6e003853d5294faa98d7eff2f61019d67672907bdd",
    "xchacha":   "967897f1b010c5645ab1edd4439f5f27103e6c16cf439b3772de7f7b4dfd61d78397947b7f1724a9ee1403073a5e504f",
    "salsa20":   "9941cabe7d13b8a4a213c63038eabe6dc790a317fe3f8f6f46cc9123cc7d0cfd",
    "camellia":  "a7cc729d50eba83a55f30adb2361d5d375083699eeb7b69b8670d6fe274c8c847992b62187d24d1be9b3c2af6d755fb4",
    "sm4_ctr":   "5f12cda66142d1de7fe362b8ea56d4029bcd6a82c02d8cad73234781d5715ab9",
    "hkdf_sha3": "c705d1d626ecf6b09b668220d9a9cb64fbe964f9d7fdf603505ad5ef10a4b762",
    "argon2id":  "9afc07f9173bdf36a0239dda3b29ebe777524f5f5eb38a3eef7574bebc4e0ea7",
    "scrypt":    "6157697406d52445ff605be0849886c99807bff33768ffe95d7dc7010d404450",
    "pbkdf2":    "34796361e07081ce9404e60cda43cceea792ce4fac3688d8be274a94caba2bf5",
}


def run_kat(force: bool = False, engine=None) -> None:
    """使用硬编码标准测试向量对全栈密码原语（含 PQC 与 Rust 核心）执行上电自检。"""
    global _KAT_DONE
    if _KAT_DONE and not force and engine is None:
        return

    if _use_rust(engine):
        try:
            _rust_mod.run_kat()
        except Exception as e:
            raise CryptoError(f"Rust 核心上电自检失败：{e}")

    # 1. RFC HChaCha20 固定向量
    hc = ws.hchacha20(bytearray(range(32)), bytes.fromhex("000000090000004a0000000031415927"))
    try:
        if hc.hex() != _KAT_VECTORS["hchacha20"]:
            raise CryptoError("HChaCha20 固定向量自检失败")
    finally:
        _wipe(hc)

    # 2. 六种对称原语固定密文向量 + 篡改拒绝验证
    msg = b"SFv6-Fixed-KAT-Vector-0123456789"
    aad = b"SFv6-KAT-AAD"
    k32, k16, mk = bytearray(range(1, 33)), bytearray(range(1, 17)), bytearray(range(64))
    n12, n24, n8, iv16 = bytes(range(0x10, 0x1C)), bytes(range(0x20, 0x38)), bytes(range(0x30, 0x38)), bytes(range(0x40, 0x50))

    assert AESGCM(k32).encrypt(n12, msg, aad).hex() == _KAT_VECTORS["aes_gcm"]
    assert AESGCMSIV(k32).encrypt(n12, msg, aad).hex() == _KAT_VECTORS["aes_siv"]
    assert _xchacha_enc(k32, n24, msg, aad).hex() == _KAT_VECTORS["xchacha"]
    s_ct = _alg_encrypt(3, k32, mk, n8, msg, aad)
    assert s_ct[:-ETM_TAG_LEN].hex() == _KAT_VECTORS["salsa20"]
    c_ct = _alg_encrypt(4, k32, mk, iv16, msg, aad)
    assert c_ct[:-ETM_TAG_LEN].hex() == _KAT_VECTORS["camellia"]
    m_ct = _alg_encrypt(5, k16, mk, n12, msg, aad)
    assert m_ct[:-ETM_TAG_LEN].hex() == _KAT_VECTORS["sm4_ctr"]

    # 全部 6 种算法强制认证篡改检测（翻转 1 比特均须抛出 InvalidTag）
    for aid, ek, nn in ((1, k32, n12), (2, k32, n24), (3, k32, n8), (4, k32, iv16), (5, k16, n12), (6, k32, n12)):
        ct = _alg_encrypt(aid, ek, mk, nn, msg, aad)
        if _alg_decrypt(aid, ek, mk, nn, ct, aad) != msg:
            raise CryptoError(f"算法 {aid} 往返自检失败")
        bad = bytearray(ct); bad[0] ^= 1
        try:
            _alg_decrypt(aid, ek, mk, nn, bytes(bad), aad)
            raise CryptoError(f"算法 {aid} 防篡改自检失败")
        except InvalidTag:
            pass

    # 3. 三重 KDF + HKDF-SHA3-512 固定向量
    assert HKDF(algorithm=hashes.SHA3_512(), length=32, salt=b"SFv6-Salt", info=b"SFv6-Info").derive(bytes(k32)).hex() == _KAT_VECTORS["hkdf_sha3"]
    assert hash_secret_raw(b"kat-pw", b"0123456789abcdef", 1, 8192, 1, 32, Type.ID).hex() == _KAT_VECTORS["argon2id"]
    assert Scrypt(salt=b"0123456789abcdef", length=32, n=1024, r=8, p=1).derive(b"kat-pw").hex() == _KAT_VECTORS["scrypt"]
    assert PBKDF2HMAC(algorithm=hashes.SHA3_512(), length=32, salt=b"0123456789abcdef", iterations=100).derive(b"kat-pw").hex() == _KAT_VECTORS["pbkdf2"]

    # 4. 混合抗量子组件 (ML-KEM-1024 / ML-DSA-87 / X25519 / Ed25519)
    ml_sk = MLKEM1024PrivateKey.generate()
    ss1, ct_pq = ml_sk.public_key().encapsulate()
    if not ws.ct_equal(ss1, ml_sk.decapsulate(ct_pq)):
        raise CryptoError("ML-KEM-1024 自检失败")
    dsa_sk = MLDSA87PrivateKey.generate()
    dsa_sk.public_key().verify(dsa_sk.sign(msg), msg)
    x1, x2 = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    if not ws.ct_equal(x1.exchange(x2.public_key()), x2.exchange(x1.public_key())):
        raise CryptoError("X25519 自检失败")
    ed = Ed25519PrivateKey.generate()
    ed.public_key().verify(ed.sign(msg), msg)

    _KAT_DONE = True


# ======================================================== 规范五因素帧与三重 KDF (SPEC.md §2)
def _build_factors_frame(password: bytearray, kf_buf, sh_buf, dp_buf, pq_buf):
    parts = [
        b"SFv6-Factors\x00",
        struct.pack(">I", len(password)),
        password,
        b"\x01" if kf_buf is not None else b"\x00",
        struct.pack(">I", len(kf_buf) if kf_buf is not None else 0),
        kf_buf if kf_buf is not None else b"",
        b"\x01" if sh_buf is not None else b"\x00",
        struct.pack(">I", len(sh_buf) if sh_buf is not None else 0),
        sh_buf if sh_buf is not None else b"",
        b"\x01" if dp_buf is not None else b"\x00",
        struct.pack(">I", len(dp_buf) if dp_buf is not None else 0),
        dp_buf if dp_buf is not None else b"",
        b"\x01" if pq_buf is not None else b"\x00",
        struct.pack(">I", len(pq_buf) if pq_buf is not None else 0),
        pq_buf if pq_buf is not None else b"",
    ]
    frame = bytearray(sum(len(x) for x in parts))
    ws.lock_bytearray(frame)
    pos = 0
    for x in parts:
        ln = len(x)
        if ln:
            frame[pos:pos + ln] = x
            pos += ln
    commit = ws.make_locked(hashlib.sha3_512(memoryview(frame)).digest())
    return frame, commit


def _derive_triple_kdf_v6(password: bytearray, kf_buf, sh_buf, dp_buf, pq_buf,
                          salt: bytes, context_aad: bytes, layers: int,
                          t: int, m: int, p: int, scrypt_log_n: int, pbkdf2_iters: int,
                          progress, label_prefix: str = ""):
    _check_anti_debug()
    frame, f_commit = _build_factors_frame(password, kf_buf, sh_buf, dp_buf, pq_buf)
    masters = []
    prev = bytearray()
    s_in = s_out = p_in = p_out = comb = None
    steps = layers + 2
    try:
        for i in range(1, layers + 1):
            progress((i - 1) / steps,
                     f"{label_prefix}三重 KDF [1/3] Argon2id 第 {i}/{layers} 层（{m // 1024} MiB）…")
            salt_i = hashlib.sha3_512(b"SFv6-Argon2Salt\x00" + salt + struct.pack(">I", i)).digest()[:32]
            a2_in = bytearray(8 + 8 + len(prev) + len(frame))
            ws.lock_bytearray(a2_in)
            try:
                a2_in[0:8] = b"SFv6-A2\x00"
                a2_in[8:16] = struct.pack(">II", i, len(prev))
                if len(prev):
                    a2_in[16:16 + len(prev)] = prev
                a2_in[16 + len(prev):] = frame
                mi = ws.make_locked(hash_secret_raw(bytes(a2_in), salt_i, t, m, p, 64, Type.ID))
            finally:
                _wipe(a2_in)
            masters.append(mi)
            prev = mi

        scrypt_mib = (128 * 8 * (1 << scrypt_log_n)) // (1024 * 1024)
        progress(layers / steps, f"{label_prefix}三重 KDF [2/3] scrypt（{scrypt_mib} MiB）…")
        s_salt = hashlib.sha3_512(b"SFv6-ScryptSalt\x00" + salt).digest()[:32]
        s_ikm = bytearray(128)
        ws.lock_bytearray(s_ikm)
        try:
            s_ikm[:64] = prev
            s_ikm[64:] = f_commit
            s_in = _hkdf_sha3_locked(s_ikm, s_salt, b"SFv6-ScryptIn", 64)
        finally:
            _wipe(s_ikm)
        s_out = ws.make_locked(Scrypt(salt=s_salt, length=64, n=1 << scrypt_log_n, r=8, p=1).derive(memoryview(s_in)))

        progress((layers + 1) / steps, f"{label_prefix}三重 KDF [3/3] PBKDF2-SHA3-512（{pbkdf2_iters} 轮）…")
        p_salt = hashlib.sha3_512(b"SFv6-PBKDF2Salt\x00" + salt).digest()[:32]
        p_ikm = bytearray(192)
        ws.lock_bytearray(p_ikm)
        try:
            p_ikm[:64] = prev
            p_ikm[64:128] = s_out
            p_ikm[128:] = f_commit
            p_in = _hkdf_sha3_locked(p_ikm, p_salt, b"SFv6-PBKDF2In", 64)
        finally:
            _wipe(p_ikm)
        p_out = ws.make_locked(
            PBKDF2HMAC(algorithm=hashes.SHA3_512(), length=64, salt=p_salt, iterations=pbkdf2_iters).derive(memoryview(p_in))
        )

        comb = bytearray(256)
        ws.lock_bytearray(comb)
        comb[0:64] = prev
        comb[64:128] = s_out
        comb[128:192] = p_out
        comb[192:256] = f_commit
        root = _hkdf_sha3_locked(comb, salt, b"SFv6-MasterRoot\x00" + context_aad, 64)
        masters.append(root)
        return masters
    except Exception:
        for x in masters:
            _wipe(x)
        raise
    finally:
        for b in (frame, f_commit, s_in, s_out, p_in, p_out, comb):
            _wipe(b)


class _KeysV6:
    """SPEC.md §2.3 集中锁页密钥管理器。"""

    def __init__(self, masters, salt: bytes, context_aad: bytes):
        self.masters = masters
        self.salt = salt
        self.root = masters[-1]
        self.layer_masters = masters[:-1]
        self.cfg = _hkdf_sha3_locked(self.root, context_aad, b"SFv6-CfgKey", 32)
        self.mac = None
        self.trailer = None
        self.k_in = self.nk_in = None
        self.k_out = self.nk_out = None
        self._subkeys = [self.cfg]

    def bind_header(self, full_header: bytes, algs):
        h_hdr = hashlib.sha3_512(full_header).digest()
        self.h_hdr = h_hdr
        self.mac = _hkdf_sha3_locked(self.root, h_hdr, b"SFv6-ChunkMac", 64)
        self.trailer = _hkdf_sha3_locked(self.root, h_hdr, b"SFv6-Trailer", 64)
        in_mat = _hkdf_sha3_locked(self.root, h_hdr, b"SFv6-InnerSeal", 64)
        out_mat = _hkdf_sha3_locked(self.root, h_hdr, b"SFv6-OuterSeal", 64)
        self.k_in = ws.make_locked(in_mat[:32])
        self.nk_in = ws.make_locked(in_mat[32:])
        self.k_out = ws.make_locked(out_mat[:32])
        self.nk_out = ws.make_locked(out_mat[32:])
        _wipe(in_mat); _wipe(out_mat)
        self._subkeys.extend([self.mac, self.trailer, self.k_in, self.nk_in, self.k_out, self.nk_out])

        plan = []
        comb = bytearray(128)
        ws.lock_bytearray(comb)
        try:
            for i, mi in enumerate(self.layer_masters, 1):
                comb[:64] = self.root
                comb[64:] = mi
                li = _hkdf_sha3_locked(comb, self.salt, b"SFv6-LayerMaster" + struct.pack(">I", i), 64)
                try:
                    # 确定性 Fisher-Yates 算法置换
                    perm_seed = _hkdf_sha3_locked(li, h_hdr, b"SFv6-Perm" + struct.pack(">I", i), 64)
                    try:
                        order = sorted(algs)
                        for j in range(len(order) - 1, 0, -1):
                            h = hashlib.sha3_512(memoryview(perm_seed))
                            h.update(struct.pack(">I", j))
                            r = struct.unpack(">I", h.digest()[:4])[0] % (j + 1)
                            order[j], order[r] = order[r], order[j]
                    finally:
                        _wipe(perm_seed)

                    layer_plan = []
                    for a in order:
                        kl = ALGORITHMS[a][2]
                        mat = _hkdf_sha3_locked(
                            li, h_hdr, b"SFv6-Sub" + struct.pack(">IB", i, a), kl + 64 + 32
                        )
                        try:
                            ek = ws.make_locked(mat[:kl])
                            mk = ws.make_locked(mat[kl:kl + 64])
                            nk = ws.make_locked(mat[kl + 64:])
                        finally:
                            _wipe(mat)
                        self._subkeys.extend([ek, mk, nk])
                        layer_plan.append((a, ek, mk, nk))
                    plan.append((i, layer_plan))
                finally:
                    _wipe(li)
        finally:
            _wipe(comb)
        return plan

    def chunk_nonce(self, nk: bytearray, layer_idx: int, alg_id: int, chunk_idx: int, is_last: bool, nlen: int) -> bytes:
        info = b"SFv6-Nonce" + struct.pack(">IBIB", layer_idx, alg_id, chunk_idx, 1 if is_last else 0)
        return HKDF(algorithm=hashes.SHA3_512(), length=nlen, salt=self.salt, info=info).derive(memoryview(nk))

    def wipe(self):
        for sk in self._subkeys:
            _wipe(sk)
        self._subkeys.clear()
        for m in self.masters:
            _wipe(m)
        self.masters.clear()


def _layer_aad(h_hdr: bytes, layer_idx: int, alg_id: int, chunk_idx: int, is_last: bool) -> bytes:
    return h_hdr + struct.pack(">IBIB", layer_idx, alg_id, chunk_idx, 1 if is_last else 0)


def _chunk_mac_v6(k_mac: bytearray, h_hdr: bytes, chunk_idx: int, is_last: bool, ct: bytes) -> bytes:
    h = hmac.new(k_mac, h_hdr, hashlib.sha3_512)
    h.update(struct.pack(">IBI", chunk_idx, 1 if is_last else 0, len(ct)))
    h.update(ct)
    return h.digest()


def _stream_trailer_v6(k_trailer: bytearray, h_hdr: bytes, total_chunks: int,
                       total_cipher: int, rolling_digest: bytes) -> bytes:
    h = hmac.new(k_trailer, h_hdr, hashlib.sha3_512)
    h.update(struct.pack(">QQ", total_chunks, total_cipher))
    h.update(rolling_digest)
    return h.digest()


def _sig_transcript(full_header: bytes, trailer: bytes) -> bytes:
    h = hashlib.sha3_512(b"SFv6-GlobalSig\x00")
    h.update(struct.pack(">I", len(full_header)))
    h.update(full_header)
    h.update(struct.pack(">I", len(trailer)))
    h.update(trailer)
    return h.digest()


def _encrypt_chunk_v6(keys: _KeysV6, plan, layers: int, chunk_idx: int, is_last: bool, pt: bytes) -> bytes:
    h_hdr = keys.h_hdr
    # 内封: Layer 0, AES-256-GCM-SIV (id=6)
    n_in = keys.chunk_nonce(keys.nk_in, 0, 6, chunk_idx, is_last, 12)
    data = _alg_encrypt(6, keys.k_in, keys.k_in, n_in, pt, _layer_aad(h_hdr, 0, 6, chunk_idx, is_last))
    # 动态中间层 1..L
    for layer_idx, layer_plan in plan:
        for a, ek, mk, nk in layer_plan:
            nn = keys.chunk_nonce(nk, layer_idx, a, chunk_idx, is_last, ALGORITHMS[a][3])
            data = _alg_encrypt(a, ek, mk, nn, data, _layer_aad(h_hdr, layer_idx, a, chunk_idx, is_last))
    # 外封: Layer L+1, XChaCha20-Poly1305 (id=2)
    n_out = keys.chunk_nonce(keys.nk_out, layers + 1, 2, chunk_idx, is_last, 24)
    return _alg_encrypt(2, keys.k_out, keys.k_out, n_out, data, _layer_aad(h_hdr, layers + 1, 2, chunk_idx, is_last))


def _decrypt_chunk_v6(keys: _KeysV6, rev_plan, layers: int, chunk_idx: int, is_last: bool, ct: bytes) -> bytes:
    h_hdr = keys.h_hdr
    # 剥离外封: Layer L+1, XChaCha20-Poly1305 (id=2)
    n_out = keys.chunk_nonce(keys.nk_out, layers + 1, 2, chunk_idx, is_last, 24)
    data = _alg_decrypt(2, keys.k_out, keys.k_out, n_out, ct, _layer_aad(h_hdr, layers + 1, 2, chunk_idx, is_last))
    # 逆序剥离动态中间层 L..1
    for layer_idx, layer_plan in rev_plan:
        for a, ek, mk, nk in layer_plan:
            nn = keys.chunk_nonce(nk, layer_idx, a, chunk_idx, is_last, ALGORITHMS[a][3])
            data = _alg_decrypt(a, ek, mk, nn, data, _layer_aad(h_hdr, layer_idx, a, chunk_idx, is_last))
    # 剥离内封: Layer 0, AES-256-GCM-SIV (id=6)
    n_in = keys.chunk_nonce(keys.nk_in, 0, 6, chunk_idx, is_last, 12)
    return _alg_decrypt(6, keys.k_in, keys.k_in, n_in, data, _layer_aad(h_hdr, 0, 6, chunk_idx, is_last))


def _check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, dpapi_len, allow_weak_test_kdf=False):
    min_m = MIN_M_KIB_TEST if allow_weak_test_kdf else PROD_MIN_M_KIB
    min_sn = 10 if allow_weak_test_kdf else PROD_MIN_SCRYPT_LOG_N
    min_pb = 100 if allow_weak_test_kdf else PROD_MIN_PBKDF2
    if not (1 <= t <= MAX_T and min_m <= m <= MAX_M_KIB and 1 <= p <= MAX_P and m >= 8 * p
            and 1 <= layers <= MAX_LAYERS and min_sn <= scrypt_log_n <= 20
            and min_pb <= pbkdf2_iters <= MAX_PBKDF2 and 0 <= dpapi_len <= MAX_DPAPI_LEN):
        raise CryptoError("文件头 KDF 参数异常或低于安全下限，可能已被篡改或降级")


def _pack_config_v6(algs, chunk: int, pad_len: int, orig_name: str) -> bytes:
    name_bytes = (orig_name or "").encode("utf-8")[:240]
    fixed = (
        bytes([len(algs)])
        + bytes(algs).ljust(8, b"\x00")
        + struct.pack(">IIH", chunk, pad_len, len(name_bytes))
        + name_bytes
    )
    return fixed + secrets.token_bytes(CFG_PT_LEN - len(fixed))


def _unpack_config_v6(cfg: bytes):
    if len(cfg) != CFG_PT_LEN:
        raise CryptoError("配置块长度异常")
    nalg = cfg[0]
    algs = list(cfg[1:1 + nalg])
    chunk, pad_len, name_len = struct.unpack(">IIH", cfg[9:19])
    if not (1 <= nalg <= 8 and len(set(algs)) == nalg and all(a in ALGORITHMS for a in algs)
            and 1 <= chunk <= MAX_CHUNK and MIN_PAD <= pad_len <= MAX_PAD and 0 <= name_len <= 240):
        raise CryptoError("配置块内容异常，文件可能已被篡改")
    orig_name = cfg[19:19 + name_len].decode("utf-8", errors="replace") if name_len else ""
    return algs, chunk, pad_len, orig_name


# ======================================================== 文件探测与性能估时
def inspect_file(path):
    """仅识别带 SFENC 头部特征的文件（v1~v6），避免误判普通明文文件。"""
    try:
        with open(path, "rb") as f:
            raw = f.read(PUB_LEN)
    except OSError:
        return None
    if len(raw) < 7 or raw[:6] != MAGIC:
        return None
    ver = raw[6]
    if ver in (1, 2):
        info = legacy.inspect_file(path)
        if info:
            info.update({"dpapi": False, "pqc": False, "signed": False, "shamir": False, "stealth": False})
        return info
    if ver == 3:
        info = legacy_v3.inspect_file(path)
        if info:
            info.update({"dpapi": False, "pqc": False, "signed": False, "shamir": False, "stealth": False})
        return info
    if ver == 4:
        info = legacy_v4.inspect_file(path)
        if info:
            info.update({"pqc": False, "signed": False, "shamir": False, "stealth": False})
        return info
    if ver == 5:
        return legacy_v5.inspect_file(path)
    if ver == 6 and len(raw) == PUB_LEN:
        _, _, flags, layers, scrypt_log_n, t, m, pbkdf2_iters, p, dpapi_len, _ = struct.unpack(PUB_FMT, raw)
        scrypt_mib = (128 * 8 * (1 << min(max(scrypt_log_n, 10), 20))) // (1024 * 1024)
        return {
            "version": 6,
            "layers": layers,
            "keyfile": bool(flags & FLAG_KEYFILE),
            "shamir": bool(flags & FLAG_SHAMIR),
            "dpapi": bool(flags & FLAG_DPAPI),
            "pqc": bool(flags & FLAG_PQC),
            "signed": bool(flags & FLAG_SIGNED),
            "dpapi_len": dpapi_len,
            "t": t,
            "m": m,
            "p": p,
            "scrypt_mib": scrypt_mib,
            "pbkdf2_iters": pbkdf2_iters,
            "stealth": False,
            "algo": "v6 全认证六算法级联 + 双AEAD封口",
        }
    return {"version": ver, "layers": 0, "keyfile": False, "dpapi": False,
            "pqc": False, "signed": False, "shamir": False, "stealth": False, "algo": "未知"}


def inspect_file_for_decrypt(path):
    info = inspect_file(path)
    if info is not None:
        return info
    try:
        if os.path.isfile(path) and os.path.getsize(path) >= STEALTH_ARENA_START + 256:
            return {
                "version": 6,
                "stealth": True,
                "layers": STEALTH_LAYERS,
                "keyfile": False, "shamir": False, "dpapi": False, "pqc": False, "signed": False,
                "m": STEALTH_PROFILES[DEFAULT_STEALTH_PROFILE][2],
                "algo": "👻 无特征头文件（若为 v6 全盲隐身/抗胁迫容器，直接输入密码解密即可）",
            }
    except OSError:
        pass
    return None


def is_encrypted(path):
    info = inspect_file(path)
    return bool(info and info["version"] in (1, 2, 3, 4, 5, 6))


def benchmark(engine=None):
    run_kat(engine=engine)
    res = {}
    salt = os.urandom(16)
    t0 = time.perf_counter()
    hash_secret_raw(b"bench", salt, 1, 64 * 1024, 4, 32, Type.ID)
    res["argon_per_kib_t"] = (time.perf_counter() - t0) / (64 * 1024)

    t0 = time.perf_counter()
    Scrypt(salt=salt, length=32, n=1 << 14, r=8, p=1).derive(b"bench")
    res["scrypt_64m"] = (time.perf_counter() - t0) * 4.0

    t0 = time.perf_counter()
    PBKDF2HMAC(algorithm=hashes.SHA3_512(), length=32, salt=salt, iterations=20_000).derive(b"bench")
    res["pbkdf2_100k"] = (time.perf_counter() - t0) * 5.0

    data = os.urandom(2 * 1024 * 1024)
    mk = bytearray(os.urandom(64))
    aad = b"A" * 74
    for a, (_, _, kl, nl, _) in ALGORITHMS.items():
        ek = bytearray(os.urandom(kl))
        nn = os.urandom(nl)
        t0 = time.perf_counter()
        _alg_encrypt(a, ek, mk, nn, data, aad)
        res[a] = 2 / max(time.perf_counter() - t0, 1e-6)
        _wipe(ek)
    _wipe(mk)
    t0 = time.perf_counter()
    hmac.new(b"k" * 64, data, hashlib.sha3_512).digest()
    res["mac"] = 2 / max(time.perf_counter() - t0, 1e-6)
    res["io"] = 250.0
    # Rust 核心通常快 ~1.5-2.5x，估算保守仍采用通用模型不低估耗时
    return res


def estimate_seconds(bench, size_bytes, layers, algs, level):
    t, m, _, scrypt_log_n, pbkdf2_iters = SECURITY_LEVELS[level]
    scrypt_mult = 1 << max(0, scrypt_log_n - 16)
    kdf = (layers * bench["argon_per_kib_t"] * m * t
           + bench.get("scrypt_64m", 0.25) * scrypt_mult
           + bench.get("pbkdf2_100k", 0.1) * (pbkdf2_iters / 100_000.0))
    mb = (size_bytes + 32768) / 1e6
    seal_cost = 1 / bench[6] + 1 / bench[2]
    data = mb * (layers * sum(1 / bench[a] for a in algs) + seal_cost + 2 / bench["mac"] + 2 / bench["io"])
    return (kdf + data) * 1.15 + 0.5


# ======================================================== Pass-1 只读全流预验证
def _prescan_stream_v6(fin, data_start: int, end_limit, header: bytes, keys: _KeysV6,
                       min_dlen: int, max_dlen: int, has_sig: bool, verify_pub=None,
                       opaque_err=None):
    """
    只读扫描全流（零明文写盘）：验证所有块长度边界、每块 64B HMAC-SHA3-512、
    u32(0) 结束符、64B 全局滚动尾标、精确 EOF/切片边界及可选混合双签名。
    返回 (chunk_count, trailer, signer_fp, signed_unverified)。
    """
    def fail(msg):
        raise CryptoError(opaque_err or msg)

    fin.seek(data_start)
    rolling = hashlib.sha3_512()
    total_cipher = 0
    counter = 0

    raw_len = fin.read(4)
    if len(raw_len) != 4:
        fail("文件已损坏或被截断")
    cur_len = struct.unpack(">I", raw_len)[0]
    if cur_len == 0:
        fail("加密载荷为空，文件已损坏")

    while True:
        if not (min_dlen <= cur_len <= max_dlen):
            fail("块长度异常，文件可能已被篡改")
        if end_limit is not None and fin.tell() + cur_len + MAC_LEN + 4 > end_limit:
            fail("密文切片越界或被截断")
        cur_data = fin.read(cur_len)
        cur_tag = fin.read(MAC_LEN)
        nxt_raw_len = fin.read(4)
        if len(cur_data) != cur_len or len(cur_tag) != MAC_LEN or len(nxt_raw_len) != 4:
            fail("文件已损坏或被截断")
        nxt_len = struct.unpack(">I", nxt_raw_len)[0]
        last = (nxt_len == 0)

        if not ws.ct_equal(_chunk_mac_v6(keys.mac, keys.h_hdr, counter, last, cur_data), cur_tag):
            fail("文件已损坏、被截断或块顺序被篡改")
        rolling.update(cur_tag)
        total_cipher += cur_len
        counter += 1
        if last:
            break
        cur_len = nxt_len

    trailer = fin.read(TRAILER_LEN)
    if len(trailer) != TRAILER_LEN:
        fail("文件尾部被截断")
    expect_tr = _stream_trailer_v6(keys.trailer, keys.h_hdr, counter, total_cipher, rolling.digest())
    if not ws.ct_equal(expect_tr, trailer):
        fail("全文件汇总尾标校验失败，文件已被篡改")

    signer_fp = ""
    signed_unverified = False
    if has_sig:
        sig_blob = fin.read(pqc_keys.SIG_BLOB_LEN)
        if len(sig_blob) != pqc_keys.SIG_BLOB_LEN:
            fail("混合数字签名区损坏或被截断")
        if end_limit is None and fin.read(1) != b"":
            fail("文件签名后存在非法追加字节")
        if verify_pub:
            digest64 = _sig_transcript(header, trailer)
            try:
                signer_fp = pqc_keys.verify_digest_v2(verify_pub, sig_blob, digest64)
            except ValueError as e:
                raise CryptoError(str(e))
        else:
            signed_unverified = True
    else:
        if end_limit is not None:
            if fin.tell() != end_limit:
                fail("隐身容器切片边界校验失败")
        else:
            if fin.read(1) != b"":
                fail("文件尾部被追加了非法数据")

    return counter, trailer, signer_fp, signed_unverified


# ======================================================== 标准 v6 加密
def encrypt_file(in_path, out_path, password: bytearray, keyfile=None, layers=5,
                 algs=None, level=DEFAULT_LEVEL, progress=None, params=None,
                 chunk=DEFAULT_CHUNK, bind_dpapi: bool = False, store_orig_name: bool = True,
                 verify_after: bool = True, shamir_shares=None, pqc_pub: str = None,
                 sign_sec=None, sign_verify_pub: str = None,
                 allow_weak_test_kdf: bool = False, engine=None):
    """
    支持五因素同时叠加 (password + keyfile + shamir_shares + pqc_pub + bind_dpapi)
    与 Ed25519 + ML-DSA-87 混合双签名；自动路由 Plan B Rust 或 Plan A C11 引擎。
    """
    run_kat(engine=engine)
    _check_anti_debug()
    ws.lock_bytearray(password)
    algs = sorted(set(algs or ALL_ALGS))
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise CryptoError("至少选择一种加密算法")
    if not 1 <= layers <= MAX_LAYERS:
        raise CryptoError(f"层数必须在 1~{MAX_LAYERS} 之间")

    if params is not None:
        if len(params) == 3:
            t, m, p = params
            scrypt_log_n, pbkdf2_iters = (12, 1000) if allow_weak_test_kdf else (16, DEFAULT_PBKDF2_ITERS)
        else:
            t, m, p, scrypt_log_n, pbkdf2_iters = params
    else:
        t, m, p, scrypt_log_n, pbkdf2_iters = SECURITY_LEVELS[level]

    _check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, 0, allow_weak_test_kdf=allow_weak_test_kdf)
    progress = progress or (lambda *a: None)

    # Plan B: 纯 Rust PyO3 引擎执行路径
    if _use_rust(engine):
        dpapi_secret = None
        dpapi_blob = b""
        salt = secrets.token_bytes(32)
        try:
            if bind_dpapi:
                dpapi_secret = ws.make_locked(secrets.token_bytes(32))
                dpapi_blob = ws.dpapi_seal(dpapi_secret, salt)
            sign_sec_path = sign_sec[0] if sign_sec else None
            sign_sec_pw = bytes(sign_sec[1]) if sign_sec else None
            progress(0.1, "Rust 核心正在执行三重 KDF 与全认证级联加密…")
            _rust_mod.encrypt_file_v6(
                in_path, out_path, bytes(password),
                keyfile, list(shamir_shares) if shamir_shares else None,
                bytes(dpapi_secret) if dpapi_secret is not None else None,
                dpapi_blob if bind_dpapi else None,
                pqc_pub, sign_sec_path, sign_sec_pw, sign_verify_pub,
                salt, layers, algs, t, m, p, scrypt_log_n, pbkdf2_iters,
                chunk, store_orig_name, verify_after, allow_weak_test_kdf,
            )
            progress(1.0, "Rust 核心加密并回读校验完成")
            return
        except Exception as e:
            raise CryptoError(str(e))
        finally:
            _wipe(dpapi_secret)

    # Plan A: C11 微核 + OpenSSL/Rust cryptography 执行路径
    kf_buf = sh_buf = dpapi_secret = pqc_buf = None
    keys = None
    tmp = _tmp_path(out_path)
    try:
        flags = 0
        if keyfile:
            kf_buf = hash_keyfile_locked(keyfile)
            flags |= FLAG_KEYFILE
        if shamir_shares:
            try:
                sh_buf = shamir_split.combine_shares(shamir_shares)
            except ValueError as e:
                raise CryptoError(str(e))
            flags |= FLAG_SHAMIR

        salt = secrets.token_bytes(32)
        dpapi_blob = b""
        if bind_dpapi:
            dpapi_secret = ws.make_locked(secrets.token_bytes(32))
            dpapi_blob = ws.dpapi_seal(dpapi_secret, salt)
            flags |= FLAG_DPAPI

        kem_blob = b""
        if pqc_pub:
            try:
                pqc_buf, kem_blob = pqc_keys.hybrid_encapsulate(pqc_pub, protocol_ver=6)
            except ValueError as e:
                raise CryptoError(str(e))
            flags |= FLAG_PQC

        has_sig = bool(sign_sec)
        if has_sig:
            flags |= FLAG_SIGNED

        pub = struct.pack(
            PUB_FMT, MAGIC, VERSION, flags, layers, scrypt_log_n,
            t, m, pbkdf2_iters, p, len(dpapi_blob), salt
        )
        aad_pub = pub + dpapi_blob + kem_blob
        pad_len = MIN_PAD + secrets.randbelow(MAX_PAD - MIN_PAD + 1)
        orig_name = os.path.basename(in_path) if store_orig_name else ""
        cfg_pt = _pack_config_v6(algs, chunk, pad_len, orig_name)

        fsize = os.path.getsize(in_path)
        kdf_share = 0.45 if fsize > 0 else 0.85
        masters = _derive_triple_kdf_v6(
            password, kf_buf, sh_buf, dpapi_secret, pqc_buf,
            salt, aad_pub, layers, t, m, p, scrypt_log_n, pbkdf2_iters,
            lambda f, s: progress(f * kdf_share, s)
        )
        keys = _KeysV6(masters, salt, aad_pub)
        cfg_nonce = secrets.token_bytes(12)
        header = aad_pub + cfg_nonce + AESGCMSIV(keys.cfg).encrypt(cfg_nonce, cfg_pt, aad_pub)
        plan = keys.bind_header(header, algs)

        total = max(fsize, 1)
        done = 0
        rolling = hashlib.sha3_512()
        total_cipher = 0
        counter = 0

        with open(in_path, "rb") as fin, open(tmp, "wb") as fout:
            fout.write(header)
            cur = fin.read(chunk)
            while True:
                nxt = fin.read(chunk)
                last = len(nxt) == 0
                block_pt = (cur + secrets.token_bytes(pad_len)) if last else cur
                ct = _encrypt_chunk_v6(keys, plan, layers, counter, last, block_pt)
                tag = _chunk_mac_v6(keys.mac, keys.h_hdr, counter, last, ct)
                fout.write(struct.pack(">I", len(ct)))
                fout.write(ct)
                fout.write(tag)
                rolling.update(tag)
                total_cipher += len(ct)
                done += len(cur)
                counter += 1
                progress(kdf_share + (0.90 - kdf_share) * done / total,
                         f"v6 {layers} 层 × {len(algs)} 算法 全认证级联加密中…")
                if last:
                    break
                cur = nxt

            fout.write(struct.pack(">I", 0))
            trailer = _stream_trailer_v6(keys.trailer, keys.h_hdr, counter, total_cipher, rolling.digest())
            fout.write(trailer)
            if has_sig:
                sec_path, sec_pw = sign_sec
                progress(0.93, "正在执行 Ed25519 + ML-DSA-87 混合抗量子双签名…")
                digest64 = _sig_transcript(header, trailer)
                try:
                    sig_blob = pqc_keys.sign_digest_v2(
                        sec_path, sec_pw, digest64, allow_weak_test_kdf=allow_weak_test_kdf
                    )
                except ValueError as e:
                    raise CryptoError(str(e))
                fout.write(sig_blob)
            fout.flush()
            os.fsync(fout.fileno())

        if verify_after:
            progress(0.96, "正在磁盘只读回读校验密文、全局尾标与混合双签名…")
            min_d = min_chunk_overhead(algs, layers)
            max_d = chunk + MAX_PAD + max_chunk_overhead(algs, layers)
            with open(tmp, "rb") as fin:
                if fin.read(len(header)) != header:
                    raise CryptoError("写盘回读校验失败：头部不一致")
                _prescan_stream_v6(
                    fin, len(header), None, header, keys, min_d, max_d,
                    has_sig=has_sig, verify_pub=sign_verify_pub
                )

        os.replace(tmp, out_path)
        progress(1.0, "加密并回读校验完成")
    except Exception:
        _secure_delete(tmp)
        raise
    finally:
        if keys is not None:
            keys.wipe()
        for b in (kf_buf, sh_buf, dpapi_secret, pqc_buf):
            _wipe(b)


# ======================================================== v6 定容随机槽位隐身与双密码抗胁迫容器
def _pack_stealth_cfg_v6(algs, chunk: int, offset: int, byte_len: int, pad_len: int, orig_name: str) -> bytes:
    name_bytes = (orig_name or "").encode("utf-8")[:240]
    fixed = (
        STEALTH_MAGIC
        + bytes([len(algs)])
        + bytes(algs).ljust(8, b"\x00")
        + struct.pack(">IQQIH", chunk, offset, byte_len, pad_len, len(name_bytes))
        + name_bytes
    )
    return fixed + secrets.token_bytes(STEALTH_CFG_PT_LEN - len(fixed))


def _unpack_stealth_cfg_v6(cfg: bytes):
    if len(cfg) != STEALTH_CFG_PT_LEN or not ws.ct_equal(cfg[:6], STEALTH_MAGIC):
        raise CryptoError(STEALTH_OPAQUE_ERROR)
    nalg = cfg[6]
    algs = list(cfg[7:7 + nalg])
    chunk, offset, byte_len, pad_len, name_len = struct.unpack(">IQQIH", cfg[15:41])
    if not (1 <= nalg <= 8 and len(set(algs)) == nalg and all(a in ALGORITHMS for a in algs)
            and 1 <= chunk <= MAX_CHUNK and offset >= STEALTH_ARENA_START
            and byte_len >= 68 and MIN_PAD <= pad_len <= MAX_PAD and 0 <= name_len <= 240):
        raise CryptoError(STEALTH_OPAQUE_ERROR)
    orig_name = cfg[41:41 + name_len].decode("utf-8", errors="replace") if name_len else ""
    return algs, chunk, offset, byte_len, pad_len, orig_name


def _select_bucket_size(required_bytes: int, target_bucket: int = 0) -> int:
    min_need = ((required_bytes + STEALTH_ALIGN - 1) // STEALTH_ALIGN) * STEALTH_ALIGN
    if target_bucket and target_bucket > 0:
        if target_bucket < min_need:
            raise CryptoError(
                f"所选隐身容器总容量 ({target_bucket // 1024} KiB) 不足以容纳加密数据（至少需要 {min_need // 1024} KiB）"
            )
        return target_bucket
    for b in _AUTO_BUCKET_SIZES:
        if b >= min_need:
            return b
    # 大文件向上对齐到 64 MiB 整数倍
    step = 64 * 1024 * 1024
    return ((min_need + step - 1) // step) * step


def _exact_slice_len_v6(in_path: str, chunk: int, pad_len: int, algs, layers: int) -> int:
    """精确计算单文件在 v6 全认证级联下的磁盘切片字节长度（含 Camellia PKCS#7 精确块长）。"""
    fsize = os.path.getsize(in_path)
    num_chunks = 1 if fsize == 0 else (fsize + chunk - 1) // chunk
    total = 0
    rem = fsize
    for c in range(num_chunks):
        is_last = (c == num_chunks - 1)
        cur_pt_len = rem if is_last else chunk
        rem -= cur_pt_len
        cur_len = cur_pt_len + (pad_len if is_last else 0)
        # 内封 AES-GCM-SIV (+16)
        cur_len += 16
        # 中间 L 层（每层顺序虽随机，但长度仅取决于每步是否做 PKCS#7 对齐 —
        # 注意！由于 Camellia PKCS#7 填充取决于当前输入长度 mod 16，不同顺序可能差 0..15B！）
        # 因此仅用于估算容量上界；实际写入后得到精确 byte_len 再加密配置块！
        cur_len += layers * sum(ALGORITHMS[a][4] for a in algs)
        # 外封 XChaCha20-Poly1305 (+16) + 长度(4) + MAC(64)
        total += 4 + cur_len + 16 + MAC_LEN
    return total + 4 + TRAILER_LEN


def _write_stealth_slice_to_tmp(in_path: str, slice_tmp: str, slot_idx: int,
                                password: bytearray, kf_buf, sh_buf,
                                algs, st_profile, chunk: int, store_orig_name: bool,
                                progress, label: str):
    """
    先生成 salt 和密钥并加密切片到临时缓冲文件获得精确 byte_len，
    再用该 byte_len 和分配的随机 offset 封装 slot_bytes (400B)。
    注意：切片所有块的 AAD 使用 slot_aad = b"SFv6-Slot\x00" || u8(slot_idx) || salt（定长 43B），
    因此切片密文与 offset 独立，支持在 Arena 确定随机非重叠偏移后再安全封装配置块！
    """
    layers, t, m, p, scrypt_log_n, pbkdf2_iters = st_profile
    salt = secrets.token_bytes(32)
    slot_aad = b"SFv6-Slot\x00" + bytes([slot_idx]) + salt

    masters = _derive_triple_kdf_v6(
        password, kf_buf, sh_buf, None, None,
        salt, slot_aad, layers, t, m, p, scrypt_log_n, pbkdf2_iters,
        lambda f, s: progress(f * 0.5, s), label_prefix=label
    )
    keys = _KeysV6(masters, salt, slot_aad)
    try:
        plan = keys.bind_header(slot_aad, algs)
        fsize = os.path.getsize(in_path)
        pad_len = MIN_PAD + secrets.randbelow(MAX_PAD - MIN_PAD + 1)
        total = max(fsize, 1)
        done = 0
        rolling = hashlib.sha3_512()
        total_cipher = 0
        counter = 0
        written = 0

        with open(in_path, "rb") as fin, open(slice_tmp, "wb") as fout:
            cur = fin.read(chunk)
            while True:
                nxt = fin.read(chunk)
                last = len(nxt) == 0
                block_pt = (cur + secrets.token_bytes(pad_len)) if last else cur
                ct = _encrypt_chunk_v6(keys, plan, layers, counter, last, block_pt)
                tag = _chunk_mac_v6(keys.mac, keys.h_hdr, counter, last, ct)
                fout.write(struct.pack(">I", len(ct)))
                fout.write(ct)
                fout.write(tag)
                written += 4 + len(ct) + MAC_LEN
                rolling.update(tag)
                total_cipher += len(ct)
                done += len(cur)
                counter += 1
                progress(0.5 + 0.45 * done / total, f"{label}全认证隐身级联中…")
                if last:
                    break
                cur = nxt
            trailer = _stream_trailer_v6(keys.trailer, keys.h_hdr, counter, total_cipher, rolling.digest())
            fout.write(struct.pack(">I", 0))
            fout.write(trailer)
            written += 4 + TRAILER_LEN
            fout.flush()
            os.fsync(fout.fileno())

        orig_name = os.path.basename(in_path) if store_orig_name else ""
        return {
            "slot_idx": slot_idx,
            "salt": salt,
            "slot_aad": slot_aad,
            "keys": keys,
            "byte_len": written,
            "pad_len": pad_len,
            "orig_name": orig_name,
            "algs": algs,
            "chunk": chunk,
            "layers": layers,
        }
    except Exception:
        keys.wipe()
        raise


def _finalize_slot_bytes(meta: dict, offset: int) -> bytes:
    cfg_pt = _pack_stealth_cfg_v6(
        meta["algs"], meta["chunk"], offset, meta["byte_len"], meta["pad_len"], meta["orig_name"]
    )
    nonce = secrets.token_bytes(12)
    cfg_ct = AESGCMSIV(meta["keys"].cfg).encrypt(nonce, cfg_pt, meta["slot_aad"])
    return meta["salt"] + nonce + cfg_ct


def _copy_file_into(src_path: str, fout, offset: int):
    fout.seek(offset)
    with open(src_path, "rb") as fin:
        while True:
            blk = fin.read(1024 * 1024)
            if not blk:
                break
            fout.write(blk)


def _fill_random_range(fout, start: int, length: int):
    fout.seek(start)
    rem = length
    while rem > 0:
        n = min(1024 * 1024, rem)
        fout.write(secrets.token_bytes(n))
        rem -= n


def encrypt_stealth_container(in_path: str, out_path: str, password: bytearray,
                              keyfile=None, shamir_shares=None, algs=None,
                              store_orig_name: bool = True, progress=None,
                              stealth_profile=DEFAULT_STEALTH_PROFILE,
                              stealth_params=None, target_bucket: int = 0,
                              chunk: int = DEFAULT_CHUNK,
                              allow_weak_test_kdf: bool = False, engine=None):
    """生成 v6 零魔数定容随机槽位隐身容器（与双密码抗胁迫容器几何结构完全不可区分）。"""
    run_kat(engine=engine)
    _check_anti_debug()
    ws.lock_bytearray(password)
    algs = sorted(set(algs or ALL_ALGS))
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise CryptoError("至少选择一种加密算法")
    st_profile = stealth_params if stealth_params is not None else STEALTH_PROFILES[stealth_profile]
    layers, t, m, p, scrypt_log_n, pbkdf2_iters = st_profile
    _check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, 0, allow_weak_test_kdf=allow_weak_test_kdf)
    progress = progress or (lambda *a: None)

    if _use_rust(engine):
        try:
            progress(0.1, "Rust 核心正在生成定容零魔数隐身容器…")
            _rust_mod.encrypt_stealth_v6(
                in_path, out_path, bytes(password),
                keyfile, list(shamir_shares) if shamir_shares else None,
                algs, layers, t, m, p, scrypt_log_n, pbkdf2_iters,
                target_bucket, chunk, store_orig_name, allow_weak_test_kdf,
            )
            progress(1.0, "Rust 隐身容器加密并校验完成")
            return
        except Exception as e:
            raise CryptoError(str(e))

    kf_buf = sh_buf = None
    m0 = None
    tmp_slice = _tmp_path(out_path)
    tmp_out = _tmp_path(out_path)
    try:
        if keyfile:
            kf_buf = hash_keyfile_locked(keyfile)
        if shamir_shares:
            try:
                sh_buf = shamir_split.combine_shares(shamir_shares)
            except ValueError as e:
                raise CryptoError(str(e))

        chosen_slot = secrets.randbelow(2)
        m0 = _write_stealth_slice_to_tmp(
            in_path, tmp_slice, chosen_slot, password, kf_buf, sh_buf,
            algs, st_profile, chunk, store_orig_name,
            lambda f, s: progress(f * 0.85, s), "隐身容器 · "
        )
        # 对齐到 4 KiB 起始偏移，至少预留 32 KiB 随机余量，对齐到标准容量桶
        arena_first = ((STEALTH_ARENA_START + STEALTH_ALIGN - 1) // STEALTH_ALIGN) * STEALTH_ALIGN
        bucket = _select_bucket_size(arena_first + m0["byte_len"] + 32768, target_bucket)
        max_start_blk = (bucket - m0["byte_len"] - arena_first) // STEALTH_ALIGN
        off0 = arena_first + (secrets.randbelow(max_start_blk + 1) if max_start_blk > 0 else 0) * STEALTH_ALIGN
        slot_bytes = _finalize_slot_bytes(m0, off0)

        with open(tmp_out, "w+b") as fout:
            _fill_random_range(fout, 0, bucket)
            fout.seek(chosen_slot * STEALTH_SLOT_LEN)
            fout.write(slot_bytes)
            _copy_file_into(tmp_slice, fout, off0)
            fout.flush()
            os.fsync(fout.fileno())

            progress(0.94, "正在回读校验隐身容器完整性…")
            min_d = min_chunk_overhead(algs, layers)
            max_d = chunk + MAX_PAD + max_chunk_overhead(algs, layers)
            _prescan_stream_v6(
                fout, off0, off0 + m0["byte_len"], m0["slot_aad"], m0["keys"],
                min_d, max_d, has_sig=False, opaque_err=STEALTH_OPAQUE_ERROR
            )

        os.replace(tmp_out, out_path)
        progress(1.0, "v6 定容零特征隐身容器加密完成")
    except Exception:
        _secure_delete(tmp_out)
        raise
    finally:
        _secure_delete(tmp_slice)
        if m0 is not None:
            m0["keys"].wipe()
        _wipe(kf_buf); _wipe(sh_buf)


def encrypt_dual_deniable(decoy_path: str, secret_path: str, out_path: str,
                          outer_pw: bytearray, inner_pw: bytearray,
                          outer_kf=None, inner_kf=None, outer_shares=None, inner_shares=None,
                          algs=None, store_orig_name: bool = True, progress=None,
                          stealth_profile=DEFAULT_STEALTH_PROFILE,
                          stealth_params=None, target_bucket: int = 0,
                          chunk: int = DEFAULT_CHUNK,
                          allow_weak_test_kdf: bool = False, engine=None):
    """
    创建 v6 双密码定容抗胁迫隐蔽容器：
      - 外层伪装与内层机密随机分配到 Slot 0 / Slot 1，且各自放在 Arena 内互不重叠的 4 KiB 对齐随机偏移；
      - 容器总大小对齐至与单文件隐身完全相同的标准容量桶，消除体积暴露漏洞。
    """
    run_kat(engine=engine)
    _check_anti_debug()
    ws.lock_bytearray(outer_pw)
    ws.lock_bytearray(inner_pw)
    if not outer_pw or not inner_pw:
        raise CryptoError("外层伪装密码与内层机密密码均不能为空")
    if ws.ct_equal(outer_pw, inner_pw):
        raise CryptoError("外层伪装密码与内层机密密码绝对不能相同")
    algs = sorted(set(algs or ALL_ALGS))
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise CryptoError("至少选择一种加密算法")
    st_profile = stealth_params if stealth_params is not None else STEALTH_PROFILES[stealth_profile]
    layers, t, m, p, scrypt_log_n, pbkdf2_iters = st_profile
    _check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, 0, allow_weak_test_kdf=allow_weak_test_kdf)
    progress = progress or (lambda *a: None)

    if _use_rust(engine):
        try:
            progress(0.1, "Rust 核心正在生成定容双密码抗胁迫隐蔽容器…")
            _rust_mod.encrypt_dual_deniable_v6(
                decoy_path, secret_path, out_path, bytes(outer_pw), bytes(inner_pw),
                outer_kf, inner_kf,
                list(outer_shares) if outer_shares else None,
                list(inner_shares) if inner_shares else None,
                algs, layers, t, m, p, scrypt_log_n, pbkdf2_iters,
                target_bucket, chunk, store_orig_name, allow_weak_test_kdf,
            )
            progress(1.0, "Rust 双密码抗胁迫容器生成并校验完成")
            return
        except Exception as e:
            raise CryptoError(str(e))

    okf = ikf = osh = ish = None
    m_out = m_in = None
    tmp_s0, tmp_s1, tmp_out = _tmp_path(out_path), _tmp_path(out_path), _tmp_path(out_path)
    try:
        if outer_kf:
            okf = hash_keyfile_locked(outer_kf)
        if inner_kf:
            ikf = hash_keyfile_locked(inner_kf)
        if outer_shares:
            osh = shamir_split.combine_shares(outer_shares)
        if inner_shares:
            ish = shamir_split.combine_shares(inner_shares)

        # 随机掷硬币决定外层与内层分别落入哪个槽位 (0/1) 及前后偏移顺序
        outer_slot = secrets.randbelow(2)
        inner_slot = 1 - outer_slot

        m_out = _write_stealth_slice_to_tmp(
            decoy_path, tmp_s0, outer_slot, outer_pw, okf, osh,
            algs, st_profile, chunk, store_orig_name,
            lambda f, s: progress(f * 0.42, s), "[外层伪装] "
        )
        m_in = _write_stealth_slice_to_tmp(
            secret_path, tmp_s1, inner_slot, inner_pw, ikf, ish,
            algs, st_profile, chunk, store_orig_name,
            lambda f, s: progress(0.42 + f * 0.42, s), "[内层机密] "
        )

        arena_first = ((STEALTH_ARENA_START + STEALTH_ALIGN - 1) // STEALTH_ALIGN) * STEALTH_ALIGN
        span0 = ((m_out["byte_len"] + STEALTH_ALIGN - 1) // STEALTH_ALIGN) * STEALTH_ALIGN
        span1 = ((m_in["byte_len"] + STEALTH_ALIGN - 1) // STEALTH_ALIGN) * STEALTH_ALIGN
        min_req = arena_first + span0 + span1 + 32768
        bucket = _select_bucket_size(min_req, target_bucket)

        # 将剩余对齐空闲块随机拆分成 3 段间隙（前间隙、中间间隙、尾间隙），并随机交换前后次序
        free_blks = max(0, (bucket - arena_first - span0 - span1) // STEALTH_ALIGN)
        g1 = secrets.randbelow(free_blks + 1) if free_blks > 0 else 0
        g2 = secrets.randbelow(free_blks - g1 + 1) if (free_blks - g1) > 0 else 0
        if secrets.randbelow(2) == 0:
            off_out = arena_first + g1 * STEALTH_ALIGN
            off_in = off_out + span0 + g2 * STEALTH_ALIGN
        else:
            off_in = arena_first + g1 * STEALTH_ALIGN
            off_out = off_in + span1 + g2 * STEALTH_ALIGN

        slot_out_bytes = _finalize_slot_bytes(m_out, off_out)
        slot_in_bytes = _finalize_slot_bytes(m_in, off_in)

        with open(tmp_out, "w+b") as fout:
            _fill_random_range(fout, 0, bucket)
            fout.seek(outer_slot * STEALTH_SLOT_LEN); fout.write(slot_out_bytes)
            fout.seek(inner_slot * STEALTH_SLOT_LEN); fout.write(slot_in_bytes)
            _copy_file_into(tmp_s0, fout, off_out)
            _copy_file_into(tmp_s1, fout, off_in)
            fout.flush()
            os.fsync(fout.fileno())

            progress(0.92, "正在双区回读校验抗胁迫容器完整性…")
            min_d = min_chunk_overhead(algs, layers)
            max_d = chunk + MAX_PAD + max_chunk_overhead(algs, layers)
            _prescan_stream_v6(fout, off_out, off_out + m_out["byte_len"], m_out["slot_aad"], m_out["keys"], min_d, max_d, False, opaque_err=STEALTH_OPAQUE_ERROR)
            _prescan_stream_v6(fout, off_in, off_in + m_in["byte_len"], m_in["slot_aad"], m_in["keys"], min_d, max_d, False, opaque_err=STEALTH_OPAQUE_ERROR)

        os.replace(tmp_out, out_path)
        progress(1.0, "v6 定容双密码抗胁迫容器创建并校验完成")
    except Exception:
        _secure_delete(tmp_out)
        raise
    finally:
        _secure_delete(tmp_s0); _secure_delete(tmp_s1)
        if m_out is not None:
            m_out["keys"].wipe()
        if m_in is not None:
            m_in["keys"].wipe()
        for b in (okf, ikf, osh, ish):
            _wipe(b)


def _decrypt_stealth_v6(in_path: str, out_path: str, password: bytearray, kf_buf, sh_buf,
                        progress, meta_out, st_profile, allow_weak_test_kdf=False):
    layers, t, m, p, scrypt_log_n, pbkdf2_iters = st_profile
    _check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, 0, allow_weak_test_kdf=allow_weak_test_kdf)
    file_size = os.path.getsize(in_path)
    if file_size < STEALTH_ARENA_START + 68:
        raise CryptoError(STEALTH_OPAQUE_ERROR)

    matched = None
    cand_keys = []
    tmp = _tmp_path(out_path)
    try:
        with open(in_path, "rb") as fin:
            slots = [fin.read(STEALTH_SLOT_LEN), fin.read(STEALTH_SLOT_LEN)]
            # 全路径恒定工作量：永远对两个槽位跑完同等三重 KDF，不输出槽位号进度文案
            for idx, sl in enumerate(slots):
                salt = sl[:32]
                nonce = sl[32:44]
                cfg_ct = sl[44:]
                slot_aad = b"SFv6-Slot\x00" + bytes([idx]) + salt
                masters = _derive_triple_kdf_v6(
                    password, kf_buf, sh_buf, None, None,
                    salt, slot_aad, layers, t, m, p, scrypt_log_n, pbkdf2_iters,
                    lambda f, s, i=idx: progress((i + f) * 0.35, "正在执行隐身容器恒定工作量密钥派生…")
                )
                k_obj = _KeysV6(masters, salt, slot_aad)
                cand_keys.append(k_obj)
                try:
                    cfg_pt = AESGCMSIV(k_obj.cfg).decrypt(nonce, cfg_ct, slot_aad)
                    ok_magic = (len(cfg_pt) == STEALTH_CFG_PT_LEN) and ws.ct_equal(cfg_pt[:6], STEALTH_MAGIC)
                    if ok_magic and matched is None:
                        matched = (slot_aad, k_obj, cfg_pt)
                except InvalidTag:
                    pass

            if matched is None:
                raise CryptoError(STEALTH_OPAQUE_ERROR)

            slot_aad, keys, cfg_pt = matched
            for k_obj in cand_keys:
                if k_obj is not keys:
                    k_obj.wipe()

            algs, chunk, offset, byte_len, pad_len, orig_name = _unpack_stealth_cfg_v6(cfg_pt)
            if offset + byte_len > file_size:
                raise CryptoError(STEALTH_OPAQUE_ERROR)

            plan = keys.bind_header(slot_aad, algs)
            rev = [(lidx, list(reversed(lp))) for lidx, lp in reversed(plan)]
            min_d = min_chunk_overhead(algs, layers)
            max_d = chunk + MAX_PAD + max_chunk_overhead(algs, layers)

            # Pass-1: 纯只读预扫描全切片（零明文写盘）
            progress(0.72, "正在校验隐身容器全流完整性…")
            _prescan_stream_v6(
                fin, offset, offset + byte_len, slot_aad, keys,
                min_d, max_d, has_sig=False, opaque_err=STEALTH_OPAQUE_ERROR
            )

            # Pass-2: 解密并输出明文
            fin.seek(offset)
            counter = 0
            done = 0
            with open(tmp, "wb") as fout:
                raw_len = fin.read(4)
                cur_len = struct.unpack(">I", raw_len)[0]
                while True:
                    cur_data = fin.read(cur_len)
                    _ = fin.read(MAC_LEN)
                    nxt_len = struct.unpack(">I", fin.read(4))[0]
                    last = (nxt_len == 0)
                    try:
                        pt = _decrypt_chunk_v6(keys, rev, layers, counter, last, cur_data)
                    except InvalidTag:
                        raise CryptoError(STEALTH_OPAQUE_ERROR)
                    if last:
                        if len(pt) < pad_len:
                            raise CryptoError(STEALTH_OPAQUE_ERROR)
                        pt = pt[:-pad_len]
                    fout.write(pt)
                    done += cur_len + MAC_LEN + 4
                    counter += 1
                    progress(0.75 + 0.23 * min(done / max(byte_len, 1), 1.0), "正在还原隐身容器数据…")
                    if last:
                        break
                    cur_len = nxt_len
                fout.flush()
                os.fsync(fout.fileno())

        if isinstance(meta_out, dict):
            meta_out["orig_name"] = orig_name
            meta_out["version"] = 6
            meta_out["stealth"] = True
            # 注意：刻意不向外暴露 slot_idx，防止暴露外层/内层位置指纹
        os.replace(tmp, out_path)
        progress(1.0, "隐身容器解密完成")
        return layers, [ALGORITHMS[a][0] for a in algs]
    except CryptoError:
        _secure_delete(tmp)
        raise CryptoError(STEALTH_OPAQUE_ERROR)
    except Exception:
        _secure_delete(tmp)
        raise CryptoError(STEALTH_OPAQUE_ERROR)
    finally:
        for k_obj in cand_keys:
            k_obj.wipe()


# ======================================================== 统一解密入口 (v1~v6 + Stealth)
def decrypt_file(in_path, out_path, password: bytearray, keyfile=None, progress=None,
                 meta_out=None, shamir_shares=None, pqc_sec=None, pqc_pw: bytearray = None,
                 verify_pub: str = None, stealth_profile=DEFAULT_STEALTH_PROFILE,
                 stealth_params=None, allow_weak_test_kdf: bool = False, engine=None):
    """自动兼容解密 v1~v5 历史格式、v6 标准格式与 v6 零魔数隐身/抗胁迫容器。"""
    run_kat(engine=engine)
    _check_anti_debug()
    ws.lock_bytearray(password)
    progress = progress or (lambda *a: None)
    info = inspect_file(in_path)

    # 1. 无魔数文件 -> v6 隐身/抗胁迫容器路径
    if info is None:
        st_profile = stealth_params if stealth_params is not None else STEALTH_PROFILES[stealth_profile]
        if _use_rust(engine):
            layers, t, m, p, scrypt_log_n, pbkdf2_iters = st_profile
            try:
                progress(0.1, "Rust 核心正在执行恒定工作量隐身容器解密…")
                algs, orig_name = _rust_mod.decrypt_stealth_v6(
                    in_path, out_path, bytes(password),
                    keyfile, list(shamir_shares) if shamir_shares else None,
                    layers, t, m, p, scrypt_log_n, pbkdf2_iters, allow_weak_test_kdf,
                )
                if isinstance(meta_out, dict):
                    meta_out["orig_name"] = orig_name
                    meta_out["version"] = 6
                    meta_out["stealth"] = True
                progress(1.0, "隐身容器解密完成")
                return layers, [ALGORITHMS[a][0] for a in algs]
            except Exception:
                raise CryptoError(STEALTH_OPAQUE_ERROR)

        kf_buf = sh_buf = None
        try:
            if keyfile:
                kf_buf = hash_keyfile_locked(keyfile)
            if shamir_shares:
                try:
                    sh_buf = shamir_split.combine_shares(shamir_shares)
                except ValueError:
                    raise CryptoError(STEALTH_OPAQUE_ERROR)
            return _decrypt_stealth_v6(
                in_path, out_path, password, kf_buf, sh_buf, progress, meta_out,
                st_profile, allow_weak_test_kdf=allow_weak_test_kdf
            )
        finally:
            _wipe(kf_buf); _wipe(sh_buf)

    # 2. v1~v5 历史只读兼容层
    if info["version"] in (1, 2, 3):
        try:
            layers, names = legacy_v3.decrypt_file(in_path, out_path, password, keyfile, progress)
            if isinstance(meta_out, dict):
                meta_out.update({"orig_name": "", "version": info["version"], "stealth": False})
            return layers, names
        except legacy_v3.NeedKeyfile as e:
            raise NeedKeyfile(str(e))
        except legacy_v3.CryptoError as e:
            raise CryptoError(str(e))

    if info["version"] == 4:
        try:
            return legacy_v4.decrypt_file(in_path, out_path, password, keyfile, progress, meta_out=meta_out)
        except legacy_v4.NeedKeyfile as e:
            raise NeedKeyfile(str(e))
        except legacy_v4.CryptoError as e:
            raise CryptoError(str(e))

    if info["version"] == 5:
        try:
            return legacy_v5.decrypt_file(
                in_path, out_path, password, keyfile, progress, meta_out=meta_out,
                shamir_shares=shamir_shares, pqc_sec=pqc_sec, pqc_pw=pqc_pw, verify_pub=verify_pub
            )
        except legacy_v5.NeedKeyfile as e:
            raise NeedKeyfile(str(e))
        except legacy_v5.NeedShamir as e:
            raise NeedShamir(str(e))
        except legacy_v5.NeedPQC as e:
            raise NeedPQC(str(e))
        except legacy_v5.CryptoError as e:
            raise CryptoError(str(e))

    if info["version"] != 6:
        raise CryptoError("不支持的文件版本")

    # 3. v6 Plan B Rust 核心解密路径
    if _use_rust(engine):
        dpapi_secret = None
        try:
            with open(in_path, "rb") as fin:
                pub = fin.read(PUB_LEN)
                _, _, flags, layers, scrypt_log_n, t, m, pbkdf2_iters, p, dpapi_len, salt = struct.unpack(PUB_FMT, pub)
                _check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, dpapi_len, allow_weak_test_kdf=allow_weak_test_kdf)
                dpapi_blob = fin.read(dpapi_len) if dpapi_len else b""
            if flags & FLAG_KEYFILE and not keyfile:
                raise NeedKeyfile("此文件需要密钥文件才能解密")
            if flags & FLAG_SHAMIR and not shamir_shares:
                raise NeedShamir("此文件需要 Shamir 门限分片 (.sfshare) 才能解密")
            if flags & FLAG_PQC and (not pqc_sec or not pqc_pw):
                raise NeedPQC("此文件使用了混合后量子公钥加密，请提供 .sfsec 私钥与私钥密码")
            if flags & FLAG_DPAPI:
                if not dpapi_blob:
                    raise CryptoError("文件头缺少本机绑定数据")
                try:
                    dpapi_secret = ws.dpapi_unseal(dpapi_blob, salt)
                except (PermissionError, OSError) as e:
                    raise CryptoError(str(e))
            progress(0.1, "Rust 核心正在执行 Pass-1 零落盘预验证与全认证级联解密…")
            layers_out, algs_out, orig_name, signer_fp, signed_unver = _rust_mod.decrypt_file_v6(
                in_path, out_path, bytes(password),
                keyfile, list(shamir_shares) if shamir_shares else None,
                bytes(dpapi_secret) if dpapi_secret is not None else None,
                pqc_sec, bytes(pqc_pw) if pqc_pw is not None else None,
                verify_pub, allow_weak_test_kdf,
            )
            if isinstance(meta_out, dict):
                meta_out.update({
                    "orig_name": orig_name, "version": 6, "stealth": False,
                    "signer_fp": signer_fp, "signed_unverified": signed_unver,
                })
            progress(1.0, "Rust 核心解密完成，全流校验通过")
            return layers_out, [ALGORITHMS[a][0] for a in algs_out]
        except (NeedKeyfile, NeedShamir, NeedPQC, CryptoError):
            raise
        except Exception as e:
            raise CryptoError(str(e))
        finally:
            _wipe(dpapi_secret)

    # 4. v6 Plan A (C11 微核 + OpenSSL/Rust cryptography) 解密路径
    kf_buf = sh_buf = dpapi_secret = pqc_buf = None
    keys = None
    tmp = _tmp_path(out_path)
    try:
        with open(in_path, "rb") as fin:
            pub = fin.read(PUB_LEN)
            if len(pub) != PUB_LEN:
                raise CryptoError("文件头过短或已损坏")
            _, _, flags, layers, scrypt_log_n, t, m, pbkdf2_iters, p, dpapi_len, salt = struct.unpack(PUB_FMT, pub)
            _check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, dpapi_len, allow_weak_test_kdf=allow_weak_test_kdf)

            dpapi_blob = fin.read(dpapi_len) if dpapi_len else b""
            kem_blob = fin.read(pqc_keys.KEM_BLOB_LEN) if (flags & FLAG_PQC) else b""
            cfg_nonce = fin.read(12)
            cfg_ct = fin.read(CFG_CT_LEN)
            if (len(dpapi_blob) != dpapi_len
                    or (flags & FLAG_PQC and len(kem_blob) != pqc_keys.KEM_BLOB_LEN)
                    or len(cfg_nonce) != 12 or len(cfg_ct) != CFG_CT_LEN):
                raise CryptoError("文件头不完整或被截断")

            if flags & FLAG_KEYFILE:
                if not keyfile:
                    raise NeedKeyfile("此文件需要密钥文件才能解密")
                kf_buf = hash_keyfile_locked(keyfile)
            if flags & FLAG_SHAMIR:
                if not shamir_shares:
                    raise NeedShamir("此文件需要 Shamir 门限分片 (.sfshare) 才能解密")
                try:
                    sh_buf = shamir_split.combine_shares(shamir_shares)
                except ValueError as e:
                    raise CryptoError(str(e))
            if flags & FLAG_DPAPI:
                if not dpapi_blob:
                    raise CryptoError("文件头缺少本机绑定数据")
                try:
                    dpapi_secret = ws.dpapi_unseal(dpapi_blob, salt)
                except (PermissionError, OSError) as e:
                    raise CryptoError(str(e))
            if flags & FLAG_PQC:
                if not pqc_sec or not pqc_pw:
                    raise NeedPQC("此文件使用了混合后量子公钥加密，请先选择 .sfsec 私钥并输入私钥密码")
                try:
                    pqc_buf = pqc_keys.hybrid_decapsulate(
                        pqc_sec, pqc_pw, kem_blob, protocol_ver=6, allow_weak_test_kdf=allow_weak_test_kdf
                    )
                except ValueError as e:
                    raise CryptoError(str(e))

            has_sig = bool(flags & FLAG_SIGNED)
            if verify_pub and not has_sig:
                raise CryptoError("您指定了发送方公钥验签，但该文件未包含混合数字签名")

            aad_pub = pub + dpapi_blob + kem_blob
            header = aad_pub + cfg_nonce + cfg_ct
            data_start = fin.tell()

            rem_size = max(os.fstat(fin.fileno()).st_size - data_start, 1)
            kdf_share = 0.45 if rem_size > 65536 else 0.80
            masters = _derive_triple_kdf_v6(
                password, kf_buf, sh_buf, dpapi_secret, pqc_buf,
                salt, aad_pub, layers, t, m, p, scrypt_log_n, pbkdf2_iters,
                lambda f, s: progress(f * kdf_share, s)
            )
            keys = _KeysV6(masters, salt, aad_pub)

            try:
                cfg = AESGCMSIV(keys.cfg).decrypt(cfg_nonce, cfg_ct, aad_pub)
            except InvalidTag:
                raise CryptoError("密码或密钥材料错误（或文件头已被篡改）")

            algs, chunk, pad_len, orig_name = _unpack_config_v6(cfg)
            plan = keys.bind_header(header, algs)
            rev = [(lidx, list(reversed(lp))) for lidx, lp in reversed(plan)]
            min_d = min_chunk_overhead(algs, layers)
            max_d = chunk + MAX_PAD + max_chunk_overhead(algs, layers)

            # Pass-1: 纯只读全流预验证（签名 + 每块 MAC + 全局尾标 + EOF，零明文写盘！）
            progress(kdf_share + 0.05, "Pass-1：正在只读预校验全流完整性与混合双签名（明文未落盘）…")
            _, _, signer_fp, signed_unverified = _prescan_stream_v6(
                fin, data_start, None, header, keys, min_d, max_d,
                has_sig=has_sig, verify_pub=verify_pub
            )

            # Pass-2: 全部校验通过后才解密写盘
            fin.seek(data_start)
            done = 0
            counter = 0
            with open(tmp, "wb") as fout:
                cur_len = struct.unpack(">I", fin.read(4))[0]
                while True:
                    cur_data = fin.read(cur_len)
                    _ = fin.read(MAC_LEN)
                    nxt_len = struct.unpack(">I", fin.read(4))[0]
                    last = (nxt_len == 0)
                    try:
                        pt = _decrypt_chunk_v6(keys, rev, layers, counter, last, cur_data)
                    except InvalidTag:
                        raise CryptoError("内层全认证级联校验失败，文件已被篡改")
                    if last:
                        if len(pt) < pad_len:
                            raise CryptoError("填充剥离长度异常")
                        pt = pt[:-pad_len]
                    fout.write(pt)
                    done += cur_len + MAC_LEN + 4
                    counter += 1
                    progress(kdf_share + 0.10 + (0.88 - kdf_share) * min(done / rem_size, 1.0),
                             f"Pass-2：{layers} 层 × {len(algs)} 算法 逐层解密还原中…")
                    if last:
                        break
                    cur_len = nxt_len
                fout.flush()
                os.fsync(fout.fileno())

        if isinstance(meta_out, dict):
            meta_out.update({
                "orig_name": orig_name, "version": 6, "stealth": False,
                "signer_fp": signer_fp, "signed_unverified": signed_unverified,
            })
        os.replace(tmp, out_path)
        progress(1.0, "解密完成，全流与混合签名校验通过")
        return layers, [ALGORITHMS[a][0] for a in algs]
    except Exception:
        _secure_delete(tmp)
        raise
    finally:
        if keys is not None:
            keys.wipe()
        for b in (kf_buf, sh_buf, dpapi_secret, pqc_buf):
            _wipe(b)
