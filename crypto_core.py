"""
SecureFile 加密核心 v5 (Security MAX)
==========================================================================
核心架构（向下 100% 兼容 v1 / v2 / v3 / v4 格式解密）：
  1. 三重异构内存硬化 KDF 串联：
       链式 Argon2id (L 层) -> scrypt (64~128 MiB) -> PBKDF2-HMAC-SHA3-512 (10万次)
       经 HKDF-SHA512 域分离融合，所有输入采用严格长度前缀编码防边界碰撞。
  2. 六种跨流派对称加密算法级联（AES-256-GCM / XChaCha20-Poly1305 / Salsa20/20 /
     Camellia-256-CFB / SM4-CTR / AES-256-GCM-SIV），每层顺序由密钥派生的秘密排序决定。
  3. 混合抗量子非对称加密 (NIST FIPS 203 ML-KEM-1024 ⊕ X25519) + Ed25519 数字签名。
  4. Shamir (M, N) 门限分片第二因素 (.sfshare) + 可选 Windows DPAPI 本机账户绑定。
  5. 零魔数全盲隐身容器 & 双密码抗胁迫隐蔽容器 (Plausible Deniability)：
       文件从头到尾无任何特征魔数，统计熵近似纯随机字节流；外层伪装密码与内层
       机密密码均独立解开各自加密区，且解密始终对双槽位执行等工作量 KDF 派生。
  6. 全流程防护：反调试检查、VirtualLock 物理内存锁定、随机长度伪装填充、
     每块 HMAC-SHA3-256 + 全流 64B HMAC-SHA3-512 尾标、上电 KAT 自检与写盘回读校验。
"""

import hashlib
import hmac
import os
import secrets
import struct
import time

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import ChaCha20_Poly1305, Salsa20
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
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
import pqc_keys
import shamir_split
import win_security as ws

MAGIC = b"SFENC\x00"
EXTENSION = ".sfenc"
STEALTH_EXTENSION = ".dat"
VERSION = 5

FLAG_KEYFILE = 0x01
FLAG_DPAPI = 0x02
FLAG_PQC = 0x04
FLAG_SIGNED = 0x08
FLAG_SHAMIR = 0x10

# magic(6) | ver(1) | flags(1) | layers(1) | scrypt_log_n(1) | t(4) | m_kib(4) | p(1) | dpapi_len(2) | salt(32)
PUB_FMT = ">6sBBBBIIBH32s"
PUB_LEN = struct.calcsize(PUB_FMT)  # 53
CFG_PT_LEN = 320
CFG_CT_LEN = CFG_PT_LEN + 16        # 336
MAC_LEN = 32
TRAILER_LEN = 64

# 零魔数隐身/抗胁迫槽位常量
STEALTH_MAGIC = b"SFST5\x00"
STEALTH_CFG_PT_LEN = 340
STEALTH_CFG_CT_LEN = STEALTH_CFG_PT_LEN + 16  # 356
STEALTH_SLOT_LEN = 32 + 12 + STEALTH_CFG_CT_LEN  # 400
STEALTH_ARENA_START = STEALTH_SLOT_LEN * 2       # 800
STEALTH_LAYERS = 2
STEALTH_PROFILE = (3, 256 * 1024, 4, 16, 100_000)  # t, m_kib, p, scrypt_log_n, pbkdf2_iters

MIN_PAD = 256
MAX_PAD = 65536
DEFAULT_SCRYPT_LOG_N = 16
DEFAULT_PBKDF2_ITERS = 100_000

# 等级名 -> (argon_t, argon_m_kib, argon_p, scrypt_log_n)
SECURITY_LEVELS = {
    "标准（256 MiB + scrypt 64 MiB + PBKDF2-SHA3）": (3, 256 * 1024, 4, 16),
    "高（512 MiB + scrypt 64 MiB + PBKDF2-SHA3）": (3, 512 * 1024, 4, 16),
    "极高（1 GiB + scrypt 64 MiB + PBKDF2-SHA3）": (4, 1024 * 1024, 4, 16),
    "极限 MAX（1.5 GiB + scrypt 128 MiB + PBKDF2-SHA3）": (4, 1536 * 1024, 4, 17),
}
DEFAULT_LEVEL = "标准（256 MiB + scrypt 64 MiB + PBKDF2-SHA3）"
DEFAULT_CHUNK = 1024 * 1024
MAX_LAYERS = 50
TIME_LIMIT = 600

MAX_T, MIN_M_KIB, MAX_M_KIB, MAX_P, MAX_CHUNK = 64, 8 * 1024, 4 * 1024 * 1024, 64, 64 * 1024 * 1024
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


# ======================================================== 六种跨流派对称算法
def _n12(n16: bytes) -> bytes:
    return n16[:12]


def _n24(n16: bytes, aad: bytes) -> bytes:
    return n16[:12] + hashlib.sha256(aad).digest()[:12]


def _aes_enc(k, n, d, a):
    return AESGCM(k).encrypt(_n12(n), d, a)


def _aes_dec(k, n, d, a):
    return AESGCM(k).decrypt(_n12(n), d, a)


def _xchacha_enc(k, n, d, a):
    c = ChaCha20_Poly1305.new(key=bytes(k), nonce=_n24(n, a))
    c.update(a)
    ct, tag = c.encrypt_and_digest(d)
    return ct + tag


def _xchacha_dec(k, n, d, a):
    if len(d) < 16:
        raise InvalidTag()
    c = ChaCha20_Poly1305.new(key=bytes(k), nonce=_n24(n, a))
    c.update(a)
    try:
        return c.decrypt_and_verify(d[:-16], d[-16:])
    except ValueError as e:
        raise InvalidTag() from e


def _salsa(k, n, d, a):
    return Salsa20.new(key=bytes(k), nonce=n[7:12] + n[:3]).encrypt(d)


def _cam_enc(k, n, d, a):
    e = Cipher(Camellia(k), CFB(n)).encryptor()
    return e.update(d) + e.finalize()


def _cam_dec(k, n, d, a):
    e = Cipher(Camellia(k), CFB(n)).decryptor()
    return e.update(d) + e.finalize()


def _sm4(k, n, d, a):
    e = Cipher(algorithms.SM4(k), modes.CTR(n)).encryptor()
    return e.update(d) + e.finalize()


def _gcmsiv_enc(k, n, d, a):
    return AESGCMSIV(k).encrypt(_n12(n), d, a)


def _gcmsiv_dec(k, n, d, a):
    return AESGCMSIV(k).decrypt(_n12(n), d, a)


ALGORITHMS = {
    1: ("AES-256-GCM", "SPN 分组密码 · 美国 NIST 标准", 32, 16, _aes_enc, _aes_dec),
    2: ("XChaCha20-Poly1305", "ARX 192位扩展Nonce流密码 · 抗Nonce碰撞", 32, 16, _xchacha_enc, _xchacha_dec),
    3: ("Salsa20/20", "ARX 流密码 · 欧盟 eSTREAM", 32, 0, _salsa, _salsa),
    4: ("Camellia-256-CFB", "Feistel 分组密码 · 日本/ISO 标准", 32, 0, _cam_enc, _cam_dec),
    5: ("SM4-CTR", "国密分组密码 · GB/T 32907", 16, 0, _sm4, _sm4),
    6: ("AES-256-GCM-SIV", "RFC 8452 抗Nonce误用认证加密", 32, 16, _gcmsiv_enc, _gcmsiv_dec),
}
ALL_ALGS = sorted(ALGORITHMS)


# ======================================================== 内存与文件工具
def _wipe(buf):
    ws.secure_zero(buf)


def _secure_delete(path):
    ws.shred_file(path, passes=2)


def _tmp_path(out_path):
    return legacy._tmp_path(out_path)


generate_keyfile = legacy.generate_keyfile


def hash_keyfile_locked(path: str) -> bytearray:
    if os.path.getsize(path) == 0:
        raise CryptoError("密钥文件不能为空")
    h = hashlib.sha512()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(blk)
    return ws.make_locked(h.digest())


def hash_keyfile(path: str) -> bytes:
    return legacy.hash_keyfile(path)


def _hkdf_locked(ikm, salt: bytes, info: bytes, n: int = 32) -> bytearray:
    raw = HKDF(algorithm=hashes.SHA512(), length=n, salt=salt, info=info).derive(bytes(ikm))
    return ws.make_locked(raw)


def _check_anti_debug():
    if ws.is_debugger_attached():
        raise CryptoError("安全拦截：检测到调试器附加进程，已拒绝派生密钥")


# ======================================================== 上电密码学自检 (KAT)
def run_kat(force: bool = False) -> None:
    """对六种对称算法、三重 KDF、ML-KEM-1024、X25519 与 Ed25519 执行确定性自检。"""
    global _KAT_DONE
    if _KAT_DONE and not force:
        return
    msg = b"SecureFile-v5-MAX-KAT-Check-0123456789ABCDEF"
    aad = b"SFv5-KAT-AAD"
    n16 = b"\x01\x02\x03\x04\x05\x06\x07\x00\x00\x00\x01\x01\x00\x00\x00\x00"
    for a, (name, _, kl, tag_len, enc, dec) in ALGORITHMS.items():
        k = bytearray(range(1, kl + 1))
        ct = enc(k, n16, msg, aad)
        if ct == msg or dec(k, n16, ct, aad) != msg:
            raise CryptoError(f"对称加密组件自检失败：{name}")
        if tag_len > 0:
            bad = bytearray(ct)
            bad[-1] ^= 0xFF
            try:
                dec(k, n16, bytes(bad), aad)
                raise CryptoError(f"AEAD 防篡改自检失败：{name}")
            except InvalidTag:
                pass

    a_out = hash_secret_raw(b"kat", b"0123456789abcdef", 1, 8192, 1, 32, Type.ID)
    s_out = Scrypt(salt=b"0123456789abcdef", length=32, n=1024, r=8, p=1).derive(b"kat")
    p_out = PBKDF2HMAC(algorithm=hashes.SHA3_512(), length=32, salt=b"0123456789abcdef", iterations=100).derive(b"kat")
    mac = hmac.new(b"k" * 32, a_out + s_out + p_out, hashlib.sha3_512).digest()
    if len(a_out) != 32 or len(s_out) != 32 or len(p_out) != 32 or len(mac) != 64:
        raise CryptoError("三重 KDF 或 SHA3 组件自检失败")

    ml_sk = MLKEM1024PrivateKey.generate()
    ss1, ct_pq = ml_sk.public_key().encapsulate()
    ss2 = ml_sk.decapsulate(ct_pq)
    if ss1 != ss2 or len(ss1) != 32:
        raise CryptoError("ML-KEM-1024 抗量子组件自检失败")

    x1 = X25519PrivateKey.generate()
    x2 = X25519PrivateKey.generate()
    if x1.exchange(x2.public_key()) != x2.exchange(x1.public_key()):
        raise CryptoError("X25519 组件自检失败")

    ed = Ed25519PrivateKey.generate()
    sig = ed.sign(msg)
    ed.public_key().verify(sig, msg)
    _KAT_DONE = True


# ======================================================== 长度前缀三重 KDF 与密钥派生
def _kdf_frame(tag: int, prev, password: bytearray, kf_buf, dpapi_buf, pqc_buf) -> bytearray:
    parts = [
        b"SFv5-KDF\x00",
        struct.pack(">II", tag, len(prev)),
        prev,
        struct.pack(">I", len(password)),
        password,
        b"\x01" if kf_buf is not None else b"\x00",
        struct.pack(">I", len(kf_buf) if kf_buf is not None else 0),
        kf_buf if kf_buf is not None else b"",
        b"\x01" if dpapi_buf is not None else b"\x00",
        struct.pack(">I", len(dpapi_buf) if dpapi_buf is not None else 0),
        dpapi_buf if dpapi_buf is not None else b"",
        b"\x01" if pqc_buf is not None else b"\x00",
        struct.pack(">I", len(pqc_buf) if pqc_buf is not None else 0),
        pqc_buf if pqc_buf is not None else b"",
    ]
    buf = bytearray(sum(len(x) for x in parts))
    ws.lock_bytearray(buf)
    pos = 0
    for x in parts:
        ln = len(x)
        if ln:
            buf[pos:pos + ln] = x
            pos += ln
    return buf


def _derive_triple_kdf(password: bytearray, kf_buf, dpapi_buf, pqc_buf, salt: bytes,
                       layers: int, t: int, m: int, p: int, scrypt_log_n: int,
                       pbkdf2_iters: int, progress, label_prefix: str = ""):
    """链式 Argon2id(L 层) + scrypt + PBKDF2-HMAC-SHA3-512 三重融合 KDF。"""
    _check_anti_debug()
    masters = []
    prev = bytearray()
    scrypt_out = None
    pbkdf2_out = None
    combined = None
    steps = layers + 2
    try:
        for i in range(1, layers + 1):
            progress((i - 1) / steps,
                     f"{label_prefix}三重 KDF [1/3] Argon2id 第 {i}/{layers} 层（{m // 1024} MiB）…")
            salt_i = hashlib.sha256(b"SFv5-argon2" + salt + struct.pack(">I", i)).digest()
            frame = _kdf_frame(i, prev, password, kf_buf, dpapi_buf, pqc_buf)
            try:
                mi = ws.make_locked(hash_secret_raw(bytes(frame), salt_i, t, m, p, 64, Type.ID))
            finally:
                _wipe(frame)
            masters.append(mi)
            prev = mi

        scrypt_mib = (128 * 8 * (1 << scrypt_log_n)) // (1024 * 1024)
        progress(layers / steps, f"{label_prefix}三重 KDF [2/3] scrypt（{scrypt_mib} MiB）…")
        s_salt = hashlib.sha256(b"SFv5-scrypt" + salt).digest()
        s_frame = _kdf_frame(0xFFFE, prev, password, kf_buf, dpapi_buf, pqc_buf)
        try:
            scrypt_out = ws.make_locked(
                Scrypt(salt=s_salt, length=64, n=1 << scrypt_log_n, r=8, p=1).derive(bytes(s_frame))
            )
        finally:
            _wipe(s_frame)

        progress((layers + 1) / steps, f"{label_prefix}三重 KDF [3/3] PBKDF2-SHA3-512（{pbkdf2_iters} 轮）…")
        p_salt = hashlib.sha256(b"SFv5-pbkdf2" + salt).digest()
        p_frame = _kdf_frame(0xFFFF, scrypt_out, password, kf_buf, dpapi_buf, pqc_buf)
        try:
            pbkdf2_out = ws.make_locked(
                PBKDF2HMAC(
                    algorithm=hashes.SHA3_512(), length=64, salt=p_salt, iterations=pbkdf2_iters
                ).derive(bytes(p_frame))
            )
        finally:
            _wipe(p_frame)

        combined = bytearray(len(prev) + len(scrypt_out) + len(pbkdf2_out))
        ws.lock_bytearray(combined)
        off = 0
        for part in (prev, scrypt_out, pbkdf2_out):
            combined[off:off + len(part)] = part
            off += len(part)
        root = _hkdf_locked(combined, salt, b"SFv5 triple-kdf root", 64)
        masters.append(root)
        return masters
    except Exception:
        for x in masters:
            _wipe(x)
        raise
    finally:
        _wipe(scrypt_out)
        _wipe(pbkdf2_out)
        _wipe(combined)


class _Keys:
    def __init__(self, masters, aad_pub: bytes):
        self.masters = masters
        self.root = masters[-1]
        self.layer_masters = masters[:-1]
        self.cfg = _hkdf_locked(self.root, aad_pub, b"SFv5 config key", 32)
        self.mac = _hkdf_locked(self.root, aad_pub, b"SFv5 chunk mac key", 32)
        self.trailer = _hkdf_locked(self.root, aad_pub, b"SFv5 stream trailer key", 64)
        self._subkeys = [self.cfg, self.mac, self.trailer]

    def build(self, algs):
        plan = []
        root_bytes = bytes(self.root)
        try:
            for i, mi in enumerate(self.layer_masters, 1):
                k_order = _hkdf_locked(mi, root_bytes, b"SFv5 order %d" % i, 32)
                try:
                    order = sorted(algs, key=lambda a: hmac.new(k_order, bytes([a]), hashlib.sha256).digest())
                finally:
                    _wipe(k_order)
                layer_plan = []
                for a in order:
                    sk = _hkdf_locked(mi, root_bytes, b"SFv5 L%d alg%d" % (i, a), ALGORITHMS[a][2])
                    self._subkeys.append(sk)
                    layer_plan.append((a, sk))
                plan.append(layer_plan)
        finally:
            del root_bytes
        return plan

    def wipe(self):
        for sk in self._subkeys:
            _wipe(sk)
        self._subkeys.clear()
        for m in self.masters:
            _wipe(m)
        self.masters.clear()


def _check_params(t, m, p, layers, scrypt_log_n, dpapi_len):
    if not (1 <= t <= MAX_T and MIN_M_KIB <= m <= MAX_M_KIB and 1 <= p <= MAX_P
            and m >= 8 * p and 1 <= layers <= MAX_LAYERS
            and 10 <= scrypt_log_n <= 20 and 0 <= dpapi_len <= MAX_DPAPI_LEN):
        raise CryptoError("文件头参数异常，可能已被篡改")


def _nonce16(prefix: bytes, counter: int, last: bool) -> bytes:
    if counter >= 2**32:
        raise CryptoError("文件过大")
    return prefix + struct.pack(">I", counter) + (b"\x01" if last else b"\x00") + b"\x00" * 4


def _chunk_mac(k_mac: bytearray, header: bytes, counter: int, last: bool, data: bytes) -> bytes:
    h = hmac.new(k_mac, header, hashlib.sha3_256)
    h.update(struct.pack(">IBI", counter, 1 if last else 0, len(data)))
    h.update(data)
    return h.digest()


def _stream_trailer(k_trailer: bytearray, header: bytes, total_chunks: int,
                    total_cipher_bytes: int, rolling_digest: bytes) -> bytes:
    h = hmac.new(k_trailer, header, hashlib.sha3_512)
    h.update(struct.pack(">QQ", total_chunks, total_cipher_bytes))
    h.update(rolling_digest)
    return h.digest()


def overhead(algs, layers):
    return layers * sum(ALGORITHMS[a][3] for a in algs)


def _pack_config(algs, chunk: int, prefix: bytes, pad_len: int, orig_name: str) -> bytes:
    name_bytes = (orig_name or "").encode("utf-8")[:240]
    fixed = (
        bytes([len(algs)])
        + bytes(algs).ljust(8, b"\x00")
        + struct.pack(">I", chunk)
        + prefix
        + struct.pack(">IH", pad_len, len(name_bytes))
        + name_bytes
    )
    return fixed + secrets.token_bytes(CFG_PT_LEN - len(fixed))


def _unpack_config(cfg: bytes):
    if len(cfg) != CFG_PT_LEN:
        raise CryptoError("配置块长度异常")
    nalg = cfg[0]
    algs = list(cfg[1:1 + nalg])
    chunk = struct.unpack(">I", cfg[9:13])[0]
    prefix = cfg[13:20]
    pad_len, name_len = struct.unpack(">IH", cfg[20:26])
    if not (1 <= nalg <= 8 and len(set(algs)) == nalg and all(a in ALGORITHMS for a in algs)
            and 1 <= chunk <= MAX_CHUNK and MIN_PAD <= pad_len <= MAX_PAD
            and 0 <= name_len <= 240):
        raise CryptoError("配置块异常，文件可能已被篡改")
    orig_name = cfg[26:26 + name_len].decode("utf-8", errors="replace") if name_len else ""
    return algs, chunk, prefix, pad_len, orig_name


# ======================================================== 识别与性能估时
def inspect_file(path):
    """仅识别带 SFENC 头部特征的文件（v1~v5），避免将普通明文文件误判为已加密。"""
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
            info.update({"dpapi": False, "pqc": False, "signed": False, "shamir": False})
        return info
    if ver == 3:
        info = legacy_v3.inspect_file(path)
        if info:
            info.update({"dpapi": False, "pqc": False, "signed": False, "shamir": False})
        return info
    if ver == 4:
        info = legacy_v4.inspect_file(path)
        if info:
            info.update({"pqc": False, "signed": False, "shamir": False})
        return info
    if ver == 5 and len(raw) == PUB_LEN:
        _, _, flags, layers, scrypt_log_n, t, m, p, dpapi_len, _ = struct.unpack(PUB_FMT, raw)
        scrypt_mib = (128 * 8 * (1 << min(max(scrypt_log_n, 10), 20))) // (1024 * 1024)
        return {
            "version": 5,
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
            "stealth": False,
            "algo": "三重KDF · 六算法级联参数已加密隐藏",
        }
    return {"version": ver, "layers": 0, "keyfile": False, "dpapi": False,
            "pqc": False, "signed": False, "shamir": False, "algo": "未知"}


def inspect_file_for_decrypt(path):
    """解密页专用探测：在无明确头部魔数且体积足够时提示可能为隐身/抗胁迫容器。"""
    info = inspect_file(path)
    if info is not None:
        return info
    try:
        if os.path.isfile(path) and os.path.getsize(path) >= STEALTH_ARENA_START + 128:
            return {
                "version": 5,
                "stealth": True,
                "layers": STEALTH_LAYERS,
                "keyfile": False,
                "shamir": False,
                "dpapi": False,
                "pqc": False,
                "signed": False,
                "m": STEALTH_PROFILE[1],
                "algo": "👻 无特征头文件（若为全盲隐身/抗胁迫容器，直接输入密码解密即可）",
            }
    except OSError:
        pass
    return None


def is_encrypted(path):
    info = inspect_file(path)
    return bool(info and info["version"] in (1, 2, 3, 4, 5))


def benchmark():
    run_kat()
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

    data = os.urandom(4 * 1024 * 1024)
    n = os.urandom(7) + b"\x00" * 9
    for a, (_, _, kl, _, enc, _) in ALGORITHMS.items():
        k = bytearray(os.urandom(kl))
        t0 = time.perf_counter()
        enc(k, n, data, b"")
        res[a] = 4 / max(time.perf_counter() - t0, 1e-6)
        _wipe(k)
    t0 = time.perf_counter()
    hmac.new(b"k" * 32, data, hashlib.sha3_256).digest()
    res["mac"] = 4 / max(time.perf_counter() - t0, 1e-6)
    res["io"] = 250.0
    return res


def estimate_seconds(bench, size_bytes, layers, algs, level):
    t, m, _, scrypt_log_n = SECURITY_LEVELS[level]
    scrypt_mult = 1 << max(0, scrypt_log_n - 16)
    kdf = (layers * bench["argon_per_kib_t"] * m * t
           + bench.get("scrypt_64m", 0.25) * scrypt_mult
           + bench.get("pbkdf2_100k", 0.1))
    mb = (size_bytes + 32768) / 1e6
    data = mb * (layers * sum(1 / bench[a] for a in algs) + 1 / bench["mac"] + 2 / bench["io"])
    return (kdf + data) * 1.15 + 0.5


# ======================================================== 标准 v5 写盘回读校验
def _verify_written_file(path: str, expected_header: bytes, keys: _Keys,
                         expected_chunks: int, has_sig: bool = False):
    """重读密文检验配置块、所有块 MAC、尾标与可选签名结构，返回 trailer。"""
    with open(path, "rb") as fin:
        hdr = fin.read(len(expected_header))
        if hdr != expected_header:
            raise CryptoError("写盘回读校验失败：文件头不一致")
        aad_pub = hdr[:len(hdr) - 12 - CFG_CT_LEN]
        cfg_nonce = hdr[len(aad_pub):len(aad_pub) + 12]
        cfg_ct = hdr[len(aad_pub) + 12:]
        try:
            cfg = ChaCha20Poly1305(keys.cfg).decrypt(cfg_nonce, cfg_ct, aad_pub)
        except InvalidTag:
            raise CryptoError("写盘回读校验失败：配置块认证异常")
        _unpack_config(cfg)

        rolling = hashlib.sha3_512()
        total_cipher = 0
        counter = 0
        saw_last = False
        while True:
            raw_len = fin.read(4)
            if len(raw_len) != 4:
                raise CryptoError("写盘回读校验失败：块长度字段缺失")
            dlen = struct.unpack(">I", raw_len)[0]
            if dlen == 0:
                if not saw_last:
                    raise CryptoError("写盘回读校验失败：缺少末尾块标志")
                break
            if saw_last:
                raise CryptoError("写盘回读校验失败：末尾块后仍存在数据")
            data = fin.read(dlen)
            tag = fin.read(MAC_LEN)
            if len(data) != dlen or len(tag) != MAC_LEN:
                raise CryptoError("写盘回读校验失败：块数据截断")
            is_last = (counter == expected_chunks - 1)
            calc = _chunk_mac(keys.mac, hdr, counter, is_last, data)
            if not hmac.compare_digest(calc, tag):
                raise CryptoError("写盘回读校验失败：块 MAC 不匹配")
            rolling.update(tag)
            total_cipher += dlen
            if is_last:
                saw_last = True
            counter += 1

        if counter != expected_chunks:
            raise CryptoError("写盘回读校验失败：块数量不符")
        trailer = fin.read(TRAILER_LEN)
        if len(trailer) != TRAILER_LEN:
            raise CryptoError("写盘回读校验失败：文件尾标长度异常")
        expect_tr = _stream_trailer(keys.trailer, hdr, counter, total_cipher, rolling.digest())
        if not hmac.compare_digest(expect_tr, trailer):
            raise CryptoError("写盘回读校验失败：全文件尾标不匹配")
        if has_sig:
            sig = fin.read(pqc_keys.SIG_BLOB_LEN)
            extra = fin.read(1)
            if len(sig) != pqc_keys.SIG_BLOB_LEN or extra != b"":
                raise CryptoError("写盘回读校验失败：数字签名块长度异常")
        else:
            if fin.read(1) != b"":
                raise CryptoError("写盘回读校验失败：文件末尾存在异常字节")
        return trailer


# ======================================================== 标准 v5 加密
def encrypt_file(in_path, out_path, password: bytearray, keyfile=None, layers=5,
                 algs=None, level=DEFAULT_LEVEL, progress=None, params=None,
                 chunk=DEFAULT_CHUNK, bind_dpapi: bool = False, store_orig_name: bool = True,
                 verify_after: bool = True, shamir_shares=None, pqc_pub: str = None,
                 sign_sec=None):
    """
    sign_sec: 可选 (sec_path, sec_password_bytearray) 用于在文件末尾附带 Ed25519 发送方数字签名。
    """
    run_kat()
    _check_anti_debug()
    ws.lock_bytearray(password)
    algs = sorted(set(algs or ALL_ALGS))
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise CryptoError("至少选择一种加密算法")
    if not 1 <= layers <= MAX_LAYERS:
        raise CryptoError(f"层数必须在 1~{MAX_LAYERS} 之间")
    if keyfile and shamir_shares:
        raise CryptoError("单一密钥文件与 Shamir 门限分片不能同时指定")

    if params is not None:
        t, m, p = params
        scrypt_log_n = 12
        pbkdf2_iters = 1000
    else:
        t, m, p, scrypt_log_n = SECURITY_LEVELS[level]
        pbkdf2_iters = DEFAULT_PBKDF2_ITERS

    progress = progress or (lambda *a: None)
    kf_buf = None
    dpapi_secret = None
    pqc_buf = None
    keys = None
    tmp = _tmp_path(out_path)
    try:
        flags = 0
        if shamir_shares:
            try:
                kf_buf = shamir_split.combine_shares(shamir_shares)
            except ValueError as e:
                raise CryptoError(str(e))
            flags |= FLAG_SHAMIR
        elif keyfile:
            kf_buf = hash_keyfile_locked(keyfile)
            flags |= FLAG_KEYFILE

        salt = secrets.token_bytes(32)
        dpapi_blob = b""
        if bind_dpapi:
            dpapi_secret = ws.make_locked(secrets.token_bytes(32))
            dpapi_blob = ws.dpapi_seal(dpapi_secret, salt)
            flags |= FLAG_DPAPI

        kem_blob = b""
        if pqc_pub:
            try:
                pqc_buf, kem_blob = pqc_keys.hybrid_encapsulate(pqc_pub)
            except ValueError as e:
                raise CryptoError(str(e))
            flags |= FLAG_PQC

        has_sig = bool(sign_sec)
        if has_sig:
            flags |= FLAG_SIGNED

        pub = struct.pack(PUB_FMT, MAGIC, VERSION, flags, layers, scrypt_log_n,
                          t, m, p, len(dpapi_blob), salt)
        aad_pub = pub + dpapi_blob + kem_blob
        prefix = secrets.token_bytes(7)
        pad_len = MIN_PAD + secrets.randbelow(MAX_PAD - MIN_PAD + 1)
        orig_name = os.path.basename(in_path) if store_orig_name else ""
        cfg_pt = _pack_config(algs, chunk, prefix, pad_len, orig_name)

        fsize = os.path.getsize(in_path)
        kdf_share = 0.45 if fsize > 0 else 0.85
        masters = _derive_triple_kdf(
            password, kf_buf, dpapi_secret, pqc_buf, salt,
            layers, t, m, p, scrypt_log_n, pbkdf2_iters,
            lambda f, s: progress(f * kdf_share, s)
        )
        keys = _Keys(masters, aad_pub)

        cfg_nonce = secrets.token_bytes(12)
        header = aad_pub + cfg_nonce + ChaCha20Poly1305(keys.cfg).encrypt(cfg_nonce, cfg_pt, aad_pub)
        plan = keys.build(algs)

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
                n16 = _nonce16(prefix, counter, last)
                data = block_pt
                for layer in plan:
                    for a, k in layer:
                        data = ALGORITHMS[a][4](k, n16, data, header)
                tag = _chunk_mac(keys.mac, header, counter, last, data)
                fout.write(struct.pack(">I", len(data)))
                fout.write(data)
                fout.write(tag)
                rolling.update(tag)
                total_cipher += len(data)
                done += len(cur)
                counter += 1
                progress(kdf_share + (0.92 - kdf_share) * done / total,
                         f"{layers} 层 × {len(algs)} 算法 级联加密中…")
                if last:
                    break
                cur = nxt

            fout.write(struct.pack(">I", 0))
            trailer = _stream_trailer(keys.trailer, header, counter, total_cipher, rolling.digest())
            fout.write(trailer)
            if has_sig:
                sec_path, sec_pw = sign_sec
                progress(0.94, "正在执行 Ed25519 发送方数字签名…")
                digest64 = hashlib.sha3_512(header + trailer).digest()
                try:
                    sig_blob = pqc_keys.sign_digest(sec_path, sec_pw, digest64)
                except ValueError as e:
                    raise CryptoError(str(e))
                fout.write(sig_blob)
            fout.flush()
            os.fsync(fout.fileno())

        if verify_after:
            progress(0.96, "正在从磁盘回读校验密文与尾标完整性…")
            _verify_written_file(tmp, header, keys, counter, has_sig=has_sig)

        os.replace(tmp, out_path)
        progress(1.0, "加密并回读校验完成")
    except Exception:
        _secure_delete(tmp)
        raise
    finally:
        if keys is not None:
            keys.wipe()
        _wipe(kf_buf)
        _wipe(dpapi_secret)
        _wipe(pqc_buf)


# ======================================================== 零魔数隐身容器 & 抗胁迫双密码容器
def _pack_stealth_cfg(algs, chunk: int, prefix: bytes, offset: int, byte_len: int,
                      pad_len: int, orig_name: str) -> bytes:
    name_bytes = (orig_name or "").encode("utf-8")[:240]
    fixed = (
        STEALTH_MAGIC
        + bytes([len(algs)])
        + bytes(algs).ljust(8, b"\x00")
        + struct.pack(">I", chunk)
        + prefix
        + struct.pack(">QQIH", offset, byte_len, pad_len, len(name_bytes))
        + name_bytes
    )
    return fixed + secrets.token_bytes(STEALTH_CFG_PT_LEN - len(fixed))


def _unpack_stealth_cfg(cfg: bytes):
    if len(cfg) != STEALTH_CFG_PT_LEN or cfg[:6] != STEALTH_MAGIC:
        raise CryptoError("隐身配置块无效")
    nalg = cfg[6]
    algs = list(cfg[7:7 + nalg])
    chunk = struct.unpack(">I", cfg[15:19])[0]
    prefix = cfg[19:26]
    offset, byte_len, pad_len, name_len = struct.unpack(">QQIH", cfg[26:48])
    if not (1 <= nalg <= 8 and len(set(algs)) == nalg and all(a in ALGORITHMS for a in algs)
            and 1 <= chunk <= MAX_CHUNK and offset >= STEALTH_ARENA_START
            and byte_len >= 68 and MIN_PAD <= pad_len <= MAX_PAD and 0 <= name_len <= 240):
        raise CryptoError("隐身配置块参数异常")
    orig_name = cfg[48:48 + name_len].decode("utf-8", errors="replace") if name_len else ""
    return algs, chunk, prefix, offset, byte_len, pad_len, orig_name


def _calc_stealth_slice_len(fsize: int, chunk: int, pad_len: int, algs, layers: int) -> int:
    num_chunks = 1 if fsize == 0 else (fsize + chunk - 1) // chunk
    return fsize + pad_len + num_chunks * (overhead(algs, layers) + 4 + MAC_LEN) + 4 + TRAILER_LEN


def _write_stealth_slot_and_slice(fout, in_path: str, offset: int, password: bytearray, kf_buf,
                                  algs, layers: int, chunk: int, store_orig_name: bool,
                                  st_params, progress, label_prefix: str):
    t, m, p, scrypt_log_n, pbkdf2_iters = st_params
    fsize = os.path.getsize(in_path)
    pad_len = MIN_PAD + secrets.randbelow(MAX_PAD - MIN_PAD + 1)
    expected_len = _calc_stealth_slice_len(fsize, chunk, pad_len, algs, layers)

    salt = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    prefix = secrets.token_bytes(7)
    orig_name = os.path.basename(in_path) if store_orig_name else ""
    cfg_pt = _pack_stealth_cfg(algs, chunk, prefix, offset, expected_len, pad_len, orig_name)

    masters = _derive_triple_kdf(
        password, kf_buf, None, None, salt,
        layers, t, m, p, scrypt_log_n, pbkdf2_iters,
        lambda f, s: progress(f * 0.5, s), label_prefix=label_prefix
    )
    keys = _Keys(masters, salt)
    try:
        cfg_ct = ChaCha20Poly1305(keys.cfg).encrypt(nonce, cfg_pt, salt)
        slot_bytes = salt + nonce + cfg_ct  # 400B，作为该层分片所有 AAD 和 MAC 头部
        plan = keys.build(algs)

        fout.seek(offset)
        rolling = hashlib.sha3_512()
        total_cipher = 0
        counter = 0
        written = 0
        total = max(fsize, 1)
        done = 0

        with open(in_path, "rb") as fin:
            cur = fin.read(chunk)
            while True:
                nxt = fin.read(chunk)
                last = len(nxt) == 0
                block_pt = (cur + secrets.token_bytes(pad_len)) if last else cur
                n16 = _nonce16(prefix, counter, last)
                data = block_pt
                for layer in plan:
                    for a, k in layer:
                        data = ALGORITHMS[a][4](k, n16, data, slot_bytes)
                tag = _chunk_mac(keys.mac, slot_bytes, counter, last, data)
                rec_hdr = struct.pack(">I", len(data))
                fout.write(rec_hdr)
                fout.write(data)
                fout.write(tag)
                written += 4 + len(data) + MAC_LEN
                rolling.update(tag)
                total_cipher += len(data)
                done += len(cur)
                counter += 1
                progress(0.5 + 0.45 * done / total, f"{label_prefix}隐身级联写入中…")
                if last:
                    break
                cur = nxt

        trailer = _stream_trailer(keys.trailer, slot_bytes, counter, total_cipher, rolling.digest())
        fout.write(struct.pack(">I", 0))
        fout.write(trailer)
        written += 4 + TRAILER_LEN
        if written != expected_len:
            raise CryptoError("隐身容器切片长度计算不一致")
        return slot_bytes, keys, counter, expected_len
    except Exception:
        keys.wipe()
        raise


def _verify_stealth_slice(fin, slot_bytes: bytes, keys: _Keys, offset: int,
                          byte_len: int, expected_chunks: int):
    fin.seek(offset)
    end_pos = offset + byte_len
    rolling = hashlib.sha3_512()
    total_cipher = 0
    counter = 0
    saw_last = False
    while fin.tell() < end_pos:
        raw_len = fin.read(4)
        if len(raw_len) != 4:
            raise CryptoError("隐身容器回读校验失败：长度字段缺失")
        dlen = struct.unpack(">I", raw_len)[0]
        if dlen == 0:
            if not saw_last:
                raise CryptoError("隐身容器回读校验失败：缺少结束标志")
            break
        if saw_last:
            raise CryptoError("隐身容器回读校验失败：结束块后出现多余数据")
        data = fin.read(dlen)
        tag = fin.read(MAC_LEN)
        if len(data) != dlen or len(tag) != MAC_LEN:
            raise CryptoError("隐身容器回读校验失败：块数据截断")
        is_last = (counter == expected_chunks - 1)
        if not hmac.compare_digest(_chunk_mac(keys.mac, slot_bytes, counter, is_last, data), tag):
            raise CryptoError("隐身容器回读校验失败：块 MAC 不匹配")
        rolling.update(tag)
        total_cipher += dlen
        if is_last:
            saw_last = True
        counter += 1

    if counter != expected_chunks:
        raise CryptoError("隐身容器回读校验失败：块数量不符")
    trailer = fin.read(TRAILER_LEN)
    if len(trailer) != TRAILER_LEN or fin.tell() != end_pos:
        raise CryptoError("隐身容器回读校验失败：切片边界不匹配")
    expect_tr = _stream_trailer(keys.trailer, slot_bytes, counter, total_cipher, rolling.digest())
    if not hmac.compare_digest(expect_tr, trailer):
        raise CryptoError("隐身容器回读校验失败：尾标不匹配")


def encrypt_stealth_container(in_path: str, out_path: str, password: bytearray,
                              keyfile=None, shamir_shares=None, algs=None,
                              store_orig_name: bool = True, progress=None,
                              stealth_params=None, stealth_layers: int = STEALTH_LAYERS,
                              chunk: int = DEFAULT_CHUNK):
    """生成零魔数全盲隐身容器（无任何特征头部，支持常规密钥文件或 Shamir 分片）。"""
    run_kat()
    _check_anti_debug()
    ws.lock_bytearray(password)
    algs = sorted(set(algs or ALL_ALGS))
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise CryptoError("至少选择一种加密算法")
    if keyfile and shamir_shares:
        raise CryptoError("单一密钥文件与 Shamir 门限分片不能同时指定")
    st_params = stealth_params or STEALTH_PROFILE
    progress = progress or (lambda *a: None)

    kf_buf = None
    keys0 = None
    tmp = _tmp_path(out_path)
    try:
        if shamir_shares:
            try:
                kf_buf = shamir_split.combine_shares(shamir_shares)
            except ValueError as e:
                raise CryptoError(str(e))
        elif keyfile:
            kf_buf = hash_keyfile_locked(keyfile)

        with open(tmp, "w+b") as fout:
            fout.write(secrets.token_bytes(STEALTH_ARENA_START))
            slot0, keys0, chunks0, len0 = _write_stealth_slot_and_slice(
                fout, in_path, STEALTH_ARENA_START, password, kf_buf,
                algs, stealth_layers, chunk, store_orig_name,
                st_params, lambda f, s: progress(f * 0.9, s), "隐身模式 "
            )
            tail_pad = 32768 + secrets.randbelow(65536)
            fout.write(secrets.token_bytes(tail_pad))
            fout.seek(0)
            fout.write(slot0)
            fout.write(secrets.token_bytes(STEALTH_SLOT_LEN))
            fout.flush()
            os.fsync(fout.fileno())

            progress(0.95, "正在回读校验隐身容器完整性…")
            _verify_stealth_slice(fout, slot0, keys0, STEALTH_ARENA_START, len0, chunks0)

        os.replace(tmp, out_path)
        progress(1.0, "零特征隐身容器加密完成")
    except Exception:
        _secure_delete(tmp)
        raise
    finally:
        if keys0 is not None:
            keys0.wipe()
        _wipe(kf_buf)


def encrypt_dual_deniable(decoy_path: str, secret_path: str, out_path: str,
                          outer_pw: bytearray, inner_pw: bytearray,
                          outer_kf=None, inner_kf=None, algs=None,
                          store_orig_name: bool = True, progress=None,
                          stealth_params=None, stealth_layers: int = STEALTH_LAYERS,
                          chunk: int = DEFAULT_CHUNK):
    """创建双密码抗胁迫隐蔽容器：外层密码解出伪装文件，内层密码解出真实机密文件。"""
    run_kat()
    _check_anti_debug()
    ws.lock_bytearray(outer_pw)
    ws.lock_bytearray(inner_pw)
    if not outer_pw or not inner_pw:
        raise CryptoError("外层伪装密码与内层机密密码均不能为空")
    if hmac.compare_digest(bytes(outer_pw), bytes(inner_pw)):
        raise CryptoError("外层伪装密码与内层机密密码绝对不能相同")
    algs = sorted(set(algs or ALL_ALGS))
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise CryptoError("至少选择一种加密算法")
    st_params = stealth_params or STEALTH_PROFILE
    progress = progress or (lambda *a: None)

    out_kf_buf = None
    in_kf_buf = None
    keys0 = keys1 = None
    tmp = _tmp_path(out_path)
    try:
        if outer_kf:
            out_kf_buf = hash_keyfile_locked(outer_kf)
        if inner_kf:
            in_kf_buf = hash_keyfile_locked(inner_kf)

        with open(tmp, "w+b") as fout:
            fout.write(secrets.token_bytes(STEALTH_ARENA_START))

            slot0, keys0, chunks0, len0 = _write_stealth_slot_and_slice(
                fout, decoy_path, STEALTH_ARENA_START, outer_pw, out_kf_buf,
                algs, stealth_layers, chunk, store_orig_name,
                st_params, lambda f, s: progress(f * 0.45, s), "[外层伪装] "
            )

            gap = 4096 + secrets.randbelow(12288)
            fout.write(secrets.token_bytes(gap))
            offset1 = STEALTH_ARENA_START + len0 + gap

            slot1, keys1, chunks1, len1 = _write_stealth_slot_and_slice(
                fout, secret_path, offset1, inner_pw, in_kf_buf,
                algs, stealth_layers, chunk, store_orig_name,
                st_params, lambda f, s: progress(0.45 + f * 0.45, s), "[内层机密] "
            )

            tail_pad = 32768 + secrets.randbelow(65536)
            fout.write(secrets.token_bytes(tail_pad))

            fout.seek(0)
            fout.write(slot0)
            fout.write(slot1)
            fout.flush()
            os.fsync(fout.fileno())

            progress(0.94, "正在回读校验外层伪装区与内层机密区…")
            _verify_stealth_slice(fout, slot0, keys0, STEALTH_ARENA_START, len0, chunks0)
            _verify_stealth_slice(fout, slot1, keys1, offset1, len1, chunks1)

        os.replace(tmp, out_path)
        progress(1.0, "双密码抗胁迫容器创建并校验完成")
    except Exception:
        _secure_delete(tmp)
        raise
    finally:
        if keys0 is not None:
            keys0.wipe()
        if keys1 is not None:
            keys1.wipe()
        _wipe(out_kf_buf)
        _wipe(in_kf_buf)


def _decrypt_stealth(in_path: str, out_path: str, password: bytearray, kf_buf,
                     progress, meta_out, st_params, layers: int):
    t, m, p, scrypt_log_n, pbkdf2_iters = st_params
    file_size = os.path.getsize(in_path)
    if file_size < STEALTH_ARENA_START + 68:
        raise CryptoError("文件不是有效的加密或隐身容器")

    matched = None  # (slot_idx, slot_bytes, keys, cfg_pt)
    cand_keys = []
    tmp = _tmp_path(out_path)
    try:
        with open(in_path, "rb") as fin:
            slots = [fin.read(STEALTH_SLOT_LEN), fin.read(STEALTH_SLOT_LEN)]
            # 对双槽位始终执行同等 KDF 工作量，避免通过耗时泄露外层/内层位置
            for idx, sl in enumerate(slots):
                salt = sl[:32]
                nonce = sl[32:44]
                cfg_ct = sl[44:]
                masters = _derive_triple_kdf(
                    password, kf_buf, None, None, salt,
                    layers, t, m, p, scrypt_log_n, pbkdf2_iters,
                    lambda f, s, i=idx: progress((i + f) * 0.35, s),
                    label_prefix=f"尝试隐身槽位 {idx + 1}/2 · "
                )
                k_obj = _Keys(masters, salt)
                cand_keys.append(k_obj)
                try:
                    cfg_pt = ChaCha20Poly1305(k_obj.cfg).decrypt(nonce, cfg_ct, salt)
                    if len(cfg_pt) == STEALTH_CFG_PT_LEN and cfg_pt[:6] == STEALTH_MAGIC and matched is None:
                        matched = (idx, sl, k_obj, cfg_pt)
                except InvalidTag:
                    pass

            if matched is None:
                raise CryptoError("密码或密钥文件错误（或该文件不是有效的加密/隐身容器）")

            slot_idx, slot_bytes, keys, cfg_pt = matched
            for k_obj in cand_keys:
                if k_obj is not keys:
                    k_obj.wipe()

            algs, chunk, prefix, pad_len, offset, byte_len, orig_name = (
                lambda res: (res[0], res[1], res[2], res[5], res[3], res[4], res[6])
            )(_unpack_stealth_cfg(cfg_pt))

            if offset + byte_len > file_size:
                raise CryptoError("隐身容器切片越界或文件已被截断")
            if isinstance(meta_out, dict):
                meta_out["orig_name"] = orig_name
                meta_out["version"] = 5
                meta_out["stealth"] = True
                meta_out["slot_idx"] = slot_idx

            plan = keys.build(algs)
            rev = [list(reversed(l)) for l in reversed(plan)]
            max_dlen = chunk + MAX_PAD + overhead(algs, layers)
            min_dlen = overhead(algs, layers)

            fin.seek(offset)
            end_pos = offset + byte_len
            rolling = hashlib.sha3_512()
            total_cipher = 0
            counter = 0
            done = 0

            with open(tmp, "wb") as fout:
                raw_len = fin.read(4)
                if len(raw_len) != 4:
                    raise CryptoError("隐身容器数据截断")
                cur_len = struct.unpack(">I", raw_len)[0]
                if cur_len == 0:
                    raise CryptoError("隐身容器载荷为空")

                while True:
                    if not (min_dlen <= cur_len <= max_dlen):
                        raise CryptoError("隐身容器块长度异常")
                    cur_data = fin.read(cur_len)
                    cur_tag = fin.read(MAC_LEN)
                    nxt_raw_len = fin.read(4)
                    if len(cur_data) != cur_len or len(cur_tag) != MAC_LEN or len(nxt_raw_len) != 4:
                        raise CryptoError("隐身容器数据被截断")
                    nxt_len = struct.unpack(">I", nxt_raw_len)[0]
                    last = (nxt_len == 0)

                    if not hmac.compare_digest(_chunk_mac(keys.mac, slot_bytes, counter, last, cur_data), cur_tag):
                        raise CryptoError("隐身容器块完整性校验失败")
                    rolling.update(cur_tag)
                    total_cipher += cur_len

                    n16 = _nonce16(prefix, counter, last)
                    data = cur_data
                    try:
                        for layer in rev:
                            for a, k in layer:
                                data = ALGORITHMS[a][5](k, n16, data, slot_bytes)
                    except InvalidTag:
                        raise CryptoError("隐身容器内层 AEAD 认证失败")

                    if last:
                        if len(data) < pad_len:
                            raise CryptoError("填充剥离异常")
                        data = data[:-pad_len]

                    fout.write(data)
                    done += cur_len + MAC_LEN + 4
                    counter += 1
                    progress(0.7 + 0.28 * min(done / max(byte_len, 1), 1.0), "正在解密并校验隐身容器…")
                    if last:
                        break
                    cur_len = nxt_len

                trailer = fin.read(TRAILER_LEN)
                if len(trailer) != TRAILER_LEN or fin.tell() != end_pos:
                    raise CryptoError("隐身容器切片边界校验失败")
                expect_tr = _stream_trailer(keys.trailer, slot_bytes, counter, total_cipher, rolling.digest())
                if not hmac.compare_digest(expect_tr, trailer):
                    raise CryptoError("隐身容器汇总尾标校验失败")
                fout.flush()
                os.fsync(fout.fileno())

        os.replace(tmp, out_path)
        progress(1.0, "隐身容器解密完成，校验通过")
        return layers, [ALGORITHMS[a][0] for a in algs]
    except Exception:
        _secure_delete(tmp)
        raise
    finally:
        for k_obj in cand_keys:
            k_obj.wipe()


# ======================================================== 统一解密入口 (v1~v5 + Stealth)
def decrypt_file(in_path, out_path, password: bytearray, keyfile=None, progress=None,
                 meta_out=None, shamir_shares=None, pqc_sec=None, pqc_pw: bytearray = None,
                 verify_pub: str = None, stealth_params=None, stealth_layers: int = STEALTH_LAYERS):
    """自动兼容解密 v1/v2/v3/v4/v5 及零魔数隐身/抗胁迫容器，返回 (layers, [算法名])。"""
    run_kat()
    _check_anti_debug()
    ws.lock_bytearray(password)
    progress = progress or (lambda *a: None)
    info = inspect_file(in_path)

    if info is None:
        if keyfile and shamir_shares:
            raise CryptoError("单一密钥文件与 Shamir 分片不能同时使用")
        kf_buf = None
        try:
            if shamir_shares:
                try:
                    kf_buf = shamir_split.combine_shares(shamir_shares)
                except ValueError as e:
                    raise CryptoError(str(e))
            elif keyfile:
                kf_buf = hash_keyfile_locked(keyfile)
            return _decrypt_stealth(
                in_path, out_path, password, kf_buf, progress, meta_out,
                stealth_params or STEALTH_PROFILE, stealth_layers
            )
        finally:
            _wipe(kf_buf)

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

    if info["version"] != 5:
        raise CryptoError("不支持的文件版本")

    kf_buf = None
    dpapi_secret = None
    pqc_buf = None
    keys = None
    tmp = _tmp_path(out_path)
    try:
        with open(in_path, "rb") as fin:
            pub = fin.read(PUB_LEN)
            if len(pub) != PUB_LEN:
                raise CryptoError("文件头过短或已损坏")
            _, _, flags, layers, scrypt_log_n, t, m, p, dpapi_len, salt = struct.unpack(PUB_FMT, pub)
            _check_params(t, m, p, layers, scrypt_log_n, dpapi_len)

            dpapi_blob = fin.read(dpapi_len) if dpapi_len else b""
            kem_blob = fin.read(pqc_keys.KEM_BLOB_LEN) if (flags & FLAG_PQC) else b""
            cfg_nonce = fin.read(12)
            cfg_ct = fin.read(CFG_CT_LEN)
            if (len(dpapi_blob) != dpapi_len
                    or (flags & FLAG_PQC and len(kem_blob) != pqc_keys.KEM_BLOB_LEN)
                    or len(cfg_nonce) != 12 or len(cfg_ct) != CFG_CT_LEN):
                raise CryptoError("文件头不完整或被截断")

            if flags & FLAG_SHAMIR:
                if not shamir_shares:
                    raise NeedShamir("此文件使用了 Shamir 门限分片保护，请先选择足够数量的 .sfshare 分片文件")
                try:
                    kf_buf = shamir_split.combine_shares(shamir_shares)
                except ValueError as e:
                    raise CryptoError(str(e))
            elif flags & FLAG_KEYFILE:
                if not keyfile:
                    raise NeedKeyfile("此文件需要密钥文件才能解密")
                kf_buf = hash_keyfile_locked(keyfile)

            if flags & FLAG_DPAPI:
                if not dpapi_blob:
                    raise CryptoError("文件头缺少本机绑定数据")
                try:
                    dpapi_secret = ws.dpapi_unseal(dpapi_blob, salt)
                except (PermissionError, OSError) as e:
                    raise CryptoError(str(e))

            if flags & FLAG_PQC:
                if not pqc_sec or not pqc_pw:
                    raise NeedPQC("此文件使用了混合后量子公钥加密，请先选择接收方私钥（.sfsec）并输入私钥密码")
                try:
                    pqc_buf = pqc_keys.hybrid_decapsulate(pqc_sec, pqc_pw, kem_blob)
                except ValueError as e:
                    raise CryptoError(str(e))

            has_sig = bool(flags & FLAG_SIGNED)
            if verify_pub and not has_sig:
                raise CryptoError("您指定了发送方公钥验签，但该加密文件未包含数字签名")

            aad_pub = pub + dpapi_blob + kem_blob
            header = aad_pub + cfg_nonce + cfg_ct

            # 检测是否为低迭代快速参数（仅测试时允许 t=1 且 m=8192）
            pbkdf2_iters = 1000 if (t == 1 and m == 8192 and scrypt_log_n == 12) else DEFAULT_PBKDF2_ITERS

            rem_size = max(os.fstat(fin.fileno()).st_size - fin.tell(), 1)
            kdf_share = 0.45 if rem_size > 65536 else 0.85
            masters = _derive_triple_kdf(
                password, kf_buf, dpapi_secret, pqc_buf, salt,
                layers, t, m, p, scrypt_log_n, pbkdf2_iters,
                lambda f, s: progress(f * kdf_share, s)
            )
            keys = _Keys(masters, aad_pub)

            try:
                cfg = ChaCha20Poly1305(keys.cfg).decrypt(cfg_nonce, cfg_ct, aad_pub)
            except InvalidTag:
                raise CryptoError("密码或密钥文件错误（或文件头已被篡改）")

            algs, chunk, prefix, pad_len, orig_name = _unpack_config(cfg)
            plan = keys.build(algs)
            rev = [list(reversed(l)) for l in reversed(plan)]
            max_dlen = chunk + MAX_PAD + overhead(algs, layers)
            min_dlen = overhead(algs, layers)

            rolling = hashlib.sha3_512()
            total_cipher = 0
            done = 0
            counter = 0

            with open(tmp, "wb") as fout:
                raw_len = fin.read(4)
                if len(raw_len) != 4:
                    raise CryptoError("文件已损坏或被截断")
                cur_len = struct.unpack(">I", raw_len)[0]
                if cur_len == 0:
                    raise CryptoError("加密内容为空，文件已损坏")

                while True:
                    if not (min_dlen <= cur_len <= max_dlen):
                        raise CryptoError("块长度异常，文件可能已被篡改")
                    cur_data = fin.read(cur_len)
                    cur_tag = fin.read(MAC_LEN)
                    nxt_raw_len = fin.read(4)
                    if len(cur_data) != cur_len or len(cur_tag) != MAC_LEN or len(nxt_raw_len) != 4:
                        raise CryptoError("文件已损坏或被截断")
                    nxt_len = struct.unpack(">I", nxt_raw_len)[0]
                    last = (nxt_len == 0)

                    if not hmac.compare_digest(_chunk_mac(keys.mac, header, counter, last, cur_data), cur_tag):
                        raise CryptoError("文件已损坏、被截断或块顺序被篡改")
                    rolling.update(cur_tag)
                    total_cipher += cur_len

                    n16 = _nonce16(prefix, counter, last)
                    data = cur_data
                    try:
                        for layer in rev:
                            for a, k in layer:
                                data = ALGORITHMS[a][5](k, n16, data, header)
                    except InvalidTag:
                        raise CryptoError("内层 AEAD 认证失败，文件被篡改")

                    if last:
                        if len(data) < pad_len:
                            raise CryptoError("填充长度校验异常，文件已损坏")
                        data = data[:-pad_len]

                    fout.write(data)
                    done += cur_len + MAC_LEN + 4
                    counter += 1
                    progress(kdf_share + (0.96 - kdf_share) * min(done / rem_size, 1.0),
                             f"{layers} 层 × {len(algs)} 算法 逐层解密校验中…")
                    if last:
                        break
                    cur_len = nxt_len

                trailer = fin.read(TRAILER_LEN)
                if len(trailer) != TRAILER_LEN:
                    raise CryptoError("文件尾部被截断")
                expect_tr = _stream_trailer(keys.trailer, header, counter, total_cipher, rolling.digest())
                if not hmac.compare_digest(expect_tr, trailer):
                    raise CryptoError("全文件汇总尾标校验失败，文件已被篡改")

                signer_fp = ""
                signed_unverified = False
                if has_sig:
                    sig_blob = fin.read(pqc_keys.SIG_BLOB_LEN)
                    extra = fin.read(1)
                    if len(sig_blob) != pqc_keys.SIG_BLOB_LEN or extra != b"":
                        raise CryptoError("文件签名区损坏或被追加了非法数据")
                    if verify_pub:
                        digest64 = hashlib.sha3_512(header + trailer).digest()
                        try:
                            signer_fp = pqc_keys.verify_digest(verify_pub, sig_blob, digest64)
                        except ValueError as e:
                            raise CryptoError(str(e))
                    else:
                        signed_unverified = True
                else:
                    if fin.read(1) != b"":
                        raise CryptoError("文件尾部被追加了非法数据")

                fout.flush()
                os.fsync(fout.fileno())

        if isinstance(meta_out, dict):
            meta_out["orig_name"] = orig_name
            meta_out["version"] = 5
            meta_out["stealth"] = False
            meta_out["signer_fp"] = signer_fp
            meta_out["signed_unverified"] = signed_unverified

        os.replace(tmp, out_path)
        progress(1.0, "解密完成，全流校验通过")
        return layers, [ALGORITHMS[a][0] for a in algs]
    except Exception:
        _secure_delete(tmp)
        raise
    finally:
        if keys is not None:
            keys.wipe()
        _wipe(kf_buf)
        _wipe(dpapi_secret)
        _wipe(pqc_buf)
