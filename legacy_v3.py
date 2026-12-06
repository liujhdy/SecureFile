"""
SecureFile 加密核心 v3 —— 五算法级联 · 链式 Argon2id · 隐藏算法结构 · 可自定义
==========================================================================

五种加密算法（来自 4 个国家/组织、3 类不同数学结构）：
  1. AES-256-GCM         SPN 分组密码 + GMAC 认证     美国 NIST FIPS-197
  2. ChaCha20-Poly1305   ARX 流密码 + Poly1305 认证   IETF RFC 8439
  3. Salsa20/20          ARX 流密码                   欧盟 eSTREAM 入选
  4. Camellia-256-CFB    Feistel 分组密码             日本 / ISO/IEC 18033-3 / NESSIE
  5. SM4-CTR             非平衡 Feistel 分组密码      中国国家标准 GB/T 32907（国密）
用户可自由勾选算法组合和层数（1~50），每层每个算法使用独立密钥。

“复杂解密”机制：
  ① 链式 Argon2id：每一层都要做一次完整的 Argon2id，且第 i 层输入依赖第 i-1 层结果，
     无法并行；只有跑完全部 L 层才能验证密码 → 暴力破解每次猜测成本 × L。
       M1 = Argon2id(secret,        salt_1)
       Mi = Argon2id(M(i-1)||secret, salt_i)     salt_i = SHA-256(salt || i)
  ② 隐藏结构：使用了哪些算法、块大小、nonce 前缀都加密存放在“配置块”中，
     配置块密钥来自最后一层 ML。没有正确密码，攻击者连用了什么算法都不知道。
  ③ 密钥派生的秘密顺序：每一层中各算法的执行顺序由 HMAC(该层密钥, 算法ID) 排序决定，
     每层顺序都不同且只有知道密码才能还原。
  ④ 每块数据：L 层 × N 种算法依次加密，最后再加 HMAC-SHA3-256（加密后认证，
     具备密钥承诺），AEAD 算法额外各自带认证标签；文件头作为所有 AAD。
  ⑤ STREAM 分块构造（计数器 + 最后一块标志）防截断、重排、拼接。

v3 公开头部（142 字节）：
  magic(6) | ver=3 (1) | flags(1) | layers(1) | t(4) | m_kib(4) | p(1) | salt(32) |
  cfg_nonce(12) | cfg_ct(80)
配置块明文（64 字节，定长以隐藏算法数量）：
  n_alg(1) | alg_ids(8) | chunk(4) | prefix(7) | 随机填充(44)

兼容：v1 / v2 文件交给 legacy.py 解密。
"""

import hashlib
import hmac
import os
import secrets
import struct
import time

from argon2.low_level import Type, hash_secret_raw
from Crypto.Cipher import Salsa20
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.decrepit.ciphers.algorithms import Camellia
from cryptography.hazmat.decrepit.ciphers.modes import CFB
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

import legacy

MAGIC = b"SFENC\x00"
EXTENSION = ".sfenc"
VERSION = 3
FLAG_KEYFILE = 0x01

PUB_FMT = ">6sBBBIIB32s"
PUB_LEN = struct.calcsize(PUB_FMT)       # 50
CFG_PT_LEN = 64
CFG_CT_LEN = CFG_PT_LEN + 16
HEADER_LEN = PUB_LEN + 12 + CFG_CT_LEN   # 142
MAC_LEN = 32

SECURITY_LEVELS = {
    "标准（256 MiB）": (3, 256 * 1024, 4),
    "高（512 MiB）": (3, 512 * 1024, 4),
    "极高（1 GiB）": (4, 1024 * 1024, 4),
}
DEFAULT_LEVEL = "标准（256 MiB）"
DEFAULT_CHUNK = 1024 * 1024
MAX_LAYERS = 50
TIME_LIMIT = 600  # 解密时间上限（秒）

MAX_T, MIN_M_KIB, MAX_M_KIB, MAX_P, MAX_CHUNK = 64, 8 * 1024, 4 * 1024 * 1024, 64, 64 * 1024 * 1024


class CryptoError(Exception):
    pass


class NeedKeyfile(CryptoError):
    pass


# ======================================================== 五种算法
def _n12(n16):
    return n16[:12]


def _aes_enc(k, n, d, a): return AESGCM(k).encrypt(_n12(n), d, a)
def _aes_dec(k, n, d, a): return AESGCM(k).decrypt(_n12(n), d, a)
def _cc_enc(k, n, d, a): return ChaCha20Poly1305(k).encrypt(_n12(n), d, a)
def _cc_dec(k, n, d, a): return ChaCha20Poly1305(k).decrypt(_n12(n), d, a)


def _salsa(k, n, d, a):
    # 8 字节 nonce = counter(4)||last(1)||prefix[:3]，在单一密钥下唯一
    return Salsa20.new(key=k, nonce=n[7:12] + n[:3]).encrypt(d)


def _cam_enc(k, n, d, a):
    e = Cipher(Camellia(k), CFB(n)).encryptor()
    return e.update(d) + e.finalize()


def _cam_dec(k, n, d, a):
    e = Cipher(Camellia(k), CFB(n)).decryptor()
    return e.update(d) + e.finalize()


def _sm4(k, n, d, a):
    # IV 低 32 位为 0，块内计数不会溢出到块序号字段
    e = Cipher(algorithms.SM4(k), modes.CTR(n)).encryptor()
    return e.update(d) + e.finalize()


# id: (名称, 说明, 密钥长度, 额外开销, enc, dec)
ALGORITHMS = {
    1: ("AES-256-GCM", "SPN 分组密码 · 美国 NIST 标准", 32, 16, _aes_enc, _aes_dec),
    2: ("ChaCha20-Poly1305", "ARX 流密码 · IETF RFC 8439", 32, 16, _cc_enc, _cc_dec),
    3: ("Salsa20/20", "ARX 流密码 · 欧盟 eSTREAM", 32, 0, _salsa, _salsa),
    4: ("Camellia-256-CFB", "Feistel 分组密码 · 日本/ISO 标准", 32, 0, _cam_enc, _cam_dec),
    5: ("SM4-CTR", "国密分组密码 · GB/T 32907", 16, 0, _sm4, _sm4),
}
ALL_ALGS = sorted(ALGORITHMS)


# ======================================================== 工具
def _wipe(buf):
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def _secure_delete(path):
    legacy._secure_delete(path)


def _tmp_path(out_path):
    return legacy._tmp_path(out_path)


hash_keyfile = legacy.hash_keyfile
generate_keyfile = legacy.generate_keyfile


def _hkdf(ikm, salt, info, n=32) -> bytes:
    return HKDF(algorithm=hashes.SHA512(), length=n, salt=salt, info=info).derive(ikm)


def _check_params(t, m, p, layers):
    if not (1 <= t <= MAX_T and MIN_M_KIB <= m <= MAX_M_KIB and 1 <= p <= MAX_P
            and m >= 8 * p and 1 <= layers <= MAX_LAYERS):
        raise CryptoError("文件头参数异常，可能已被篡改")


def _chain_kdf(password, kf, salt, layers, t, m, p, progress):
    """链式 Argon2id，返回每层主密钥列表 [M1..ML]。"""
    secret = bytearray(password) + (kf if kf is not None else b"")
    masters = []
    prev = b""
    try:
        for i in range(1, layers + 1):
            progress((i - 1) / layers,
                     f"链式密钥派生 Argon2id 第 {i}/{layers} 层（{m // 1024} MiB）…")
            salt_i = hashlib.sha256(salt + struct.pack(">I", i)).digest()
            mi = bytearray(hash_secret_raw(bytes(prev) + bytes(secret), salt_i, t, m, p, 64, Type.ID))
            masters.append(mi)
            prev = mi
        return masters
    except Exception:
        for x in masters:
            _wipe(x)
        raise
    finally:
        _wipe(secret)


class _Keys:
    """由链式主密钥派生出的所有子密钥。"""

    def __init__(self, masters, header_pub):
        last = bytes(masters[-1])
        self.cfg = _hkdf(last, header_pub, b"SFv3 config")
        self.mac = _hkdf(last, header_pub, b"SFv3 chunk mac")
        self.masters = masters
        self.last = last

    def build(self, algs):
        """返回每层的 [(alg_id, key), ...]，顺序为密钥派生的秘密顺序。"""
        plan = []
        for i, mi in enumerate(self.masters, 1):
            mi = bytes(mi)
            k_order = _hkdf(mi, self.last, b"SFv3 order %d" % i)
            order = sorted(algs, key=lambda a: hmac.new(k_order, bytes([a]), hashlib.sha256).digest())
            plan.append([(a, _hkdf(mi, self.last, b"SFv3 L%d alg%d" % (i, a), ALGORITHMS[a][2]))
                         for a in order])
        return plan

    def wipe(self):
        for x in self.masters:
            _wipe(x)


def _nonce16(prefix, counter, last):
    if counter >= 2**32:
        raise CryptoError("文件过大")
    return prefix + struct.pack(">I", counter) + (b"\x01" if last else b"\x00") + b"\x00" * 4


def _chunk_mac(k_mac, header, counter, last, data):
    h = hmac.new(k_mac, header, hashlib.sha3_256)
    h.update(struct.pack(">IB", counter, last))
    h.update(data)
    return h.digest()


def overhead(algs, layers):
    return layers * sum(ALGORITHMS[a][3] for a in algs) + MAC_LEN


# ======================================================== 信息 / 估时
def inspect_file(path):
    try:
        with open(path, "rb") as f:
            raw = f.read(HEADER_LEN)
    except OSError:
        return None
    if len(raw) < 7 or raw[:6] != MAGIC:
        return None
    if raw[6] in (1, 2):
        return legacy.inspect_file(path)
    if raw[6] == 3 and len(raw) == HEADER_LEN:
        _, _, flags, layers, t, m, p, _ = struct.unpack(PUB_FMT, raw[:PUB_LEN])
        return {"version": 3, "layers": layers, "keyfile": bool(flags & FLAG_KEYFILE),
                "t": t, "m": m, "p": p, "algo": "算法组合已加密隐藏"}
    return {"version": raw[6], "layers": 0, "keyfile": False, "algo": "未知"}


def is_encrypted(path):
    info = inspect_file(path)
    return bool(info and info["version"] in (1, 2, 3))


def benchmark():
    """测量本机性能，用于估算解密时间。"""
    res = {}
    salt = os.urandom(16)
    t0 = time.perf_counter()
    hash_secret_raw(b"bench", salt, 1, 64 * 1024, 4, 32, Type.ID)
    res["argon_per_kib_t"] = (time.perf_counter() - t0) / (64 * 1024)
    data = os.urandom(4 * 1024 * 1024)
    n = os.urandom(7) + b"\x00" * 9
    for a, (_, _, kl, _, enc, _) in ALGORITHMS.items():
        k = os.urandom(kl)
        t0 = time.perf_counter()
        enc(k, n, data, b"")
        res[a] = 4 / max(time.perf_counter() - t0, 1e-6)   # MB/s
    t0 = time.perf_counter()
    hmac.new(b"k" * 32, data, hashlib.sha3_256).digest()
    res["mac"] = 4 / max(time.perf_counter() - t0, 1e-6)
    res["io"] = 250.0  # 保守估计磁盘读写 MB/s
    return res


def estimate_seconds(bench, size_bytes, layers, algs, level):
    t, m, _ = SECURITY_LEVELS[level]
    kdf = layers * bench["argon_per_kib_t"] * m * t
    mb = size_bytes / 1e6
    data = mb * (layers * sum(1 / bench[a] for a in algs) + 1 / bench["mac"] + 2 / bench["io"])
    return (kdf + data) * 1.15 + 0.5   # 留 15% 余量


# ======================================================== 加密
def encrypt_file(in_path, out_path, password: bytearray, keyfile=None, layers=3,
                 algs=None, level=DEFAULT_LEVEL, progress=None, params=None, chunk=DEFAULT_CHUNK):
    algs = sorted(set(algs or ALL_ALGS))
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise CryptoError("至少选择一种加密算法")
    if not 1 <= layers <= MAX_LAYERS:
        raise CryptoError(f"层数必须在 1~{MAX_LAYERS} 之间")
    t, m, p = params or SECURITY_LEVELS[level]
    progress = progress or (lambda *a: None)
    kf = hash_keyfile(keyfile) if keyfile else None

    salt = secrets.token_bytes(32)
    pub = struct.pack(PUB_FMT, MAGIC, VERSION, FLAG_KEYFILE if kf else 0, layers, t, m, p, salt)
    prefix = secrets.token_bytes(7)
    cfg_pt = (bytes([len(algs)]) + bytes(algs).ljust(8, b"\x00") + struct.pack(">I", chunk)
              + prefix + secrets.token_bytes(CFG_PT_LEN - 20))

    kdf_share = 0.5 if os.path.getsize(in_path) > 0 else 0.95
    masters = _chain_kdf(password, kf, salt, layers, t, m, p,
                         lambda f, s: progress(f * kdf_share, s))
    keys = _Keys(masters, pub)
    tmp = _tmp_path(out_path)
    try:
        cfg_nonce = secrets.token_bytes(12)
        header = pub + cfg_nonce + ChaCha20Poly1305(keys.cfg).encrypt(cfg_nonce, cfg_pt, pub)
        plan = keys.build(algs)
        total = max(os.path.getsize(in_path), 1)
        done = 0
        with open(in_path, "rb") as fin, open(tmp, "wb") as fout:
            fout.write(header)
            counter = 0
            cur = fin.read(chunk)
            while True:
                nxt = fin.read(chunk)
                last = len(nxt) == 0
                n16 = _nonce16(prefix, counter, last)
                data = cur
                for layer in plan:
                    for a, k in layer:
                        data = ALGORITHMS[a][4](k, n16, data, header)
                fout.write(data + _chunk_mac(keys.mac, header, counter, last, data))
                done += len(cur)
                progress(kdf_share + (1 - kdf_share) * done / total,
                         f"{layers} 层 × {len(algs)} 算法 级联加密中…")
                if last:
                    break
                cur, counter = nxt, counter + 1
            fout.flush()
            os.fsync(fout.fileno())
        os.replace(tmp, out_path)
    except Exception:
        _secure_delete(tmp)
        raise
    finally:
        keys.wipe()


# ======================================================== 解密
def decrypt_file(in_path, out_path, password: bytearray, keyfile=None, progress=None):
    """返回 (layers, [算法名])。"""
    progress = progress or (lambda *a: None)
    info = inspect_file(in_path)
    if info is None:
        raise CryptoError("不是有效的加密文件")
    if info["version"] in (1, 2):
        try:
            n = legacy.decrypt_file(in_path, out_path, password, keyfile, progress)
        except legacy.CryptoError as e:
            raise CryptoError(str(e))
        return n, ["(旧版格式)"]
    if info["version"] != 3:
        raise CryptoError("不支持的文件版本")

    with open(in_path, "rb") as fin:
        header = fin.read(HEADER_LEN)
        pub = header[:PUB_LEN]
        _, _, flags, layers, t, m, p, salt = struct.unpack(PUB_FMT, pub)
        _check_params(t, m, p, layers)
        kf = None
        if flags & FLAG_KEYFILE:
            if not keyfile:
                raise NeedKeyfile("此文件需要密钥文件才能解密")
            kf = hash_keyfile(keyfile)

        size = os.fstat(fin.fileno()).st_size - HEADER_LEN
        kdf_share = 0.5 if size > MAC_LEN else 0.95
        masters = _chain_kdf(password, kf, salt, layers, t, m, p,
                             lambda f, s: progress(f * kdf_share, s))
        keys = _Keys(masters, pub)
        tmp = _tmp_path(out_path)
        try:
            try:
                cfg = ChaCha20Poly1305(keys.cfg).decrypt(header[PUB_LEN:PUB_LEN + 12],
                                                         header[PUB_LEN + 12:], pub)
            except InvalidTag:
                raise CryptoError("密码或密钥文件错误（或文件头被篡改）")
            nalg = cfg[0]
            algs = list(cfg[1:1 + nalg])
            chunk = struct.unpack(">I", cfg[9:13])[0]
            prefix = cfg[13:20]
            if not (1 <= nalg <= 8 and all(a in ALGORITHMS for a in algs) and 1 <= chunk <= MAX_CHUNK):
                raise CryptoError("配置块异常")
            plan = keys.build(algs)
            rev = [list(reversed(l)) for l in reversed(plan)]
            n = chunk + overhead(algs, layers)
            done = 0
            with open(tmp, "wb") as fout:
                counter = 0
                cur = fin.read(n)
                while True:
                    if len(cur) < overhead(algs, layers):
                        raise CryptoError("文件已损坏或被截断")
                    nxt = fin.read(n)
                    last = len(nxt) == 0
                    data, tag = cur[:-MAC_LEN], cur[-MAC_LEN:]
                    if not hmac.compare_digest(_chunk_mac(keys.mac, header, counter, last, data), tag):
                        raise CryptoError("文件已损坏、被截断或被篡改")
                    n16 = _nonce16(prefix, counter, last)
                    try:
                        for layer in rev:
                            for a, k in layer:
                                data = ALGORITHMS[a][5](k, n16, data, header)
                    except InvalidTag:
                        raise CryptoError("内层认证失败，文件被篡改")
                    fout.write(data)
                    done += len(cur)
                    progress(kdf_share + (1 - kdf_share) * done / max(size, 1),
                             f"{layers} 层 × {nalg} 算法 逐层解密校验中…")
                    if last:
                        break
                    cur, counter = nxt, counter + 1
                fout.flush()
                os.fsync(fout.fileno())
            os.replace(tmp, out_path)
            return layers, [ALGORITHMS[a][0] for a in algs]
        except Exception:
            _secure_delete(tmp)
            raise
        finally:
            keys.wipe()
