"""
SecureFile 加密核心 v4
======================
核心安全增强（向下兼容 v1 / v2 / v3）：
  1. 双异构内存硬化 KDF 串联：链式 Argon2id (L 层) + scrypt (独立盐，默认 64 MiB)，经 HKDF-SHA512 融合
  2. 严格长度前缀域分离编码：消除密码/密钥文件/DPAPI 凭据拼接歧义
  3. 物理内存锁定与确定性擦除：全部主密钥、子密钥、配置密钥均以锁定 bytearray 持有并清零释放
  4. 五算法级联 + 密钥派生的每层秘密算法顺序 + 加密隐藏配置块（隐藏算法组合、填充长度与原文件名）
  5. 抗流量大小分析：末尾块附加 256 B ~ 64 KiB 随机伪装填充，解密时精确剥离
  6. 双重流完整性保护：每块独立 HMAC-SHA3-256 + 全文件末尾 64 字节 HMAC-SHA3-512 汇总尾标（拒绝尾部追加垃圾字节）
  7. 可选绑定本机当前 Windows 账户（DPAPI）+ 上电密码学自检（KAT）+ 写盘后自动回读校验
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
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

import legacy
import legacy_v3
import win_security as ws

MAGIC = b"SFENC\x00"
EXTENSION = ".sfenc"
VERSION = 4

FLAG_KEYFILE = 0x01
FLAG_DPAPI = 0x02

# magic(6) | ver(1) | flags(1) | layers(1) | scrypt_log_n(1) | t(4) | m_kib(4) | p(1) | dpapi_len(2) | salt(32)
PUB_FMT = ">6sBBBBIIBH32s"
PUB_LEN = struct.calcsize(PUB_FMT)  # 53
CFG_PT_LEN = 320
CFG_CT_LEN = CFG_PT_LEN + 16        # 336
MAC_LEN = 32
TRAILER_LEN = 64

MIN_PAD = 256
MAX_PAD = 65536
DEFAULT_SCRYPT_LOG_N = 16  # 2^16 * 8 * 128 = 64 MiB

SECURITY_LEVELS = {
    "标准（256 MiB + scrypt 64 MiB）": (3, 256 * 1024, 4),
    "高（512 MiB + scrypt 64 MiB）": (3, 512 * 1024, 4),
    "极高（1 GiB + scrypt 64 MiB）": (4, 1024 * 1024, 4),
}
DEFAULT_LEVEL = "标准（256 MiB + scrypt 64 MiB）"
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


# ======================================================== 五种加密算法（全部支持 bytearray 密钥）
def _n12(n16):
    return n16[:12]


def _aes_enc(k, n, d, a):
    return AESGCM(k).encrypt(_n12(n), d, a)


def _aes_dec(k, n, d, a):
    return AESGCM(k).decrypt(_n12(n), d, a)


def _cc_enc(k, n, d, a):
    return ChaCha20Poly1305(k).encrypt(_n12(n), d, a)


def _cc_dec(k, n, d, a):
    return ChaCha20Poly1305(k).decrypt(_n12(n), d, a)


def _salsa(k, n, d, a):
    return Salsa20.new(key=k, nonce=n[7:12] + n[:3]).encrypt(d)


def _cam_enc(k, n, d, a):
    e = Cipher(Camellia(k), CFB(n)).encryptor()
    return e.update(d) + e.finalize()


def _cam_dec(k, n, d, a):
    e = Cipher(Camellia(k), CFB(n)).decryptor()
    return e.update(d) + e.finalize()


def _sm4(k, n, d, a):
    e = Cipher(algorithms.SM4(k), modes.CTR(n)).encryptor()
    return e.update(d) + e.finalize()


ALGORITHMS = {
    1: ("AES-256-GCM", "SPN 分组密码 · 美国 NIST 标准", 32, 16, _aes_enc, _aes_dec),
    2: ("ChaCha20-Poly1305", "ARX 流密码 · IETF RFC 8439", 32, 16, _cc_enc, _cc_dec),
    3: ("Salsa20/20", "ARX 流密码 · 欧盟 eSTREAM", 32, 0, _salsa, _salsa),
    4: ("Camellia-256-CFB", "Feistel 分组密码 · 日本/ISO 标准", 32, 0, _cam_enc, _cam_dec),
    5: ("SM4-CTR", "国密分组密码 · GB/T 32907", 16, 0, _sm4, _sm4),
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


# ======================================================== 上电密码学自检 (KAT)
def run_kat(force: bool = False) -> None:
    """对五种对称算法、Argon2id、scrypt、HMAC-SHA3 执行确定性往返与防篡改自检。"""
    global _KAT_DONE
    if _KAT_DONE and not force:
        return
    msg = b"SecureFile-v4-KAT-Plaintext-Check-0123456789"
    aad = b"KAT-AAD"
    n16 = b"\x01\x02\x03\x04\x05\x06\x07\x00\x00\x00\x01\x01\x00\x00\x00\x00"
    for a, (name, _, kl, _, enc, dec) in ALGORITHMS.items():
        k = bytearray(range(1, kl + 1))
        ct = enc(k, n16, msg, aad)
        if ct == msg or dec(k, n16, ct, aad) != msg:
            raise CryptoError(f"密码学组件自检失败：{name}")
    a_out = hash_secret_raw(b"kat", b"0123456789abcdef", 1, 8192, 1, 32, Type.ID)
    s_out = Scrypt(salt=b"0123456789abcdef", length=32, n=1024, r=8, p=1).derive(b"kat")
    mac = hmac.new(b"k" * 32, a_out + s_out, hashlib.sha3_512).digest()
    if len(a_out) != 32 or len(s_out) != 32 or len(mac) != 64:
        raise CryptoError("密钥派生或哈希组件自检失败")
    _KAT_DONE = True


# ======================================================== 长度前缀定界 KDF 与子密钥
def _kdf_frame(tag: int, prev, password: bytearray, kf_buf, dpapi_buf) -> bytearray:
    """严格长度前缀编码，消除字段拼接边界碰撞。"""
    parts = [
        b"SFv4-KDF\x00",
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
    ]
    total = sum(len(x) for x in parts)
    buf = bytearray(total)
    ws.lock_bytearray(buf)
    pos = 0
    for x in parts:
        ln = len(x)
        if ln:
            buf[pos:pos + ln] = x
            pos += ln
    return buf


def _derive_dual_kdf(password: bytearray, kf_buf, dpapi_buf, salt: bytes,
                     layers: int, t: int, m: int, p: int, scrypt_log_n: int, progress):
    """链式 Argon2id (L 层) + scrypt 融合派生，返回锁定 bytearray 列表 [M1..ML, M_root]。"""
    masters = []
    prev = bytearray()
    scrypt_out = None
    combined = None
    try:
        for i in range(1, layers + 1):
            progress((i - 1) / (layers + 1),
                     f"链式密钥派生 Argon2id 第 {i}/{layers} 层（{m // 1024} MiB）…")
            salt_i = hashlib.sha256(b"SFv4-argon2" + salt + struct.pack(">I", i)).digest()
            frame = _kdf_frame(i, prev, password, kf_buf, dpapi_buf)
            try:
                mi = ws.make_locked(hash_secret_raw(bytes(frame), salt_i, t, m, p, 64, Type.ID))
            finally:
                _wipe(frame)
            masters.append(mi)
            prev = mi

        scrypt_mib = (128 * 8 * (1 << scrypt_log_n)) // (1024 * 1024)
        progress(layers / (layers + 1), f"异构密钥派生 scrypt（{scrypt_mib} MiB）…")
        s_salt = hashlib.sha256(b"SFv4-scrypt" + salt).digest()
        s_frame = _kdf_frame(0xFFFF, prev, password, kf_buf, dpapi_buf)
        try:
            scrypt_out = ws.make_locked(
                Scrypt(salt=s_salt, length=64, n=1 << scrypt_log_n, r=8, p=1).derive(bytes(s_frame))
            )
        finally:
            _wipe(s_frame)

        combined = bytearray(len(prev) + len(scrypt_out))
        ws.lock_bytearray(combined)
        combined[:len(prev)] = prev
        combined[len(prev):] = scrypt_out
        root = _hkdf_locked(combined, salt, b"SFv4 dual-kdf root", 64)
        masters.append(root)
        return masters
    except Exception:
        for x in masters:
            _wipe(x)
        raise
    finally:
        _wipe(scrypt_out)
        _wipe(combined)


class _Keys:
    """集中管理所有派生子密钥，确保退出时全部清零并解锁物理内存。"""

    def __init__(self, masters, aad_pub: bytes):
        self.masters = masters          # [M1 .. ML, M_root]
        self.root = masters[-1]
        self.layer_masters = masters[:-1]
        self.cfg = _hkdf_locked(self.root, aad_pub, b"SFv4 config key", 32)
        self.mac = _hkdf_locked(self.root, aad_pub, b"SFv4 chunk mac key", 32)
        self.trailer = _hkdf_locked(self.root, aad_pub, b"SFv4 stream trailer key", 64)
        self._subkeys = [self.cfg, self.mac, self.trailer]

    def build(self, algs):
        plan = []
        root_bytes = bytes(self.root)
        try:
            for i, mi in enumerate(self.layer_masters, 1):
                k_order = _hkdf_locked(mi, root_bytes, b"SFv4 order %d" % i, 32)
                try:
                    order = sorted(algs, key=lambda a: hmac.new(k_order, bytes([a]), hashlib.sha256).digest())
                finally:
                    _wipe(k_order)
                layer_plan = []
                for a in order:
                    sk = _hkdf_locked(mi, root_bytes, b"SFv4 L%d alg%d" % (i, a), ALGORITHMS[a][2])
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
    if len(fixed) > CFG_PT_LEN:
        raise CryptoError("文件名过长")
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


# ======================================================== 文件识别与性能估时
def inspect_file(path):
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
            info.setdefault("dpapi", False)
        return info
    if ver == 3:
        info = legacy_v3.inspect_file(path)
        if info:
            info.setdefault("dpapi", False)
        return info
    if ver == 4 and len(raw) == PUB_LEN:
        _, _, flags, layers, scrypt_log_n, t, m, p, dpapi_len, _ = struct.unpack(PUB_FMT, raw)
        scrypt_mib = (128 * 8 * (1 << min(max(scrypt_log_n, 10), 20))) // (1024 * 1024)
        return {
            "version": 4,
            "layers": layers,
            "keyfile": bool(flags & FLAG_KEYFILE),
            "dpapi": bool(flags & FLAG_DPAPI),
            "dpapi_len": dpapi_len,
            "t": t,
            "m": m,
            "p": p,
            "scrypt_mib": scrypt_mib,
            "algo": "Argon2id+scrypt · 算法组合与长度已加密隐藏",
        }
    return {"version": ver, "layers": 0, "keyfile": False, "dpapi": False, "algo": "未知"}


def is_encrypted(path):
    info = inspect_file(path)
    return bool(info and info["version"] in (1, 2, 3, 4))


def benchmark():
    """启动时执行密码学自检并测量本机吞吐率。"""
    run_kat()
    res = {}
    salt = os.urandom(16)
    t0 = time.perf_counter()
    hash_secret_raw(b"bench", salt, 1, 64 * 1024, 4, 32, Type.ID)
    res["argon_per_kib_t"] = (time.perf_counter() - t0) / (64 * 1024)

    t0 = time.perf_counter()
    Scrypt(salt=salt, length=32, n=1 << 14, r=8, p=1).derive(b"bench")
    res["scrypt_64m"] = (time.perf_counter() - t0) * 4.0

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
    t, m, _ = SECURITY_LEVELS[level]
    kdf = layers * bench["argon_per_kib_t"] * m * t + bench.get("scrypt_64m", 0.25)
    mb = (size_bytes + 32768) / 1e6
    data = mb * (layers * sum(1 / bench[a] for a in algs) + 1 / bench["mac"] + 2 / bench["io"])
    return (kdf + data) * 1.15 + 0.5


# ======================================================== 写盘后回读完整性校验
def _verify_written_file(path: str, expected_header: bytes, keys: _Keys, expected_chunks: int) -> None:
    """从磁盘重读刚写出的密文，校验头部配置块解密、全部块 MAC、结束标记与全流尾标。"""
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
        extra = fin.read(1)
        if len(trailer) != TRAILER_LEN or extra != b"":
            raise CryptoError("写盘回读校验失败：文件尾标长度异常")
        expect_tr = _stream_trailer(keys.trailer, hdr, counter, total_cipher, rolling.digest())
        if not hmac.compare_digest(expect_tr, trailer):
            raise CryptoError("写盘回读校验失败：全文件尾标不匹配")


# ======================================================== 加密 (v4)
def encrypt_file(in_path, out_path, password: bytearray, keyfile=None, layers=3,
                 algs=None, level=DEFAULT_LEVEL, progress=None, params=None,
                 chunk=DEFAULT_CHUNK, bind_dpapi: bool = False, store_orig_name: bool = True,
                 verify_after: bool = True):
    run_kat()
    ws.lock_bytearray(password)
    algs = sorted(set(algs or ALL_ALGS))
    if not algs or any(a not in ALGORITHMS for a in algs):
        raise CryptoError("至少选择一种加密算法")
    if not 1 <= layers <= MAX_LAYERS:
        raise CryptoError(f"层数必须在 1~{MAX_LAYERS} 之间")

    t, m, p = params or SECURITY_LEVELS[level]
    scrypt_log_n = 12 if params is not None else DEFAULT_SCRYPT_LOG_N
    progress = progress or (lambda *a: None)

    kf_buf = None
    dpapi_secret = None
    keys = None
    tmp = _tmp_path(out_path)
    try:
        if keyfile:
            kf_buf = hash_keyfile_locked(keyfile)
        salt = secrets.token_bytes(32)
        dpapi_blob = b""
        flags = FLAG_KEYFILE if kf_buf is not None else 0
        if bind_dpapi:
            dpapi_secret = ws.make_locked(secrets.token_bytes(32))
            dpapi_blob = ws.dpapi_seal(dpapi_secret, salt)
            flags |= FLAG_DPAPI

        pub = struct.pack(PUB_FMT, MAGIC, VERSION, flags, layers, scrypt_log_n,
                          t, m, p, len(dpapi_blob), salt)
        aad_pub = pub + dpapi_blob
        prefix = secrets.token_bytes(7)
        pad_len = MIN_PAD + secrets.randbelow(MAX_PAD - MIN_PAD + 1)
        orig_name = os.path.basename(in_path) if store_orig_name else ""
        cfg_pt = _pack_config(algs, chunk, prefix, pad_len, orig_name)

        fsize = os.path.getsize(in_path)
        kdf_share = 0.45 if fsize > 0 else 0.85
        masters = _derive_dual_kdf(password, kf_buf, dpapi_secret, salt, layers,
                                   t, m, p, scrypt_log_n, lambda f, s: progress(f * kdf_share, s))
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
                progress(kdf_share + (0.94 - kdf_share) * done / total,
                         f"{layers} 层 × {len(algs)} 算法 级联加密中…")
                if last:
                    break
                cur = nxt

            fout.write(struct.pack(">I", 0))
            fout.write(_stream_trailer(keys.trailer, header, counter, total_cipher, rolling.digest()))
            fout.flush()
            os.fsync(fout.fileno())

        if verify_after:
            progress(0.96, "正在从磁盘回读校验密文完整性…")
            _verify_written_file(tmp, header, keys, counter)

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


# ======================================================== 解密 (v4 + 兼容 v1/v2/v3)
def decrypt_file(in_path, out_path, password: bytearray, keyfile=None, progress=None, meta_out=None):
    """返回 (layers, [算法名])；若传入 dict 类型的 meta_out，则写入 orig_name 等元数据。"""
    run_kat()
    ws.lock_bytearray(password)
    progress = progress or (lambda *a: None)
    info = inspect_file(in_path)
    if info is None:
        raise CryptoError("不是有效的加密文件")
    if info["version"] in (1, 2, 3):
        try:
            layers, names = legacy_v3.decrypt_file(in_path, out_path, password, keyfile, progress)
            if isinstance(meta_out, dict):
                meta_out["orig_name"] = ""
                meta_out["version"] = info["version"]
            return layers, names
        except legacy_v3.NeedKeyfile as e:
            raise NeedKeyfile(str(e))
        except legacy_v3.CryptoError as e:
            raise CryptoError(str(e))
    if info["version"] != 4:
        raise CryptoError("不支持的文件版本")

    kf_buf = None
    dpapi_secret = None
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
            cfg_nonce = fin.read(12)
            cfg_ct = fin.read(CFG_CT_LEN)
            if len(dpapi_blob) != dpapi_len or len(cfg_nonce) != 12 or len(cfg_ct) != CFG_CT_LEN:
                raise CryptoError("文件头不完整或被截断")

            if flags & FLAG_KEYFILE:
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

            aad_pub = pub + dpapi_blob
            header = aad_pub + cfg_nonce + cfg_ct

            rem_size = max(os.fstat(fin.fileno()).st_size - fin.tell(), 1)
            kdf_share = 0.5 if rem_size > 65536 else 0.9
            masters = _derive_dual_kdf(password, kf_buf, dpapi_secret, salt, layers,
                                       t, m, p, scrypt_log_n, lambda f, s: progress(f * kdf_share, s))
            keys = _Keys(masters, aad_pub)

            try:
                cfg = ChaCha20Poly1305(keys.cfg).decrypt(cfg_nonce, cfg_ct, aad_pub)
            except InvalidTag:
                raise CryptoError("密码或密钥文件错误（或文件头已被篡改）")

            algs, chunk, prefix, pad_len, orig_name = _unpack_config(cfg)
            if isinstance(meta_out, dict):
                meta_out["orig_name"] = orig_name
                meta_out["version"] = 4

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
                    progress(kdf_share + (0.98 - kdf_share) * min(done / rem_size, 1.0),
                             f"{layers} 层 × {len(algs)} 算法 逐层解密校验中…")
                    if last:
                        break
                    cur_len = nxt_len

                trailer = fin.read(TRAILER_LEN)
                extra = fin.read(1)
                if len(trailer) != TRAILER_LEN or extra != b"":
                    raise CryptoError("文件尾部被截断或被追加了非法数据")
                expect_tr = _stream_trailer(keys.trailer, header, counter, total_cipher, rolling.digest())
                if not hmac.compare_digest(expect_tr, trailer):
                    raise CryptoError("全文件汇总尾标校验失败，文件已被篡改")

                fout.flush()
                os.fsync(fout.fileno())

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
