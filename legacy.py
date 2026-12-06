"""
SecureFile 加密核心  v2  —— 级联加密 + 多层反复加密 + 密钥文件
================================================================

单层结构（每一层都是一个完整、独立的加密容器）：

  1. 密钥材料
       secret = UTF-8(密码) [|| SHA-512(密钥文件)]      ← 可选“第二因素”
  2. 主密钥
       master(64B) = Argon2id(secret, salt(32B随机), t, m, p)
  3. 子密钥（HKDF-SHA512 域分离，互相独立）
       k_aes    = HKDF(master, "SecureFile v2 AES-256-GCM")
       k_chacha = HKDF(master, "SecureFile v2 ChaCha20-Poly1305")
       k_commit = HKDF(master, "SecureFile v2 header commitment")
  4. 头部承诺
       commit = HMAC-SHA3-512(k_commit, 头部前半)[:32]
       → 解密前即可恒定时间判断密码是否正确，同时实现“密钥承诺”，
         防止 GCM / Poly1305 的多密钥碰撞类攻击
  5. 级联分块加密（每块 1 MiB，STREAM 构造）
       nonce = prefix(7) || counter(4, 大端) || last_flag(1)
       c1 = AES-256-GCM      (k_aes,    nonce, 明文, AAD=完整头部)
       c2 = ChaCha20-Poly1305(k_chacha, nonce, c1,   AAD=完整头部)
     AES（分组密码 / SPN 结构）与 ChaCha20（ARX 流密码）原理完全不同，
     即使将来其中一种被攻破，另一种仍然保护数据。每块双重认证标签（32B）。

多层反复加密：
  对上一层的输出再完整加密一次，每层使用全新的随机盐和 nonce，
  因此每层密钥都不同；暴力破解每猜一个密码都要付出 “层数 × Argon2id” 的代价。
  头部记录 layer（剩余层数），且被认证，解密时自动逐层剥离。

v2 头部（共 93 字节）：
  magic(6) 'SFENC\\0' | version(1)=2 | flags(1) | layer(1) | t(4) | m_kib(4) |
  p(1) | salt(32) | prefix(7) | chunk(4) | commit(32)

兼容：可解密 v1 文件（AES-256-GCM + Argon2id）。
"""

import hashlib
import hmac
import os
import secrets
import struct

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"SFENC\x00"
EXTENSION = ".sfenc"
TAG_LEN = 16

# ---- v1（仅解密兼容）----
V1_FMT = ">6sBBIIB16s7sI"
V1_LEN = struct.calcsize(V1_FMT)  # 44

# ---- v2 ----
V2_PRE_FMT = ">6sBBBIIB32s7sI"      # commit 之前的部分
V2_PRE_LEN = struct.calcsize(V2_PRE_FMT)  # 61
COMMIT_LEN = 32
V2_LEN = V2_PRE_LEN + COMMIT_LEN    # 93
FLAG_KEYFILE = 0x01

# 安全等级：(名称, t_cost, m_cost KiB, parallelism)
SECURITY_LEVELS = {
    "标准（256 MiB）": (3, 256 * 1024, 4),
    "高（512 MiB）": (4, 512 * 1024, 4),
    "极高（1 GiB）": (6, 1024 * 1024, 4),
}
DEFAULT_LEVEL = "高（512 MiB）"
DEFAULT_CHUNK = 1024 * 1024
MAX_LAYERS = 10

MAX_T = 64
MIN_M_KIB = 8 * 1024
MAX_M_KIB = 4 * 1024 * 1024
MAX_P = 64
MAX_CHUNK = 64 * 1024 * 1024


class CryptoError(Exception):
    """对用户可见的错误。"""


class NeedKeyfile(CryptoError):
    pass


# ---------------------------------------------------------------- 工具
def _wipe(buf):
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def _nonce(prefix: bytes, counter: int, last: bool) -> bytes:
    if counter >= 2**32:
        raise CryptoError("文件过大")
    return prefix + struct.pack(">I", counter) + (b"\x01" if last else b"\x00")


def _secure_delete(path: str):
    """覆盖随机数据后删除（SSD 无法保证物理擦除，但避免明文残留在可读路径）。"""
    try:
        if path and os.path.exists(path):
            size = os.path.getsize(path)
            with open(path, "r+b", buffering=0) as f:
                remaining = size
                while remaining > 0:
                    n = min(1024 * 1024, remaining)
                    f.write(secrets.token_bytes(n))
                    remaining -= n
                f.flush()
                os.fsync(f.fileno())
            os.remove(path)
    except OSError:
        try:
            os.remove(path)
        except OSError:
            pass


def _tmp_path(out_path: str) -> str:
    d = os.path.dirname(os.path.abspath(out_path))
    return os.path.join(d, "." + os.path.basename(out_path) + "." + secrets.token_hex(6) + ".part")


def hash_keyfile(path: str) -> bytes:
    if os.path.getsize(path) == 0:
        raise CryptoError("密钥文件不能为空")
    h = hashlib.sha512()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(blk)
    return h.digest()


def generate_keyfile(path: str):
    with open(path, "wb") as f:
        f.write(secrets.token_bytes(4096))


def _hkdf(master: bytes, info: bytes) -> bytearray:
    return bytearray(HKDF(algorithm=hashes.SHA512(), length=32, salt=None, info=info).derive(master))


def _derive_v2(password: bytearray, kf_digest, salt, t, m, p):
    secret = bytearray(password)
    if kf_digest is not None:
        secret += kf_digest
    try:
        master = bytearray(hash_secret_raw(bytes(secret), salt, t, m, p, 64, Type.ID))
    finally:
        _wipe(secret)
    try:
        mb = bytes(master)
        return (_hkdf(mb, b"SecureFile v2 AES-256-GCM"),
                _hkdf(mb, b"SecureFile v2 ChaCha20-Poly1305"),
                _hkdf(mb, b"SecureFile v2 header commitment"))
    finally:
        _wipe(master)


def _commit(k_commit, pre: bytes) -> bytes:
    return hmac.new(bytes(k_commit), pre, hashlib.sha3_512).digest()[:COMMIT_LEN]


def _check_params(t, m, p, chunk):
    if not (1 <= t <= MAX_T and MIN_M_KIB <= m <= MAX_M_KIB and 1 <= p <= MAX_P
            and 1 <= chunk <= MAX_CHUNK and m >= 8 * p):
        raise CryptoError("文件头参数异常，可能已被篡改")


# ---------------------------------------------------------------- 头部信息
def inspect_file(path: str):
    """读取文件头，返回描述信息 dict；不是加密文件则返回 None。"""
    try:
        with open(path, "rb") as f:
            raw = f.read(V2_LEN)
    except OSError:
        return None
    if len(raw) < 7 or raw[:6] != MAGIC:
        return None
    ver = raw[6]
    if ver == 1 and len(raw) >= V1_LEN:
        _, _, _, t, m, p, *_ = struct.unpack(V1_FMT, raw[:V1_LEN])
        return {"version": 1, "layers": 1, "keyfile": False, "t": t, "m": m, "p": p,
                "algo": "AES-256-GCM"}
    if ver == 2 and len(raw) >= V2_LEN:
        _, _, flags, layer, t, m, p, *_ = struct.unpack(V2_PRE_FMT, raw[:V2_PRE_LEN])
        return {"version": 2, "layers": layer, "keyfile": bool(flags & FLAG_KEYFILE),
                "t": t, "m": m, "p": p, "algo": "AES-256-GCM + ChaCha20-Poly1305 级联"}
    return {"version": ver, "layers": 0, "keyfile": False, "algo": "未知"}


def is_encrypted(path: str) -> bool:
    info = inspect_file(path)
    return bool(info and info["version"] in (1, 2))


# ---------------------------------------------------------------- 加密
def _encrypt_layer(in_path, out_path, password, kf_digest, layer, t, m, p, chunk, progress, label):
    salt = secrets.token_bytes(32)
    prefix = secrets.token_bytes(7)
    flags = FLAG_KEYFILE if kf_digest is not None else 0
    pre = struct.pack(V2_PRE_FMT, MAGIC, 2, flags, layer, t, m, p, salt, prefix, chunk)

    progress(0, f"{label}正在派生密钥（Argon2id {m // 1024} MiB）…")
    k_aes, k_cc, k_commit = _derive_v2(password, kf_digest, salt, t, m, p)
    try:
        header = pre + _commit(k_commit, pre)
        aes, cc = AESGCM(bytes(k_aes)), ChaCha20Poly1305(bytes(k_cc))
        total = max(os.path.getsize(in_path), 1)
        done = 0
        with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
            fout.write(header)
            counter = 0
            cur = fin.read(chunk)
            while True:
                nxt = fin.read(chunk)
                last = len(nxt) == 0
                n = _nonce(prefix, counter, last)
                fout.write(cc.encrypt(n, aes.encrypt(n, cur, header), header))
                done += len(cur)
                progress(done / total, f"{label}级联加密中…")
                if last:
                    break
                cur, counter = nxt, counter + 1
            fout.flush()
            os.fsync(fout.fileno())
    finally:
        for k in (k_aes, k_cc, k_commit):
            _wipe(k)


def encrypt_file(in_path, out_path, password: bytearray, keyfile=None, layers=1,
                 level=DEFAULT_LEVEL, progress=None, params=None, chunk=DEFAULT_CHUNK):
    """params=(t,m,p) 可覆盖安全等级（测试用）。"""
    if not 1 <= layers <= MAX_LAYERS:
        raise CryptoError(f"层数必须在 1~{MAX_LAYERS} 之间")
    t, m, p = params or SECURITY_LEVELS[level]
    kf = hash_keyfile(keyfile) if keyfile else None
    progress = progress or (lambda *a: None)

    temps = []
    src = in_path
    try:
        # 由内向外：第 1 次加密的 layer=1，最外层 layer=layers
        for i in range(1, layers + 1):
            dst = _tmp_path(out_path)
            temps.append(dst)
            label = f"[第 {i}/{layers} 层] " if layers > 1 else ""
            _encrypt_layer(src, dst, password, kf, i, t, m, p, chunk,
                           lambda f, s: progress((i - 1 + f) / layers, s), label)
            if src != in_path:
                _secure_delete(src)       # 中间层密文无需保留
                temps.remove(src)
            src = dst
        os.replace(src, out_path)
        temps.remove(src)
    finally:
        for tp in temps:
            _secure_delete(tp)


# ---------------------------------------------------------------- 解密
def _decrypt_v1(fin, raw, out_path, password, progress):
    _, _, _, t, m, p, salt, prefix, chunk = struct.unpack(V1_FMT, raw)
    _check_params(t, m, p, chunk)
    progress(0, "正在派生密钥（v1）…")
    key = bytearray(hash_secret_raw(bytes(password), salt, t, m, p, 32, Type.ID))
    try:
        aes = AESGCM(bytes(key))

        def dec(n, c, last, idx):
            try:
                return aes.decrypt(n, c, raw)
            except InvalidTag:
                raise CryptoError("密码错误，或文件已损坏/被篡改" if idx == 0
                                  else "文件已损坏、被截断或被篡改")
        _stream_decrypt(fin, out_path, prefix, chunk + TAG_LEN, TAG_LEN, dec, progress, "")
    finally:
        _wipe(key)


def _stream_decrypt(fin, out_path, prefix, n, min_len, dec, progress, label):
    total = max(os.fstat(fin.fileno()).st_size - fin.tell(), 1)
    done = 0
    with open(out_path, "wb") as fout:
        counter = 0
        cur = fin.read(n)
        while True:
            if len(cur) < min_len:
                raise CryptoError("文件已损坏或被截断")
            nxt = fin.read(n)
            last = len(nxt) == 0
            fout.write(dec(_nonce(prefix, counter, last), cur, last, counter))
            done += len(cur)
            progress(done / total, f"{label}解密并校验中…")
            if last:
                break
            cur, counter = nxt, counter + 1
        fout.flush()
        os.fsync(fout.fileno())


def _decrypt_layer(in_path, out_path, password, kf, expect_layer, progress, label):
    """解密一层，返回该层的 layer 值。"""
    with open(in_path, "rb") as fin:
        raw = fin.read(V2_LEN)
        if len(raw) < 7 or raw[:6] != MAGIC:
            raise CryptoError("不是有效的加密文件")
        if raw[6] == 1:
            if expect_layer is not None:
                raise CryptoError("层结构异常，文件可能被篡改")
            fin.seek(V1_LEN)
            _decrypt_v1(fin, raw[:V1_LEN], out_path, password, progress)
            return 1
        if raw[6] != 2 or len(raw) != V2_LEN:
            raise CryptoError("不支持的文件版本或文件过短")

        pre, commit = raw[:V2_PRE_LEN], raw[V2_PRE_LEN:]
        _, _, flags, layer, t, m, p, salt, prefix, chunk = struct.unpack(V2_PRE_FMT, pre)
        _check_params(t, m, p, chunk)
        if not 1 <= layer <= MAX_LAYERS:
            raise CryptoError("层数异常，文件可能被篡改")
        if expect_layer is not None and layer != expect_layer:
            raise CryptoError("层结构异常，文件可能被篡改")
        need_kf = bool(flags & FLAG_KEYFILE)
        if need_kf and kf is None:
            raise NeedKeyfile("此文件需要密钥文件才能解密")
        if not need_kf and kf is not None:
            kf = None  # 该文件未使用密钥文件，忽略

        progress(0, f"{label}正在派生密钥（Argon2id {m // 1024} MiB）…")
        k_aes, k_cc, k_commit = _derive_v2(password, kf, salt, t, m, p)
        try:
            if not hmac.compare_digest(_commit(k_commit, pre), commit):
                raise CryptoError("密码或密钥文件错误" if expect_layer is None
                                  else "内层校验失败，文件可能被篡改")
            aes, cc = AESGCM(bytes(k_aes)), ChaCha20Poly1305(bytes(k_cc))

            def dec(n, c, last, idx):
                try:
                    return aes.decrypt(n, cc.decrypt(n, c, raw), raw)
                except InvalidTag:
                    raise CryptoError("文件已损坏、被截断或被篡改")
            _stream_decrypt(fin, out_path, prefix, chunk + 2 * TAG_LEN, 2 * TAG_LEN,
                            dec, progress, label)
        finally:
            for k in (k_aes, k_cc, k_commit):
                _wipe(k)
        return layer


def decrypt_file(in_path, out_path, password: bytearray, keyfile=None, progress=None):
    """自动逐层剥离所有层。返回剥离的层数。"""
    progress = progress or (lambda *a: None)
    kf = None
    info = inspect_file(in_path)
    if info is None:
        raise CryptoError("不是有效的加密文件")
    if info.get("keyfile"):
        if not keyfile:
            raise NeedKeyfile("此文件需要密钥文件才能解密")
        kf = hash_keyfile(keyfile)
    total_layers = max(info.get("layers", 1), 1)

    temps = []
    src = in_path
    expect = None
    peeled = 0
    try:
        while True:
            dst = _tmp_path(out_path)
            temps.append(dst)
            idx = peeled + 1
            label = f"[第 {idx}/{total_layers} 层] " if total_layers > 1 else ""
            layer = _decrypt_layer(src, dst, password, kf, expect,
                                   lambda f, s: progress((idx - 1 + f) / total_layers, s), label)
            peeled += 1
            if src != in_path:
                _secure_delete(src)
                temps.remove(src)
            src = dst
            if layer <= 1:
                break
            expect = layer - 1
        os.replace(src, out_path)
        temps.remove(src)
        return peeled
    finally:
        for tp in temps:
            _secure_delete(tp)
