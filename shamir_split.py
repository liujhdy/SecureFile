"""
Shamir (M, N) 门限密钥分片模块 (.sfshare)
  - 基于 GF(2^8)（本原多项式 0x11B）的字节级拉格朗日插值，比特循环无秘密索引查表
  - 支持 2 <= M <= N <= 16，默认生成 512 位（64 字节）密码学主密钥材料
  - 每个分片附带组 ID、门限参数及 SHA3-256 完整性校验标签
"""

import hashlib
import os
import secrets
import struct

import win_security as ws

MAGIC_SHARE = b"SFSHR\x01"
SHARE_HDR_FMT = ">6s16sBBBH"
SHARE_HDR_LEN = struct.calcsize(SHARE_HDR_FMT)  # 27
SHARE_MAC_LEN = 32
EXTENSION = ".sfshare"


def _gf_mul(a: int, b: int) -> int:
    """GF(2^8) 无查表比特循环乘法（模 0x11B）。"""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_pow(a: int, exp: int) -> int:
    res = 1
    base = a & 0xFF
    e = exp
    while e > 0:
        if e & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        e >>= 1
    return res


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ValueError("GF(2^8) 零元不可求逆（存在重复分片坐标）")
    return _gf_pow(a, 254)


def _share_mac(payload: bytes) -> bytes:
    return hashlib.sha3_256(b"SFv5-ShareCheck\x00" + payload).digest()


def _format_gid(gid: bytes) -> str:
    hx = gid.hex()[:16].upper()
    return f"{hx[0:4]}-{hx[4:8]}-{hx[8:12]}-{hx[12:16]}"


def create_shares(out_dir: str, name_prefix: str, m: int, n: int, secret_len: int = 64):
    """生成 (M, N) 门限分片文件，返回 (生成文件路径列表, 组指纹字符串)。"""
    if not (2 <= m <= n <= 16):
        raise ValueError("门限参数需满足 2 <= M <= N <= 16")
    if not (32 <= secret_len <= 128):
        raise ValueError("分片密钥长度需在 32~128 字节之间")
    if not out_dir or not os.path.isdir(out_dir):
        raise ValueError("输出目录不存在")
    safe_prefix = "".join(c for c in (name_prefix or "keyshare") if c not in '\\/:*?"<>|').strip(" .")
    if not safe_prefix:
        safe_prefix = "keyshare"

    secret = ws.make_locked(secrets.token_bytes(secret_len))
    group_id = secrets.token_bytes(16)
    shares_y = [bytearray(secret_len) for _ in range(n)]
    coeffs = bytearray(m - 1)
    ws.lock_bytearray(coeffs)
    try:
        for idx in range(secret_len):
            rnd = secrets.token_bytes(m - 1)
            coeffs[:] = rnd
            c0 = secret[idx]
            for x_idx in range(n):
                x = x_idx + 1
                # Horner 求值：f(x) = c0 + x*(c1 + x*(c2 + ...))
                val = 0
                for c in reversed(coeffs):
                    val = _gf_mul(val, x) ^ c
                shares_y[x_idx][idx] = _gf_mul(val, x) ^ c0

        paths = []
        for x_idx in range(n):
            x = x_idx + 1
            hdr = struct.pack(SHARE_HDR_FMT, MAGIC_SHARE, group_id, m, n, x, secret_len)
            body = hdr + bytes(shares_y[x_idx])
            mac = _share_mac(body)
            out_path = os.path.join(out_dir, f"{safe_prefix}_part{x}of{n}{EXTENSION}")
            with open(out_path, "wb") as f:
                f.write(body + mac)
                f.flush()
                os.fsync(f.fileno())
            paths.append(out_path)
        return paths, _format_gid(group_id)
    finally:
        ws.secure_zero(secret)
        ws.secure_zero(coeffs)
        for sb in shares_y:
            ws.secure_zero(sb)


def _read_share_raw(path: str):
    with open(path, "rb") as f:
        raw = f.read(SHARE_HDR_LEN + 256 + SHARE_MAC_LEN)
    if len(raw) < SHARE_HDR_LEN + SHARE_MAC_LEN:
        raise ValueError(f"分片文件过短或已损坏：{os.path.basename(path)}")
    magic, gid, m, n, x, slen = struct.unpack(SHARE_HDR_FMT, raw[:SHARE_HDR_LEN])
    if magic != MAGIC_SHARE:
        raise ValueError(f"不是有效的门限分片文件：{os.path.basename(path)}")
    expected_len = SHARE_HDR_LEN + slen + SHARE_MAC_LEN
    if len(raw) != expected_len or not (2 <= m <= n <= 16) or not (1 <= x <= n) or not (32 <= slen <= 128):
        raise ValueError(f"分片头部参数异常：{os.path.basename(path)}")
    body = raw[:SHARE_HDR_LEN + slen]
    mac = raw[SHARE_HDR_LEN + slen:]
    if _share_mac(body) != mac:
        raise ValueError(f"分片完整性校验失败（已被篡改或损坏）：{os.path.basename(path)}")
    y = raw[SHARE_HDR_LEN:SHARE_HDR_LEN + slen]
    return gid, m, n, x, slen, y


def inspect_share(path: str) -> dict:
    gid, m, n, x, slen, _ = _read_share_raw(path)
    return {
        "group_id": _format_gid(gid),
        "m": m,
        "n": n,
        "x": x,
        "secret_len": slen,
    }


def combine_shares(paths: list) -> bytearray:
    """使用至少 M 个有效分片在 GF(2^8) 中通过拉格朗日插值恢复锁定字节密钥。"""
    if not paths:
        raise ValueError("未提供密钥分片文件")

    parsed = {}
    ref_gid = None
    ref_m = None
    ref_slen = None
    for p in paths:
        gid, m, n, x, slen, y = _read_share_raw(p)
        if ref_gid is None:
            ref_gid, ref_m, ref_slen = gid, m, slen
        else:
            if gid != ref_gid or m != ref_m or slen != ref_slen:
                raise ValueError(f"分片不属于同一组密钥（组标识不一致）：{os.path.basename(p)}")
        if x not in parsed:
            parsed[x] = y

    if len(parsed) < ref_m:
        raise ValueError(f"有效不同分片数量不足：需要至少 {ref_m} 个，当前仅提供了 {len(parsed)} 个")

    chosen = sorted(parsed.items())[:ref_m]
    xs = [item[0] for item in chosen]
    ys = [item[1] for item in chosen]

    out = bytearray(ref_slen)
    ws.lock_bytearray(out)
    try:
        for i in range(ref_m):
            xi = xs[i]
            yi = ys[i]
            li = 1
            for j in range(ref_m):
                if i == j:
                    continue
                xj = xs[j]
                li = _gf_mul(li, _gf_mul(xj, _gf_inv(xi ^ xj)))
            for k in range(ref_slen):
                out[k] ^= _gf_mul(yi[k], li)
        return out
    except Exception:
        ws.secure_zero(out)
        raise
