"""
Shamir (M, N) 门限密钥分片模块 v2 (.sfshare)
  - 优先调用 C11 secure_mem.dll 无分支常量时间 GF(2^8) 引擎（纯 Python 回退同样严格无分支位掩码）
  - v2 格式 (SFSHR\x02) 内嵌不可伪造的主秘密根承诺 secret_commit = SHA3-256("SFv6-ShamirCommit\x00" || gid || secret)
  - 恢复时恒定时间校验 secret_commit；当提供分片数 > M 时，使用多项式交叉检验全部多余分片，揪出内部投毒分片
  - 保留对 v1 (SFSHR\x01) 历史分片的只读解密兼容
"""

import hashlib
import os
import secrets
import struct

import win_security as ws

MAGIC_SHARE_V1 = b"SFSHR\x01"
MAGIC_SHARE_V2 = b"SFSHR\x02"
V1_HDR_FMT = ">6s16sBBBH"
V1_HDR_LEN = struct.calcsize(V1_HDR_FMT)  # 27
V2_HDR_FMT = ">6s16sBBBH32s"
V2_HDR_LEN = struct.calcsize(V2_HDR_FMT)  # 59
SHARE_MAC_LEN = 32
EXTENSION = ".sfshare"


def _gf_mul_ct(a: int, b: int) -> int:
    """严格无分支位掩码 GF(2^8) 乘法（模 0x11B），用于纯 Python 回退路径。"""
    p = 0
    for _ in range(8):
        mask = (-(b & 1)) & 0xFF
        p ^= a & mask
        hi_mask = (-(a >> 7)) & 0xFF
        a = ((a << 1) & 0xFF) ^ (0x1B & hi_mask)
        b >>= 1
    return p


def _gf_inv_ct(a: int) -> int:
    """固定加法链计算 a^254（零秘密依赖分支）。"""
    if a == 0:
        raise ValueError("GF(2^8) 零元不可求逆（存在重复分片坐标）")
    a2 = _gf_mul_ct(a, a)
    a3 = _gf_mul_ct(a2, a)
    a6 = _gf_mul_ct(a3, a3)
    a7 = _gf_mul_ct(a6, a)
    a14 = _gf_mul_ct(a7, a7)
    a15 = _gf_mul_ct(a14, a)
    a30 = _gf_mul_ct(a15, a15)
    a60 = _gf_mul_ct(a30, a30)
    a63 = _gf_mul_ct(a60, a3)
    a126 = _gf_mul_ct(a63, a63)
    a127 = _gf_mul_ct(a126, a)
    return _gf_mul_ct(a127, a127)


def _share_mac(payload: bytes) -> bytes:
    return hashlib.sha3_256(b"SFv5-ShareCheck\x00" + payload).digest()


def _secret_commit(gid: bytes, secret: bytearray) -> bytes:
    h = hashlib.sha3_256(b"SFv6-ShamirCommit\x00")
    h.update(gid)
    h.update(secret)
    return h.digest()


def _format_gid(gid: bytes) -> str:
    hx = gid.hex()[:16].upper()
    return f"{hx[0:4]}-{hx[4:8]}-{hx[8:12]}-{hx[12:16]}"


def _eval_at_py(xs: bytes, ys_flat: bytearray, m: int, slen: int, target_x: int) -> bytearray:
    out = bytearray(slen)
    ws.lock_bytearray(out)
    try:
        for i in range(m):
            xi = xs[i]
            li = 1
            for j in range(m):
                if i == j:
                    continue
                xj = xs[j]
                li = _gf_mul_ct(li, _gf_mul_ct(target_x ^ xj, _gf_inv_ct(xi ^ xj)))
            base = i * slen
            for k in range(slen):
                out[k] ^= _gf_mul_ct(ys_flat[base + k], li)
        return out
    except Exception:
        ws.secure_zero(out)
        raise


def create_shares(out_dir: str, name_prefix: str, m: int, n: int, secret_len: int = 64):
    """生成 Shamir v2 (M, N) 门限分片文件（含 secret_commit），返回 (路径列表, 组指纹)。"""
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
    coeffs = ws.make_locked(secrets.token_bytes(secret_len * (m - 1)))
    flat_shares = None
    try:
        commit = _secret_commit(group_id, secret)
        flat_shares = ws.c11_shamir_eval(secret, coeffs, m, n)
        if flat_shares is None:
            flat_shares = bytearray(n * secret_len)
            ws.lock_bytearray(flat_shares)
            deg = m - 1
            for idx in range(secret_len):
                c0 = secret[idx]
                base = idx * deg
                for x_idx in range(n):
                    x = x_idx + 1
                    val = 0
                    for d in range(deg - 1, -1, -1):
                        val = _gf_mul_ct(val, x) ^ coeffs[base + d]
                    flat_shares[x_idx * secret_len + idx] = _gf_mul_ct(val, x) ^ c0

        paths = []
        for x_idx in range(n):
            x = x_idx + 1
            hdr = struct.pack(V2_HDR_FMT, MAGIC_SHARE_V2, group_id, m, n, x, secret_len, commit)
            y_slice = bytes(flat_shares[x_idx * secret_len:(x_idx + 1) * secret_len])
            body = hdr + y_slice
            mac = _share_mac(body)
            out_path = os.path.join(out_dir, f"{safe_prefix}_part{x}of{n}{EXTENSION}")
            tmp_p = out_path + "." + secrets.token_hex(6) + ".part"
            try:
                with open(tmp_p, "wb") as f:
                    f.write(body + mac)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_p, out_path)
            except Exception:
                ws.shred_file(tmp_p, passes=1)
                raise
            paths.append(out_path)
        return paths, _format_gid(group_id)
    finally:
        ws.secure_zero(secret)
        ws.secure_zero(coeffs)
        ws.secure_zero(flat_shares)


def _read_share_raw(path: str):
    with open(path, "rb") as f:
        raw = f.read(V2_HDR_LEN + 256 + SHARE_MAC_LEN)
    if len(raw) < V1_HDR_LEN + SHARE_MAC_LEN:
        raise ValueError(f"分片文件过短或已损坏：{os.path.basename(path)}")
    magic = raw[:6]
    if magic == MAGIC_SHARE_V2:
        if len(raw) < V2_HDR_LEN + SHARE_MAC_LEN:
            raise ValueError(f"分片文件过短或已损坏：{os.path.basename(path)}")
        _, gid, m, n, x, slen, commit = struct.unpack(V2_HDR_FMT, raw[:V2_HDR_LEN])
        hdr_len = V2_HDR_LEN
        ver = 2
    elif magic == MAGIC_SHARE_V1:
        _, gid, m, n, x, slen = struct.unpack(V1_HDR_FMT, raw[:V1_HDR_LEN])
        commit = None
        hdr_len = V1_HDR_LEN
        ver = 1
    else:
        raise ValueError(f"不是有效的门限分片文件：{os.path.basename(path)}")

    expected_len = hdr_len + slen + SHARE_MAC_LEN
    if len(raw) != expected_len or not (2 <= m <= n <= 16) or not (1 <= x <= n) or not (32 <= slen <= 128):
        raise ValueError(f"分片头部参数异常：{os.path.basename(path)}")
    body = raw[:hdr_len + slen]
    mac = raw[hdr_len + slen:]
    if not ws.ct_equal(_share_mac(body), mac):
        raise ValueError(f"分片完整性校验失败（已被篡改或损坏）：{os.path.basename(path)}")
    y = ws.make_locked(raw[hdr_len:hdr_len + slen])
    return ver, gid, m, n, x, slen, commit, y


def inspect_share(path: str) -> dict:
    ver, gid, m, n, x, slen, _, y = _read_share_raw(path)
    ws.secure_zero(y)
    return {
        "version": ver,
        "group_id": _format_gid(gid),
        "m": m,
        "n": n,
        "x": x,
        "secret_len": slen,
    }


def combine_shares(paths: list) -> bytearray:
    """
    恢复锁定字节密钥：
      1) 校验全部分片属同一组、同版本与同 secret_commit；
      2) 使用前 M 份通过无分支 GF(2^8) 拉格朗日插值恢复秘密；
      3) v2 校验 secret_commit 防止伪造校验和的篡改分片；
      4) 若提供分片数 > M，交叉检验全部多余分片是否落在同一多项式上。
    """
    if not paths:
        raise ValueError("未提供密钥分片文件")

    parsed = {}
    ref = None
    try:
        for p in paths:
            ver, gid, m, n, x, slen, commit, y = _read_share_raw(p)
            if ref is None:
                ref = (ver, gid, m, slen, commit)
            else:
                r_ver, r_gid, r_m, r_slen, r_commit = ref
                if ver != r_ver or not ws.ct_equal(gid, r_gid) or m != r_m or slen != r_slen:
                    ws.secure_zero(y)
                    raise ValueError(f"分片不属于同一组密钥（组标识或参数不一致）：{os.path.basename(p)}")
                if commit is not None and (r_commit is None or not ws.ct_equal(commit, r_commit)):
                    ws.secure_zero(y)
                    raise ValueError(f"分片主秘密承诺不一致（存在被篡改分片）：{os.path.basename(p)}")
            if x in parsed:
                # 若同一坐标提供了不同内容，立即报错（防恶意重复坐标）
                if not ws.ct_equal(parsed[x], y):
                    ws.secure_zero(y)
                    raise ValueError(f"相同序号分片内容冲突（存在篡改）：{os.path.basename(p)}")
                ws.secure_zero(y)
            else:
                parsed[x] = y

        ver, gid, m, slen, commit = ref
        if len(parsed) < m:
            raise ValueError(f"有效不同分片数量不足：需要至少 {m} 个，当前仅提供了 {len(parsed)} 个")

        ordered = sorted(parsed.items())
        chosen = ordered[:m]
        extras = ordered[m:]

        xs = bytes(item[0] for item in chosen)
        ys_flat = bytearray(m * slen)
        ws.lock_bytearray(ys_flat)
        out = None
        try:
            for idx, (_, y_buf) in enumerate(chosen):
                ys_flat[idx * slen:(idx + 1) * slen] = y_buf

            out = ws.c11_shamir_eval_at(xs, ys_flat, m, slen, 0)
            if out is None:
                out = _eval_at_py(xs, ys_flat, m, slen, 0)

            # 1) 验证不可伪造的主秘密根承诺 (v2)
            if commit is not None:
                calc_commit = _secret_commit(gid, out)
                if not ws.ct_equal(calc_commit, commit):
                    ws.secure_zero(out)
                    raise ValueError("Shamir 主秘密根承诺校验失败：至少有一份分片内容被篡改或伪造")

            # 2) 对全部多余分片做多项式一致性交叉验证
            for ex_x, ex_y in extras:
                pred = ws.c11_shamir_eval_at(xs, ys_flat, m, slen, ex_x)
                if pred is None:
                    pred = _eval_at_py(xs, ys_flat, m, slen, ex_x)
                try:
                    if not ws.ct_equal(pred, ex_y):
                        ws.secure_zero(out)
                        raise ValueError(f"门限分片一致性交叉验证失败：序号 {ex_x} 的分片与其余分片不兼容（可能已被篡改）")
                finally:
                    ws.secure_zero(pred)

            return out
        finally:
            ws.secure_zero(ys_flat)
    finally:
        for y_buf in parsed.values():
            ws.secure_zero(y_buf)
