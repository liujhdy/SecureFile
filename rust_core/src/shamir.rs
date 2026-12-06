//! 严格无分支常量时间 GF(2^8) Shamir (M, N) 门限分片恢复与交叉验证 (SFSHR\x02 / SFSHR\x01)。

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha3::{Digest, Sha3_256};

use crate::mem::{ct_eq, LockedVec};

const MAGIC_V1: &[u8; 6] = b"SFSHR\x01";
const MAGIC_V2: &[u8; 6] = b"SFSHR\x02";
const V1_HDR_LEN: usize = 27;
const V2_HDR_LEN: usize = 59;
const SHARE_MAC_LEN: usize = 32;

/// 严格无分支位掩码 GF(2^8) 乘法（模 0x11B）。
#[inline]
fn gf_mul_ct(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        let mask = 0u8.wrapping_sub(b & 1);
        p ^= a & mask;
        let hi_mask = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & hi_mask);
        b >>= 1;
    }
    p
}

/// 固定加法链计算 a^254（零秘密依赖查表/分支）。
#[inline]
fn gf_inv_ct(a: u8) -> Result<u8, String> {
    if a == 0 {
        return Err("GF(2^8) 零元不可求逆（存在重复分片坐标）".to_string());
    }
    let a2 = gf_mul_ct(a, a);
    let a3 = gf_mul_ct(a2, a);
    let a6 = gf_mul_ct(a3, a3);
    let a7 = gf_mul_ct(a6, a);
    let a14 = gf_mul_ct(a7, a7);
    let a15 = gf_mul_ct(a14, a);
    let a30 = gf_mul_ct(a15, a15);
    let a60 = gf_mul_ct(a30, a30);
    let a63 = gf_mul_ct(a60, a3);
    let a126 = gf_mul_ct(a63, a63);
    let a127 = gf_mul_ct(a126, a);
    Ok(gf_mul_ct(a127, a127))
}

fn eval_at_ct(xs: &[u8], ys: &[&LockedVec], slen: usize, target_x: u8) -> Result<LockedVec, String> {
    let m = xs.len();
    let mut out = LockedVec::zeros(slen);
    for i in 0..m {
        let xi = xs[i];
        let mut li: u8 = 1;
        for j in 0..m {
            if i == j {
                continue;
            }
            let xj = xs[j];
            let num = target_x ^ xj;
            let den = gf_inv_ct(xi ^ xj)?;
            li = gf_mul_ct(li, gf_mul_ct(num, den));
        }
        let yi = ys[i].as_slice();
        let out_m = out.as_mut_slice();
        for k in 0..slen {
            out_m[k] ^= gf_mul_ct(yi[k], li);
        }
    }
    Ok(out)
}

fn share_mac(body: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"SFv5-ShareCheck\x00");
    h.update(body);
    h.finalize().into()
}

fn secret_commit(gid: &[u8; 16], secret: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"SFv6-ShamirCommit\x00");
    h.update(gid);
    h.update(secret);
    h.finalize().into()
}

struct ParsedShare {
    ver: u8,
    gid: [u8; 16],
    m: u8,
    x: u8,
    slen: usize,
    commit: Option<[u8; 32]>,
    y: LockedVec,
}

fn read_share(path: &str) -> Result<ParsedShare, String> {
    let fname = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(path);
    let f = File::open(path).map_err(|e| format!("无法打开分片文件 {fname}：{e}"))?;
    let mut raw = Vec::new();
    f.take((V2_HDR_LEN + 256 + SHARE_MAC_LEN) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("读取分片失败 {fname}：{e}"))?;

    if raw.len() < V1_HDR_LEN + SHARE_MAC_LEN {
        return Err(format!("分片文件过短或已损坏：{fname}"));
    }
    let (ver, hdr_len, commit) = if &raw[0..6] == MAGIC_V2 {
        if raw.len() < V2_HDR_LEN + SHARE_MAC_LEN {
            return Err(format!("分片文件过短或已损坏：{fname}"));
        }
        let mut c = [0u8; 32];
        c.copy_from_slice(&raw[27..59]);
        (2u8, V2_HDR_LEN, Some(c))
    } else if &raw[0..6] == MAGIC_V1 {
        (1u8, V1_HDR_LEN, None)
    } else {
        return Err(format!("不是有效的门限分片文件：{fname}"));
    };

    let mut gid = [0u8; 16];
    gid.copy_from_slice(&raw[6..22]);
    let m = raw[22];
    let n = raw[23];
    let x = raw[24];
    let slen = u16::from_be_bytes([raw[25], raw[26]]) as usize;

    let expected_len = hdr_len + slen + SHARE_MAC_LEN;
    if raw.len() != expected_len
        || !(2..=16).contains(&m)
        || !(m..=16).contains(&n)
        || !(1..=n).contains(&x)
        || !(32..=128).contains(&slen)
    {
        return Err(format!("分片头部参数异常：{fname}"));
    }
    let body = &raw[..hdr_len + slen];
    let mac = &raw[hdr_len + slen..];
    if !ct_eq(&share_mac(body), mac) {
        return Err(format!("分片完整性校验失败（已被篡改或损坏）：{fname}"));
    }
    let y = LockedVec::from_slice(&raw[hdr_len..hdr_len + slen]);
    Ok(ParsedShare {
        ver,
        gid,
        m,
        x,
        slen,
        commit,
        y,
    })
}

pub fn combine_shares(paths: &[String]) -> Result<LockedVec, String> {
    if paths.is_empty() {
        return Err("未提供密钥分片文件".to_string());
    }
    let mut parsed: BTreeMap<u8, LockedVec> = BTreeMap::new();
    let mut ref_meta: Option<(u8, [u8; 16], u8, usize, Option<[u8; 32]>)> = None;

    for p in paths {
        let sh = read_share(p)?;
        if let Some((r_ver, r_gid, r_m, r_slen, r_commit)) = ref_meta {
            if sh.ver != r_ver || !ct_eq(&sh.gid, &r_gid) || sh.m != r_m || sh.slen != r_slen {
                return Err(format!("分片不属于同一组密钥（组标识或参数不一致）：{p}"));
            }
            if let Some(c) = sh.commit {
                match r_commit {
                    Some(rc) if ct_eq(&c, &rc) => {}
                    _ => return Err(format!("分片主秘密承诺不一致（存在被篡改分片）：{p}")),
                }
            }
        } else {
            ref_meta = Some((sh.ver, sh.gid, sh.m, sh.slen, sh.commit));
        }

        if let Some(prev) = parsed.get(&sh.x) {
            if !ct_eq(prev, &sh.y) {
                return Err(format!("相同序号分片内容冲突（存在篡改）：{p}"));
            }
        } else {
            parsed.insert(sh.x, sh.y);
        }
    }

    let (_, gid, m, slen, commit) = ref_meta.ok_or_else(|| "未提供密钥分片文件".to_string())?;
    let m_usize = m as usize;
    if parsed.len() < m_usize {
        return Err(format!(
            "门限分片数量不足：当前有效不重复分片 {} 份，至少需要 {} 份",
            parsed.len(),
            m_usize
        ));
    }

    let all_items: Vec<(u8, &LockedVec)> = parsed.iter().map(|(&x, y)| (x, y)).collect();
    let base_xs: Vec<u8> = all_items[..m_usize].iter().map(|(x, _)| *x).collect();
    let base_ys: Vec<&LockedVec> = all_items[..m_usize].iter().map(|(_, y)| *y).collect();

    let secret = eval_at_ct(&base_xs, &base_ys, slen, 0)?;

    if let Some(c) = commit {
        if !ct_eq(&secret_commit(&gid, &secret), &c) {
            return Err("分片恢复的密钥未通过主秘密承诺校验（存在被篡改或伪造的分片）".to_string());
        }
    }

    for &(extra_x, extra_y) in &all_items[m_usize..] {
        let expected_y = eval_at_ct(&base_xs, &base_ys, slen, extra_x)?;
        if !ct_eq(&expected_y, extra_y) {
            return Err(format!("检测到异常分片（序号 {extra_x} 与多项式不一致，可能已被篡改）"));
        }
    }

    Ok(secret)
}
