//! SPEC.md §4 & §5 标准 v6 容器、Pass-1 零落盘预验证、定容随机槽位隐身与双密码抗胁迫容器。

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce as SivNonce};
use sha3::{Digest, Sha3_512};
use zeroize::Zeroize;

use crate::ciphers::{
    chunk_mac_v6, decrypt_chunk_v6, encrypt_chunk_v6, max_chunk_overhead, min_chunk_overhead,
    stream_trailer_v6, MAC_LEN, TRAILER_LEN,
};
use crate::kdf::{derive_triple_kdf_v6, hash_keyfile, BoundPlan, KeysV6};
use crate::mem::{ct_eq, rand_array, rand_below_u64, rand_bytes, shred_file_best_effort, tmp_path, LockedVec};
use crate::pqc::{
    hybrid_decapsulate_v6, hybrid_encapsulate_v6, sign_digest_v2, verify_digest_v2, KEM_BLOB_LEN,
    SIG_BLOB_LEN,
};
use crate::shamir::combine_shares;

const MAGIC: &[u8; 6] = b"SFENC\x00";
const VERSION: u8 = 6;

const FLAG_KEYFILE: u8 = 0x01;
const FLAG_DPAPI: u8 = 0x02;
const FLAG_PQC: u8 = 0x04;
const FLAG_SIGNED: u8 = 0x08;
const FLAG_SHAMIR: u8 = 0x10;

const PUB_LEN: usize = 57;
const CFG_PT_LEN: usize = 320;
const CFG_CT_LEN: usize = CFG_PT_LEN + 16; // 336

const STEALTH_MAGIC: &[u8; 6] = b"SFST6\x00";
const STEALTH_CFG_PT_LEN: usize = 340;
const STEALTH_CFG_CT_LEN: usize = STEALTH_CFG_PT_LEN + 16; // 356
const STEALTH_SLOT_LEN: usize = 32 + 12 + STEALTH_CFG_CT_LEN; // 400
const STEALTH_ARENA_START: u64 = (STEALTH_SLOT_LEN * 2) as u64; // 800
const STEALTH_ALIGN: u64 = 4096;
const STEALTH_OPAQUE_ERROR: &str = "无法解密容器：密码/密钥不匹配或文件无效";
const AUTO_BUCKET_SIZES: &[u64] = &[
    1 << 20,
    4 << 20,
    16 << 20,
    64 << 20,
    256 << 20,
    1024 << 20,
];

const MIN_PAD: u32 = 256;
const MAX_PAD: u32 = 65536;
const MAX_LAYERS: u8 = 50;
const PROD_MIN_M_KIB: u32 = 64 * 1024;
const PROD_MIN_SCRYPT_LOG_N: u8 = 15;
const PROD_MIN_PBKDF2: u32 = 100_000;
const MAX_T: u32 = 64;
const MIN_M_KIB_TEST: u32 = 8 * 1024;
const MAX_M_KIB: u32 = 4 * 1024 * 1024;
const MAX_P: u32 = 64;
const MAX_CHUNK: u32 = 64 * 1024 * 1024;
const MAX_PBKDF2: u32 = 10_000_000;
const MAX_DPAPI_LEN: usize = 4096;

fn check_params_v6(
    t: u32,
    m: u32,
    p: u32,
    layers: u8,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    dpapi_len: usize,
    allow_weak_test_kdf: bool,
) -> Result<(), String> {
    let min_m = if allow_weak_test_kdf { MIN_M_KIB_TEST } else { PROD_MIN_M_KIB };
    let min_sn = if allow_weak_test_kdf { 10 } else { PROD_MIN_SCRYPT_LOG_N };
    let min_pb = if allow_weak_test_kdf { 100 } else { PROD_MIN_PBKDF2 };
    if (1..=MAX_T).contains(&t)
        && (min_m..=MAX_M_KIB).contains(&m)
        && (1..=MAX_P).contains(&p)
        && m >= 8 * p
        && (1..=MAX_LAYERS).contains(&layers)
        && (min_sn..=20).contains(&scrypt_log_n)
        && (min_pb..=MAX_PBKDF2).contains(&pbkdf2_iters)
        && dpapi_len <= MAX_DPAPI_LEN
    {
        Ok(())
    } else {
        Err("文件头 KDF 参数异常或低于安全下限，可能已被篡改或降级".to_string())
    }
}

fn validate_algs(algs: &[u8]) -> Result<Vec<u8>, String> {
    let mut set = BTreeSet::new();
    for &a in algs {
        if !(1..=6).contains(&a) {
            return Err(format!("未知算法编号：{a}"));
        }
        set.insert(a);
    }
    if set.is_empty() || set.len() > 8 {
        return Err("至少选择一种加密算法".to_string());
    }
    Ok(set.into_iter().collect())
}

fn sig_transcript(full_header: &[u8], trailer: &[u8; TRAILER_LEN]) -> [u8; 64] {
    let mut h = Sha3_512::new();
    h.update(b"SFv6-GlobalSig\x00");
    h.update((full_header.len() as u32).to_be_bytes());
    h.update(full_header);
    h.update((trailer.len() as u32).to_be_bytes());
    h.update(trailer);
    h.finalize().into()
}

fn pack_config_v6(algs: &[u8], chunk: u32, pad_len: u32, orig_name: &str) -> Result<[u8; CFG_PT_LEN], String> {
    let mut out = [0u8; CFG_PT_LEN];
    rand_bytes(&mut out)?;
    let nb = orig_name.as_bytes();
    let nlen = nb.len().min(240);
    out[0] = algs.len() as u8;
    out[1..9].fill(0);
    out[1..1 + algs.len()].copy_from_slice(algs);
    out[9..13].copy_from_slice(&chunk.to_be_bytes());
    out[13..17].copy_from_slice(&pad_len.to_be_bytes());
    out[17..19].copy_from_slice(&(nlen as u16).to_be_bytes());
    out[19..19 + nlen].copy_from_slice(&nb[..nlen]);
    Ok(out)
}

fn unpack_config_v6(cfg: &[u8]) -> Result<(Vec<u8>, u32, u32, String), String> {
    if cfg.len() != CFG_PT_LEN {
        return Err("配置块长度异常".to_string());
    }
    let nalg = cfg[0] as usize;
    if !(1..=8).contains(&nalg) {
        return Err("配置块内容异常，文件可能已被篡改".to_string());
    }
    let raw_algs = &cfg[1..1 + nalg];
    let algs = validate_algs(raw_algs)?;
    if algs.len() != nalg {
        return Err("配置块算法列表存在重复项".to_string());
    }
    let chunk = u32::from_be_bytes([cfg[9], cfg[10], cfg[11], cfg[12]]);
    let pad_len = u32::from_be_bytes([cfg[13], cfg[14], cfg[15], cfg[16]]);
    let name_len = u16::from_be_bytes([cfg[17], cfg[18]]) as usize;
    if !(1..=MAX_CHUNK).contains(&chunk) || !(MIN_PAD..=MAX_PAD).contains(&pad_len) || name_len > 240 {
        return Err("配置块内容异常，文件可能已被篡改".to_string());
    }
    let orig_name = if name_len > 0 {
        String::from_utf8_lossy(&cfg[19..19 + name_len]).into_owned()
    } else {
        String::new()
    };
    Ok((algs, chunk, pad_len, orig_name))
}

fn read_exact_opt(f: &mut File, buf: &mut [u8]) -> Result<bool, String> {
    let mut off = 0;
    while off < buf.len() {
        let n = f.read(&mut buf[off..]).map_err(|e| format!("读取失败：{e}"))?;
        if n == 0 {
            return Ok(false);
        }
        off += n;
    }
    Ok(true)
}

fn read_chunk_exact(f: &mut File, limit: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(limit.min(1024 * 1024));
    let mut tmp = vec![0u8; limit.min(65536)];
    while buf.len() < limit {
        let want = (limit - buf.len()).min(tmp.len());
        let n = f.read(&mut tmp[..want]).map_err(|e| format!("读取明文失败：{e}"))?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    tmp.zeroize();
    Ok(buf)
}

/// Pass-1 纯只读全流预校验（零明文写盘）。
#[allow(clippy::too_many_arguments)]
fn prescan_stream_v6(
    fin: &mut File,
    data_start: u64,
    end_limit: Option<u64>,
    header: &[u8],
    plan: &BoundPlan,
    min_dlen: usize,
    max_dlen: usize,
    has_sig: bool,
    verify_pub: Option<&str>,
    opaque_err: Option<&str>,
) -> Result<(u64, [u8; TRAILER_LEN], String, bool), String> {
    let fail = |msg: &str| -> String { opaque_err.unwrap_or(msg).to_string() };

    fin.seek(SeekFrom::Start(data_start))
        .map_err(|_| fail("文件定位失败"))?;
    let mut rolling = Sha3_512::new();
    let mut total_cipher: u64 = 0;
    let mut counter: u64 = 0;

    let mut len_buf = [0u8; 4];
    if !read_exact_opt(fin, &mut len_buf).map_err(|_| fail("文件读取失败"))? {
        return Err(fail("文件已损坏或被截断"));
    }
    let mut cur_len = u32::from_be_bytes(len_buf) as usize;
    if cur_len == 0 {
        return Err(fail("加密载荷为空，文件已损坏"));
    }

    let mut cur_data = Vec::new();
    let mut cur_tag = [0u8; MAC_LEN];
    loop {
        if !(min_dlen..=max_dlen).contains(&cur_len) {
            return Err(fail("块长度异常，文件可能已被篡改"));
        }
        if let Some(lim) = end_limit {
            let pos = fin.stream_position().map_err(|_| fail("文件定位失败"))?;
            if pos + (cur_len as u64) + (MAC_LEN as u64) + 4 > lim {
                return Err(fail("密文切片越界或被截断"));
            }
        }
        cur_data.resize(cur_len, 0);
        if !read_exact_opt(fin, &mut cur_data).map_err(|_| fail("读取密文块失败"))?
            || !read_exact_opt(fin, &mut cur_tag).map_err(|_| fail("读取块校验码失败"))?
            || !read_exact_opt(fin, &mut len_buf).map_err(|_| fail("读取下一块长度失败"))?
        {
            return Err(fail("文件已损坏或被截断"));
        }
        let nxt_len = u32::from_be_bytes(len_buf) as usize;
        let last = nxt_len == 0;
        let expect_tag = chunk_mac_v6(&plan.mac, &plan.h_hdr, counter as u32, last, &cur_data)?;
        if !ct_eq(&expect_tag, &cur_tag) {
            return Err(fail("文件已损坏、被截断或块顺序被篡改"));
        }
        rolling.update(&cur_tag);
        total_cipher += cur_len as u64;
        counter += 1;
        if last {
            break;
        }
        cur_len = nxt_len;
    }

    let mut trailer = [0u8; TRAILER_LEN];
    if !read_exact_opt(fin, &mut trailer).map_err(|_| fail("读取尾标失败"))? {
        return Err(fail("文件尾部被截断"));
    }
    let roll_dig: [u8; 64] = rolling.finalize().into();
    let expect_tr = stream_trailer_v6(&plan.trailer, &plan.h_hdr, counter, total_cipher, &roll_dig)?;
    if !ct_eq(&expect_tr, &trailer) {
        return Err(fail("全文件汇总尾标校验失败，文件已被篡改"));
    }

    let mut signer_fp = String::new();
    let mut signed_unverified = false;
    if has_sig {
        let mut sig_blob = vec![0u8; SIG_BLOB_LEN];
        if !read_exact_opt(fin, &mut sig_blob).map_err(|_| fail("读取签名区失败"))? {
            return Err(fail("混合数字签名区损坏或被截断"));
        }
        if end_limit.is_none() {
            let mut extra = [0u8; 1];
            if fin.read(&mut extra).map_err(|_| fail("检查 EOF 失败"))? != 0 {
                return Err(fail("文件签名后存在非法追加字节"));
            }
        }
        if let Some(vpub) = verify_pub {
            let dig64 = sig_transcript(header, &trailer);
            signer_fp = verify_digest_v2(vpub, &sig_blob, &dig64)?;
        } else {
            signed_unverified = true;
        }
    } else if let Some(lim) = end_limit {
        let pos = fin.stream_position().map_err(|_| fail("文件定位失败"))?;
        if pos != lim {
            return Err(fail("隐身容器切片边界校验失败"));
        }
    } else {
        let mut extra = [0u8; 1];
        if fin.read(&mut extra).map_err(|_| fail("检查 EOF 失败"))? != 0 {
            return Err(fail("文件尾部被追加了非法数据"));
        }
    }

    Ok((counter, trailer, signer_fp, signed_unverified))
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_file_v6(
    in_path: &str,
    out_path: &str,
    password: &[u8],
    keyfile: Option<&str>,
    shamir_shares: Option<&[String]>,
    dpapi_secret: Option<&[u8]>,
    dpapi_blob: Option<&[u8]>,
    pqc_pub: Option<&str>,
    sign_sec_path: Option<&str>,
    sign_sec_pw: Option<&[u8]>,
    sign_verify_pub: Option<&str>,
    salt: &[u8],
    layers: u8,
    algs_in: &[u8],
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    chunk: u32,
    store_orig_name: bool,
    verify_after: bool,
    allow_weak_test_kdf: bool,
) -> Result<(), String> {
    if salt.len() != 32 {
        return Err("盐值长度必须为 32 字节".to_string());
    }
    let mut salt32 = [0u8; 32];
    salt32.copy_from_slice(salt);
    let algs = validate_algs(algs_in)?;
    let dp_blob = dpapi_blob.unwrap_or(&[]);
    check_params_v6(
        t,
        m,
        p,
        layers,
        scrypt_log_n,
        pbkdf2_iters,
        dp_blob.len(),
        allow_weak_test_kdf,
    )?;
    if !(1..=MAX_CHUNK).contains(&chunk) {
        return Err("分块大小越界".to_string());
    }

    let pw_locked = LockedVec::from_slice(password);
    let mut flags: u8 = 0;

    let kf_buf = if let Some(kp) = keyfile {
        flags |= FLAG_KEYFILE;
        Some(hash_keyfile(kp)?)
    } else {
        None
    };
    let sh_buf = if let Some(sp) = shamir_shares {
        if !sp.is_empty() {
            flags |= FLAG_SHAMIR;
            Some(combine_shares(sp)?)
        } else {
            None
        }
    } else {
        None
    };
    let dp_buf = if let Some(ds) = dpapi_secret {
        if dp_blob.is_empty() {
            return Err("DPAPI 绑定缺少密文块".to_string());
        }
        flags |= FLAG_DPAPI;
        Some(LockedVec::from_slice(ds))
    } else {
        None
    };
    let (pqc_buf, kem_blob) = if let Some(pp) = pqc_pub {
        flags |= FLAG_PQC;
        let (ss, blob) = hybrid_encapsulate_v6(pp)?;
        (Some(ss), blob)
    } else {
        (None, Vec::new())
    };
    let has_sig = sign_sec_path.is_some();
    if has_sig {
        flags |= FLAG_SIGNED;
    }

    let mut pub_hdr = [0u8; PUB_LEN];
    pub_hdr[0..6].copy_from_slice(MAGIC);
    pub_hdr[6] = VERSION;
    pub_hdr[7] = flags;
    pub_hdr[8] = layers;
    pub_hdr[9] = scrypt_log_n;
    pub_hdr[10..14].copy_from_slice(&t.to_be_bytes());
    pub_hdr[14..18].copy_from_slice(&m.to_be_bytes());
    pub_hdr[18..22].copy_from_slice(&pbkdf2_iters.to_be_bytes());
    pub_hdr[22] = p as u8;
    pub_hdr[23..25].copy_from_slice(&(dp_blob.len() as u16).to_be_bytes());
    pub_hdr[25..57].copy_from_slice(&salt32);

    let mut aad_pub = Vec::with_capacity(PUB_LEN + dp_blob.len() + kem_blob.len());
    aad_pub.extend_from_slice(&pub_hdr);
    aad_pub.extend_from_slice(dp_blob);
    aad_pub.extend_from_slice(&kem_blob);

    let pad_len = MIN_PAD + (rand_below_u64((MAX_PAD - MIN_PAD + 1) as u64)? as u32);
    let orig_name = if store_orig_name {
        Path::new(in_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
    } else {
        ""
    };
    let cfg_pt = pack_config_v6(&algs, chunk, pad_len, orig_name)?;

    let masters = derive_triple_kdf_v6(
        &pw_locked,
        kf_buf.as_deref(),
        sh_buf.as_deref(),
        dp_buf.as_deref(),
        pqc_buf.as_deref(),
        &salt32,
        &aad_pub,
        layers,
        t,
        m,
        p,
        scrypt_log_n,
        pbkdf2_iters,
    )?;
    let keys = KeysV6::new(masters, salt32, &aad_pub)?;
    let cfg_nonce = rand_array::<12>()?;
    let cfg_ct = Aes256GcmSiv::new_from_slice(&keys.cfg)
        .map_err(|_| "配置块加密器初始化失败".to_string())?
        .encrypt(
            SivNonce::from_slice(&cfg_nonce),
            Payload {
                msg: &cfg_pt,
                aad: &aad_pub,
            },
        )
        .map_err(|_| "配置块加密失败".to_string())?;

    let mut header = Vec::with_capacity(aad_pub.len() + 12 + CFG_CT_LEN);
    header.extend_from_slice(&aad_pub);
    header.extend_from_slice(&cfg_nonce);
    header.extend_from_slice(&cfg_ct);
    let plan = keys.bind_header(&header, &algs)?;

    let tmp = tmp_path(Path::new(out_path))?;
    let res: Result<(), String> = (|| {
        let mut fin = File::open(in_path).map_err(|e| format!("无法打开输入文件：{e}"))?;
        let mut fout = File::create(&tmp).map_err(|e| format!("无法创建临时输出文件：{e}"))?;
        fout.write_all(&header).map_err(|e| format!("写入文件头失败：{e}"))?;

        let mut rolling = Sha3_512::new();
        let mut total_cipher: u64 = 0;
        let mut counter: u64 = 0;

        let mut cur = read_chunk_exact(&mut fin, chunk as usize)?;
        loop {
            let nxt = read_chunk_exact(&mut fin, chunk as usize)?;
            let last = nxt.is_empty();
            if last {
                let mut pad = vec![0u8; pad_len as usize];
                rand_bytes(&mut pad)?;
                cur.extend_from_slice(&pad);
            }
            let ct = encrypt_chunk_v6(&keys, &plan, layers, counter as u32, last, &cur)?;
            cur.zeroize();
            let tag = chunk_mac_v6(&plan.mac, &plan.h_hdr, counter as u32, last, &ct)?;
            fout.write_all(&(ct.len() as u32).to_be_bytes())
                .map_err(|e| format!("写入块长度失败：{e}"))?;
            fout.write_all(&ct).map_err(|e| format!("写入密文块失败：{e}"))?;
            fout.write_all(&tag).map_err(|e| format!("写入块 MAC 失败：{e}"))?;
            rolling.update(&tag);
            total_cipher += ct.len() as u64;
            counter += 1;
            if last {
                break;
            }
            cur = nxt;
        }

        fout.write_all(&0u32.to_be_bytes()).map_err(|e| format!("写入结束符失败：{e}"))?;
        let roll_dig: [u8; 64] = rolling.finalize().into();
        let trailer = stream_trailer_v6(&plan.trailer, &plan.h_hdr, counter, total_cipher, &roll_dig)?;
        fout.write_all(&trailer).map_err(|e| format!("写入尾标失败：{e}"))?;

        if let Some(sec_path) = sign_sec_path {
            let spw = sign_sec_pw.ok_or_else(|| "请输入签名私钥密码".to_string())?;
            let dig64 = sig_transcript(&header, &trailer);
            let sig_blob = sign_digest_v2(sec_path, spw, &dig64, allow_weak_test_kdf)?;
            fout.write_all(&sig_blob).map_err(|e| format!("写入双签名失败：{e}"))?;
        }
        fout.flush().map_err(|e| format!("刷盘失败：{e}"))?;
        fout.sync_all().map_err(|e| format!("fsync 失败：{e}"))?;
        drop(fout);

        if verify_after {
            let min_d = min_chunk_overhead(&algs, layers);
            let max_d = (chunk as usize) + (MAX_PAD as usize) + max_chunk_overhead(&algs, layers);
            let mut rf = File::open(&tmp).map_err(|e| format!("回读打开失败：{e}"))?;
            let mut hdr_chk = vec![0u8; header.len()];
            if !read_exact_opt(&mut rf, &mut hdr_chk)? || !ct_eq(&hdr_chk, &header) {
                return Err("写盘回读校验失败：头部不一致".to_string());
            }
            prescan_stream_v6(
                &mut rf,
                header.len() as u64,
                None,
                &header,
                &plan,
                min_d,
                max_d,
                has_sig,
                sign_verify_pub,
                None,
            )?;
        }

        if Path::new(out_path).exists() {
            let _ = std::fs::remove_file(out_path);
        }
        std::fs::rename(&tmp, out_path).map_err(|e| format!("原子落盘重命名失败：{e}"))?;
        Ok(())
    })();

    if res.is_err() {
        shred_file_best_effort(&tmp, 2);
    }
    res
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_file_v6(
    in_path: &str,
    out_path: &str,
    password: &[u8],
    keyfile: Option<&str>,
    shamir_shares: Option<&[String]>,
    dpapi_secret: Option<&[u8]>,
    pqc_sec: Option<&str>,
    pqc_pw: Option<&[u8]>,
    verify_pub: Option<&str>,
    allow_weak_test_kdf: bool,
) -> Result<(u8, Vec<u8>, String, String, bool), String> {
    let pw_locked = LockedVec::from_slice(password);
    let tmp = tmp_path(Path::new(out_path))?;

    let res: Result<(u8, Vec<u8>, String, String, bool), String> = (|| {
        let mut fin = File::open(in_path).map_err(|e| format!("无法打开加密文件：{e}"))?;
        let mut pub_hdr = [0u8; PUB_LEN];
        if !read_exact_opt(&mut fin, &mut pub_hdr)? {
            return Err("文件头过短或已损坏".to_string());
        }
        if &pub_hdr[0..6] != MAGIC || pub_hdr[6] != VERSION {
            return Err("不是有效的 SFENC v6 文件".to_string());
        }
        let flags = pub_hdr[7];
        let layers = pub_hdr[8];
        let scrypt_log_n = pub_hdr[9];
        let t = u32::from_be_bytes([pub_hdr[10], pub_hdr[11], pub_hdr[12], pub_hdr[13]]);
        let m = u32::from_be_bytes([pub_hdr[14], pub_hdr[15], pub_hdr[16], pub_hdr[17]]);
        let pbkdf2_iters = u32::from_be_bytes([pub_hdr[18], pub_hdr[19], pub_hdr[20], pub_hdr[21]]);
        let p = pub_hdr[22] as u32;
        let dpapi_len = u16::from_be_bytes([pub_hdr[23], pub_hdr[24]]) as usize;
        let mut salt32 = [0u8; 32];
        salt32.copy_from_slice(&pub_hdr[25..57]);

        check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, dpapi_len, allow_weak_test_kdf)?;

        let mut dpapi_blob = vec![0u8; dpapi_len];
        if dpapi_len > 0 && !read_exact_opt(&mut fin, &mut dpapi_blob)? {
            return Err("文件头不完整或被截断".to_string());
        }
        let mut kem_blob = if flags & FLAG_PQC != 0 {
            vec![0u8; KEM_BLOB_LEN]
        } else {
            Vec::new()
        };
        if !kem_blob.is_empty() && !read_exact_opt(&mut fin, &mut kem_blob)? {
            return Err("文件头不完整或被截断".to_string());
        }
        let mut cfg_nonce = [0u8; 12];
        let mut cfg_ct = [0u8; CFG_CT_LEN];
        if !read_exact_opt(&mut fin, &mut cfg_nonce)? || !read_exact_opt(&mut fin, &mut cfg_ct)? {
            return Err("文件头不完整或被截断".to_string());
        }

        let kf_buf = if flags & FLAG_KEYFILE != 0 {
            let kp = keyfile.ok_or_else(|| "此文件需要密钥文件才能解密".to_string())?;
            Some(hash_keyfile(kp)?)
        } else {
            None
        };
        let sh_buf = if flags & FLAG_SHAMIR != 0 {
            let sp = shamir_shares
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "此文件需要 Shamir 门限分片 (.sfshare) 才能解密".to_string())?;
            Some(combine_shares(sp)?)
        } else {
            None
        };
        let dp_buf = if flags & FLAG_DPAPI != 0 {
            let ds = dpapi_secret.ok_or_else(|| "此文件绑定了本机 Windows 账户 DPAPI 凭据".to_string())?;
            Some(LockedVec::from_slice(ds))
        } else {
            None
        };
        let pqc_buf = if flags & FLAG_PQC != 0 {
            let sp = pqc_sec.ok_or_else(|| "此文件需要混合后量子私钥 (.sfsec)".to_string())?;
            let ppw = pqc_pw.ok_or_else(|| "请输入混合后量子私钥密码".to_string())?;
            Some(hybrid_decapsulate_v6(sp, ppw, &kem_blob, allow_weak_test_kdf)?)
        } else {
            None
        };

        let has_sig = (flags & FLAG_SIGNED) != 0;
        if verify_pub.is_some() && !has_sig {
            return Err("您指定了发送方公钥验签，但该文件未包含混合数字签名".to_string());
        }

        let mut aad_pub = Vec::with_capacity(PUB_LEN + dpapi_blob.len() + kem_blob.len());
        aad_pub.extend_from_slice(&pub_hdr);
        aad_pub.extend_from_slice(&dpapi_blob);
        aad_pub.extend_from_slice(&kem_blob);

        let mut header = Vec::with_capacity(aad_pub.len() + 12 + CFG_CT_LEN);
        header.extend_from_slice(&aad_pub);
        header.extend_from_slice(&cfg_nonce);
        header.extend_from_slice(&cfg_ct);
        let data_start = fin.stream_position().map_err(|e| format!("定位失败：{e}"))?;

        let masters = derive_triple_kdf_v6(
            &pw_locked,
            kf_buf.as_deref(),
            sh_buf.as_deref(),
            dp_buf.as_deref(),
            pqc_buf.as_deref(),
            &salt32,
            &aad_pub,
            layers,
            t,
            m,
            p,
            scrypt_log_n,
            pbkdf2_iters,
        )?;
        let keys = KeysV6::new(masters, salt32, &aad_pub)?;
        let cfg = Aes256GcmSiv::new_from_slice(&keys.cfg)
            .map_err(|_| "配置块解密器初始化失败".to_string())?
            .decrypt(
                SivNonce::from_slice(&cfg_nonce),
                Payload {
                    msg: &cfg_ct,
                    aad: &aad_pub,
                },
            )
            .map_err(|_| "密码或密钥材料错误（或文件头已被篡改）".to_string())?;

        let (algs, chunk, pad_len, orig_name) = unpack_config_v6(&cfg)?;
        let plan = keys.bind_header(&header, &algs)?;
        let min_d = min_chunk_overhead(&algs, layers);
        let max_d = (chunk as usize) + (MAX_PAD as usize) + max_chunk_overhead(&algs, layers);

        // Pass-1: 纯只读全流预验证（零明文写盘）
        let (_, _, signer_fp, signed_unverified) = prescan_stream_v6(
            &mut fin,
            data_start,
            None,
            &header,
            &plan,
            min_d,
            max_d,
            has_sig,
            verify_pub,
            None,
        )?;

        // Pass-2: 校验通过后解密落盘
        fin.seek(SeekFrom::Start(data_start))
            .map_err(|e| format!("回绕失败：{e}"))?;
        let mut fout = File::create(&tmp).map_err(|e| format!("无法创建临时输出文件：{e}"))?;

        let mut len_buf = [0u8; 4];
        read_exact_opt(&mut fin, &mut len_buf)?;
        let mut cur_len = u32::from_be_bytes(len_buf) as usize;
        let mut counter: u32 = 0;
        let mut cur_data = Vec::new();
        let mut skip_mac = [0u8; MAC_LEN];

        loop {
            cur_data.resize(cur_len, 0);
            read_exact_opt(&mut fin, &mut cur_data)?;
            read_exact_opt(&mut fin, &mut skip_mac)?;
            read_exact_opt(&mut fin, &mut len_buf)?;
            let nxt_len = u32::from_be_bytes(len_buf) as usize;
            let last = nxt_len == 0;

            let mut pt = decrypt_chunk_v6(&keys, &plan, layers, counter, last, &cur_data)
                .map_err(|_| "内层全认证级联校验失败，文件已被篡改".to_string())?;
            if last {
                if pt.len() < pad_len as usize {
                    pt.zeroize();
                    return Err("填充剥离长度异常".to_string());
                }
                let trim_len = pt.len() - (pad_len as usize);
                fout.write_all(&pt[..trim_len])
                    .map_err(|e| format!("写入明文失败：{e}"))?;
            } else {
                fout.write_all(&pt).map_err(|e| format!("写入明文失败：{e}"))?;
            }
            pt.zeroize();
            counter += 1;
            if last {
                break;
            }
            cur_len = nxt_len;
        }
        fout.flush().map_err(|e| format!("刷盘失败：{e}"))?;
        fout.sync_all().map_err(|e| format!("fsync 失败：{e}"))?;
        drop(fout);

        if Path::new(out_path).exists() {
            let _ = std::fs::remove_file(out_path);
        }
        std::fs::rename(&tmp, out_path).map_err(|e| format!("原子落盘重命名失败：{e}"))?;
        Ok((layers, algs, orig_name, signer_fp, signed_unverified))
    })();

    if res.is_err() {
        shred_file_best_effort(&tmp, 2);
    }
    res
}

// ======================================================== v6 定容隐身 & 双密码抗胁迫容器
fn pack_stealth_cfg_v6(
    algs: &[u8],
    chunk: u32,
    offset: u64,
    byte_len: u64,
    pad_len: u32,
    orig_name: &str,
) -> Result<[u8; STEALTH_CFG_PT_LEN], String> {
    let mut out = [0u8; STEALTH_CFG_PT_LEN];
    rand_bytes(&mut out)?;
    let nb = orig_name.as_bytes();
    let nlen = nb.len().min(240);
    out[0..6].copy_from_slice(STEALTH_MAGIC);
    out[6] = algs.len() as u8;
    out[7..15].fill(0);
    out[7..7 + algs.len()].copy_from_slice(algs);
    out[15..19].copy_from_slice(&chunk.to_be_bytes());
    out[19..27].copy_from_slice(&offset.to_be_bytes());
    out[27..35].copy_from_slice(&byte_len.to_be_bytes());
    out[35..39].copy_from_slice(&pad_len.to_be_bytes());
    out[39..41].copy_from_slice(&(nlen as u16).to_be_bytes());
    out[41..41 + nlen].copy_from_slice(&nb[..nlen]);
    Ok(out)
}

fn unpack_stealth_cfg_v6(cfg: &[u8]) -> Result<(Vec<u8>, u32, u64, u64, u32, String), String> {
    if cfg.len() != STEALTH_CFG_PT_LEN || !ct_eq(&cfg[0..6], STEALTH_MAGIC) {
        return Err(STEALTH_OPAQUE_ERROR.to_string());
    }
    let nalg = cfg[6] as usize;
    if !(1..=8).contains(&nalg) {
        return Err(STEALTH_OPAQUE_ERROR.to_string());
    }
    let algs = validate_algs(&cfg[7..7 + nalg]).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
    if algs.len() != nalg {
        return Err(STEALTH_OPAQUE_ERROR.to_string());
    }
    let chunk = u32::from_be_bytes([cfg[15], cfg[16], cfg[17], cfg[18]]);
    let offset = u64::from_be_bytes(cfg[19..27].try_into().unwrap());
    let byte_len = u64::from_be_bytes(cfg[27..35].try_into().unwrap());
    let pad_len = u32::from_be_bytes([cfg[35], cfg[36], cfg[37], cfg[38]]);
    let name_len = u16::from_be_bytes([cfg[39], cfg[40]]) as usize;
    if !(1..=MAX_CHUNK).contains(&chunk)
        || offset < STEALTH_ARENA_START
        || byte_len < 68
        || !(MIN_PAD..=MAX_PAD).contains(&pad_len)
        || name_len > 240
    {
        return Err(STEALTH_OPAQUE_ERROR.to_string());
    }
    let orig_name = if name_len > 0 {
        String::from_utf8_lossy(&cfg[41..41 + name_len]).into_owned()
    } else {
        String::new()
    };
    Ok((algs, chunk, offset, byte_len, pad_len, orig_name))
}

fn select_bucket_size(required_bytes: u64, target_bucket: u64) -> Result<u64, String> {
    let min_need = required_bytes.div_ceil(STEALTH_ALIGN) * STEALTH_ALIGN;
    if target_bucket > 0 {
        if target_bucket < min_need {
            return Err(format!(
                "所选隐身容器总容量 ({} KiB) 不足以容纳加密数据（至少需要 {} KiB）",
                target_bucket / 1024,
                min_need / 1024
            ));
        }
        return Ok(target_bucket);
    }
    for &b in AUTO_BUCKET_SIZES {
        if b >= min_need {
            return Ok(b);
        }
    }
    let step = 64 * 1024 * 1024;
    Ok(min_need.div_ceil(step) * step)
}

fn make_slot_aad(slot_idx: u8, salt: &[u8; 32]) -> [u8; 43] {
    let mut aad = [0u8; 43];
    aad[0..10].copy_from_slice(b"SFv6-Slot\x00");
    aad[10] = slot_idx;
    aad[11..43].copy_from_slice(salt);
    aad
}

struct StealthSliceMeta {
    salt: [u8; 32],
    slot_aad: [u8; 43],
    keys: KeysV6,
    plan: BoundPlan,
    byte_len: u64,
    pad_len: u32,
    orig_name: String,
    algs: Vec<u8>,
    chunk: u32,
}

#[allow(clippy::too_many_arguments)]
fn write_stealth_slice_to_tmp(
    in_path: &str,
    slice_tmp: &Path,
    slot_idx: u8,
    password: &[u8],
    kf: Option<&[u8]>,
    sh: Option<&[u8]>,
    algs: &[u8],
    layers: u8,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    chunk: u32,
    store_orig_name: bool,
) -> Result<StealthSliceMeta, String> {
    let salt = rand_array::<32>()?;
    let slot_aad = make_slot_aad(slot_idx, &salt);
    let masters = derive_triple_kdf_v6(
        password,
        kf,
        sh,
        None,
        None,
        &salt,
        &slot_aad,
        layers,
        t,
        m,
        p,
        scrypt_log_n,
        pbkdf2_iters,
    )?;
    let keys = KeysV6::new(masters, salt, &slot_aad)?;
    let plan = keys.bind_header(&slot_aad, algs)?;
    let pad_len = MIN_PAD + (rand_below_u64((MAX_PAD - MIN_PAD + 1) as u64)? as u32);

    let mut fin = File::open(in_path).map_err(|e| format!("无法打开输入文件：{e}"))?;
    let mut fout = File::create(slice_tmp).map_err(|e| format!("创建临时切片失败：{e}"))?;

    let mut rolling = Sha3_512::new();
    let mut total_cipher: u64 = 0;
    let mut counter: u64 = 0;
    let mut written: u64 = 0;

    let mut cur = read_chunk_exact(&mut fin, chunk as usize)?;
    loop {
        let nxt = read_chunk_exact(&mut fin, chunk as usize)?;
        let last = nxt.is_empty();
        if last {
            let mut pad = vec![0u8; pad_len as usize];
            rand_bytes(&mut pad)?;
            cur.extend_from_slice(&pad);
        }
        let ct = encrypt_chunk_v6(&keys, &plan, layers, counter as u32, last, &cur)?;
        cur.zeroize();
        let tag = chunk_mac_v6(&plan.mac, &plan.h_hdr, counter as u32, last, &ct)?;
        fout.write_all(&(ct.len() as u32).to_be_bytes()).map_err(|e| format!("写入失败：{e}"))?;
        fout.write_all(&ct).map_err(|e| format!("写入失败：{e}"))?;
        fout.write_all(&tag).map_err(|e| format!("写入失败：{e}"))?;
        written += 4 + (ct.len() as u64) + (MAC_LEN as u64);
        rolling.update(&tag);
        total_cipher += ct.len() as u64;
        counter += 1;
        if last {
            break;
        }
        cur = nxt;
    }

    let roll_dig: [u8; 64] = rolling.finalize().into();
    let trailer = stream_trailer_v6(&plan.trailer, &plan.h_hdr, counter, total_cipher, &roll_dig)?;
    fout.write_all(&0u32.to_be_bytes()).map_err(|e| format!("写入失败：{e}"))?;
    fout.write_all(&trailer).map_err(|e| format!("写入失败：{e}"))?;
    written += 4 + (TRAILER_LEN as u64);
    fout.flush().map_err(|e| format!("刷盘失败：{e}"))?;
    fout.sync_all().map_err(|e| format!("fsync 失败：{e}"))?;

    let orig_name = if store_orig_name {
        Path::new(in_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string()
    } else {
        String::new()
    };

    Ok(StealthSliceMeta {
        salt,
        slot_aad,
        keys,
        plan,
        byte_len: written,
        pad_len,
        orig_name,
        algs: algs.to_vec(),
        chunk,
    })
}

fn finalize_slot_bytes(meta: &StealthSliceMeta, offset: u64) -> Result<[u8; STEALTH_SLOT_LEN], String> {
    let cfg_pt = pack_stealth_cfg_v6(
        &meta.algs,
        meta.chunk,
        offset,
        meta.byte_len,
        meta.pad_len,
        &meta.orig_name,
    )?;
    let nonce = rand_array::<12>()?;
    let cfg_ct = Aes256GcmSiv::new_from_slice(&meta.keys.cfg)
        .map_err(|_| "隐身配置加密初始化失败".to_string())?
        .encrypt(
            SivNonce::from_slice(&nonce),
            Payload {
                msg: &cfg_pt,
                aad: &meta.slot_aad,
            },
        )
        .map_err(|_| "隐身配置加密失败".to_string())?;
    let mut out = [0u8; STEALTH_SLOT_LEN];
    out[0..32].copy_from_slice(&meta.salt);
    out[32..44].copy_from_slice(&nonce);
    out[44..STEALTH_SLOT_LEN].copy_from_slice(&cfg_ct);
    Ok(out)
}

fn fill_random_range(f: &mut File, start: u64, length: u64) -> Result<(), String> {
    f.seek(SeekFrom::Start(start)).map_err(|e| format!("定位失败：{e}"))?;
    let mut rem = length;
    let mut buf = vec![0u8; 1024 * 1024];
    while rem > 0 {
        let n = (rem.min(buf.len() as u64)) as usize;
        rand_bytes(&mut buf[..n])?;
        f.write_all(&buf[..n]).map_err(|e| format!("写入随机填充失败：{e}"))?;
        rem -= n as u64;
    }
    Ok(())
}

fn copy_file_into(src_path: &Path, fout: &mut File, offset: u64) -> Result<(), String> {
    fout.seek(SeekFrom::Start(offset)).map_err(|e| format!("定位失败：{e}"))?;
    let mut fin = File::open(src_path).map_err(|e| format!("打开切片失败：{e}"))?;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = fin.read(&mut buf).map_err(|e| format!("读取切片失败：{e}"))?;
        if n == 0 {
            break;
        }
        fout.write_all(&buf[..n]).map_err(|e| format!("写入切片失败：{e}"))?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_stealth_v6(
    in_path: &str,
    out_path: &str,
    password: &[u8],
    keyfile: Option<&str>,
    shamir_shares: Option<&[String]>,
    algs_in: &[u8],
    layers: u8,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    target_bucket: u64,
    chunk: u32,
    store_orig_name: bool,
    allow_weak_test_kdf: bool,
) -> Result<(), String> {
    let algs = validate_algs(algs_in)?;
    check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, 0, allow_weak_test_kdf)?;
    let pw_locked = LockedVec::from_slice(password);

    let tmp_slice = tmp_path(Path::new(out_path))?;
    let tmp_out = tmp_path(Path::new(out_path))?;

    let res: Result<(), String> = (|| {
        let kf_buf = match keyfile {
            Some(kp) => Some(hash_keyfile(kp)?),
            None => None,
        };
        let sh_buf = match shamir_shares {
            Some(sp) if !sp.is_empty() => Some(combine_shares(sp)?),
            _ => None,
        };
        let chosen_slot = rand_below_u64(2)? as u8;
        let m0 = write_stealth_slice_to_tmp(
            in_path,
            &tmp_slice,
            chosen_slot,
            &pw_locked,
            kf_buf.as_deref(),
            sh_buf.as_deref(),
            &algs,
            layers,
            t,
            m,
            p,
            scrypt_log_n,
            pbkdf2_iters,
            chunk,
            store_orig_name,
        )?;

        let arena_first = STEALTH_ARENA_START.div_ceil(STEALTH_ALIGN) * STEALTH_ALIGN;
        let bucket = select_bucket_size(arena_first + m0.byte_len + 32768, target_bucket)?;
        let max_start_blk = (bucket - m0.byte_len - arena_first) / STEALTH_ALIGN;
        let off0 = arena_first + rand_below_u64(max_start_blk + 1)? * STEALTH_ALIGN;
        let slot_bytes = finalize_slot_bytes(&m0, off0)?;

        let mut fout = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_out)
            .map_err(|e| format!("创建临时隐身容器失败：{e}"))?;
        fill_random_range(&mut fout, 0, bucket)?;
        fout.seek(SeekFrom::Start((chosen_slot as u64) * (STEALTH_SLOT_LEN as u64)))
            .map_err(|e| format!("定位失败：{e}"))?;
        fout.write_all(&slot_bytes).map_err(|e| format!("写入槽位失败：{e}"))?;
        copy_file_into(&tmp_slice, &mut fout, off0)?;
        fout.flush().map_err(|e| format!("刷盘失败：{e}"))?;
        fout.sync_all().map_err(|e| format!("fsync 失败：{e}"))?;

        let min_d = min_chunk_overhead(&algs, layers);
        let max_d = (chunk as usize) + (MAX_PAD as usize) + max_chunk_overhead(&algs, layers);
        prescan_stream_v6(
            &mut fout,
            off0,
            Some(off0 + m0.byte_len),
            &m0.slot_aad,
            &m0.plan,
            min_d,
            max_d,
            false,
            None,
            Some(STEALTH_OPAQUE_ERROR),
        )?;
        drop(fout);

        if Path::new(out_path).exists() {
            let _ = std::fs::remove_file(out_path);
        }
        std::fs::rename(&tmp_out, out_path).map_err(|e| format!("原子落盘重命名失败：{e}"))?;
        Ok(())
    })();

    shred_file_best_effort(&tmp_slice, 2);
    if res.is_err() {
        shred_file_best_effort(&tmp_out, 2);
    }
    res
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_dual_deniable_v6(
    decoy_path: &str,
    secret_path: &str,
    out_path: &str,
    outer_pw: &[u8],
    inner_pw: &[u8],
    outer_kf: Option<&str>,
    inner_kf: Option<&str>,
    outer_shares: Option<&[String]>,
    inner_shares: Option<&[String]>,
    algs_in: &[u8],
    layers: u8,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    target_bucket: u64,
    chunk: u32,
    store_orig_name: bool,
    allow_weak_test_kdf: bool,
) -> Result<(), String> {
    if outer_pw.is_empty() || inner_pw.is_empty() {
        return Err("外层伪装密码与内层机密密码均不能为空".to_string());
    }
    if ct_eq(outer_pw, inner_pw) {
        return Err("外层伪装密码与内层机密密码绝对不能相同".to_string());
    }
    let algs = validate_algs(algs_in)?;
    check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, 0, allow_weak_test_kdf)?;
    let opw = LockedVec::from_slice(outer_pw);
    let ipw = LockedVec::from_slice(inner_pw);

    let tmp_s0 = tmp_path(Path::new(out_path))?;
    let tmp_s1 = tmp_path(Path::new(out_path))?;
    let tmp_out = tmp_path(Path::new(out_path))?;

    let res: Result<(), String> = (|| {
        let okf = match outer_kf { Some(kp) => Some(hash_keyfile(kp)?), None => None };
        let ikf = match inner_kf { Some(kp) => Some(hash_keyfile(kp)?), None => None };
        let osh = match outer_shares { Some(sp) if !sp.is_empty() => Some(combine_shares(sp)?), _ => None };
        let ish = match inner_shares { Some(sp) if !sp.is_empty() => Some(combine_shares(sp)?), _ => None };

        let outer_slot = rand_below_u64(2)? as u8;
        let inner_slot = 1 - outer_slot;

        let m_out = write_stealth_slice_to_tmp(
            decoy_path, &tmp_s0, outer_slot, &opw, okf.as_deref(), osh.as_deref(),
            &algs, layers, t, m, p, scrypt_log_n, pbkdf2_iters, chunk, store_orig_name,
        )?;
        let m_in = write_stealth_slice_to_tmp(
            secret_path, &tmp_s1, inner_slot, &ipw, ikf.as_deref(), ish.as_deref(),
            &algs, layers, t, m, p, scrypt_log_n, pbkdf2_iters, chunk, store_orig_name,
        )?;

        let arena_first = STEALTH_ARENA_START.div_ceil(STEALTH_ALIGN) * STEALTH_ALIGN;
        let span0 = m_out.byte_len.div_ceil(STEALTH_ALIGN) * STEALTH_ALIGN;
        let span1 = m_in.byte_len.div_ceil(STEALTH_ALIGN) * STEALTH_ALIGN;
        let bucket = select_bucket_size(arena_first + span0 + span1 + 32768, target_bucket)?;

        let free_blks = bucket.saturating_sub(arena_first + span0 + span1) / STEALTH_ALIGN;
        let g1 = rand_below_u64(free_blks + 1)?;
        let g2 = rand_below_u64(free_blks.saturating_sub(g1) + 1)?;
        let (off_out, off_in) = if rand_below_u64(2)? == 0 {
            let oo = arena_first + g1 * STEALTH_ALIGN;
            let oi = oo + span0 + g2 * STEALTH_ALIGN;
            (oo, oi)
        } else {
            let oi = arena_first + g1 * STEALTH_ALIGN;
            let oo = oi + span1 + g2 * STEALTH_ALIGN;
            (oo, oi)
        };

        let slot_out_bytes = finalize_slot_bytes(&m_out, off_out)?;
        let slot_in_bytes = finalize_slot_bytes(&m_in, off_in)?;

        let mut fout = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&tmp_out)
            .map_err(|e| format!("创建双密码容器失败：{e}"))?;
        fill_random_range(&mut fout, 0, bucket)?;
        fout.seek(SeekFrom::Start((outer_slot as u64) * (STEALTH_SLOT_LEN as u64)))
            .map_err(|e| format!("定位失败：{e}"))?;
        fout.write_all(&slot_out_bytes).map_err(|e| format!("写入失败：{e}"))?;
        fout.seek(SeekFrom::Start((inner_slot as u64) * (STEALTH_SLOT_LEN as u64)))
            .map_err(|e| format!("定位失败：{e}"))?;
        fout.write_all(&slot_in_bytes).map_err(|e| format!("写入失败：{e}"))?;
        copy_file_into(&tmp_s0, &mut fout, off_out)?;
        copy_file_into(&tmp_s1, &mut fout, off_in)?;
        fout.flush().map_err(|e| format!("刷盘失败：{e}"))?;
        fout.sync_all().map_err(|e| format!("fsync 失败：{e}"))?;

        let min_d = min_chunk_overhead(&algs, layers);
        let max_d = (chunk as usize) + (MAX_PAD as usize) + max_chunk_overhead(&algs, layers);
        prescan_stream_v6(
            &mut fout, off_out, Some(off_out + m_out.byte_len),
            &m_out.slot_aad, &m_out.plan, min_d, max_d, false, None, Some(STEALTH_OPAQUE_ERROR),
        )?;
        prescan_stream_v6(
            &mut fout, off_in, Some(off_in + m_in.byte_len),
            &m_in.slot_aad, &m_in.plan, min_d, max_d, false, None, Some(STEALTH_OPAQUE_ERROR),
        )?;
        drop(fout);

        if Path::new(out_path).exists() {
            let _ = std::fs::remove_file(out_path);
        }
        std::fs::rename(&tmp_out, out_path).map_err(|e| format!("原子落盘重命名失败：{e}"))?;
        Ok(())
    })();

    shred_file_best_effort(&tmp_s0, 2);
    shred_file_best_effort(&tmp_s1, 2);
    if res.is_err() {
        shred_file_best_effort(&tmp_out, 2);
    }
    res
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_stealth_v6(
    in_path: &str,
    out_path: &str,
    password: &[u8],
    keyfile: Option<&str>,
    shamir_shares: Option<&[String]>,
    layers: u8,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    allow_weak_test_kdf: bool,
) -> Result<(Vec<u8>, String), String> {
    check_params_v6(t, m, p, layers, scrypt_log_n, pbkdf2_iters, 0, allow_weak_test_kdf)
        .map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
    let file_size = std::fs::metadata(in_path)
        .map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?
        .len();
    if file_size < STEALTH_ARENA_START + 68 {
        return Err(STEALTH_OPAQUE_ERROR.to_string());
    }

    let pw_locked = LockedVec::from_slice(password);
    let tmp = tmp_path(Path::new(out_path)).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;

    let res: Result<(Vec<u8>, String), String> = (|| {
        let kf_buf = match keyfile {
            Some(kp) => Some(hash_keyfile(kp).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?),
            None => None,
        };
        let sh_buf = match shamir_shares {
            Some(sp) if !sp.is_empty() => Some(combine_shares(sp).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?),
            _ => None,
        };

        let mut fin = File::open(in_path).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
        let mut s0 = [0u8; STEALTH_SLOT_LEN];
        let mut s1 = [0u8; STEALTH_SLOT_LEN];
        if !read_exact_opt(&mut fin, &mut s0).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?
            || !read_exact_opt(&mut fin, &mut s1).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?
        {
            return Err(STEALTH_OPAQUE_ERROR.to_string());
        }

        // 恒定工作量：始终对 Slot 0 与 Slot 1 完整执行相同的三重 KDF + AES-GCM-SIV 解密
        let mut matched: Option<([u8; 43], KeysV6, Vec<u8>)> = None;
        for (idx, sl) in [s0, s1].iter().enumerate() {
            let mut salt = [0u8; 32];
            salt.copy_from_slice(&sl[0..32]);
            let nonce = &sl[32..44];
            let cfg_ct = &sl[44..];
            let slot_aad = make_slot_aad(idx as u8, &salt);

            let masters = derive_triple_kdf_v6(
                &pw_locked,
                kf_buf.as_deref(),
                sh_buf.as_deref(),
                None,
                None,
                &salt,
                &slot_aad,
                layers,
                t,
                m,
                p,
                scrypt_log_n,
                pbkdf2_iters,
            )
            .map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
            let k_obj = KeysV6::new(masters, salt, &slot_aad).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
            if let Ok(cipher) = Aes256GcmSiv::new_from_slice(&k_obj.cfg) {
                if let Ok(cfg_pt) = cipher.decrypt(
                    SivNonce::from_slice(nonce),
                    Payload {
                        msg: cfg_ct,
                        aad: &slot_aad,
                    },
                ) {
                    if cfg_pt.len() == STEALTH_CFG_PT_LEN
                        && ct_eq(&cfg_pt[0..6], STEALTH_MAGIC)
                        && matched.is_none()
                    {
                        matched = Some((slot_aad, k_obj, cfg_pt));
                    }
                }
            }
        }

        let (slot_aad, keys, cfg_pt) = matched.ok_or_else(|| STEALTH_OPAQUE_ERROR.to_string())?;
        let (algs, chunk, offset, byte_len, pad_len, orig_name) = unpack_stealth_cfg_v6(&cfg_pt)?;
        if offset.checked_add(byte_len).map_or(true, |end| end > file_size) {
            return Err(STEALTH_OPAQUE_ERROR.to_string());
        }

        let plan = keys
            .bind_header(&slot_aad, &algs)
            .map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
        let min_d = min_chunk_overhead(&algs, layers);
        let max_d = (chunk as usize) + (MAX_PAD as usize) + max_chunk_overhead(&algs, layers);

        // Pass-1 只读全流预验证
        prescan_stream_v6(
            &mut fin,
            offset,
            Some(offset + byte_len),
            &slot_aad,
            &plan,
            min_d,
            max_d,
            false,
            None,
            Some(STEALTH_OPAQUE_ERROR),
        )?;

        // Pass-2 解密输出
        fin.seek(SeekFrom::Start(offset))
            .map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
        let mut fout = File::create(&tmp).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;

        let mut len_buf = [0u8; 4];
        read_exact_opt(&mut fin, &mut len_buf).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
        let mut cur_len = u32::from_be_bytes(len_buf) as usize;
        let mut counter: u32 = 0;
        let mut cur_data = Vec::new();
        let mut skip_mac = [0u8; MAC_LEN];

        loop {
            cur_data.resize(cur_len, 0);
            read_exact_opt(&mut fin, &mut cur_data).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
            read_exact_opt(&mut fin, &mut skip_mac).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
            read_exact_opt(&mut fin, &mut len_buf).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
            let nxt_len = u32::from_be_bytes(len_buf) as usize;
            let last = nxt_len == 0;

            let mut pt = decrypt_chunk_v6(&keys, &plan, layers, counter, last, &cur_data)
                .map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
            if last {
                if pt.len() < pad_len as usize {
                    pt.zeroize();
                    return Err(STEALTH_OPAQUE_ERROR.to_string());
                }
                let trim_len = pt.len() - (pad_len as usize);
                fout.write_all(&pt[..trim_len])
                    .map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
            } else {
                fout.write_all(&pt)
                    .map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
            }
            pt.zeroize();
            counter += 1;
            if last {
                break;
            }
            cur_len = nxt_len;
        }
        fout.flush().map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
        fout.sync_all().map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
        drop(fout);

        if Path::new(out_path).exists() {
            let _ = std::fs::remove_file(out_path);
        }
        std::fs::rename(&tmp, out_path).map_err(|_| STEALTH_OPAQUE_ERROR.to_string())?;
        Ok((algs, orig_name))
    })();

    if res.is_err() {
        shred_file_best_effort(&tmp, 2);
        return Err(STEALTH_OPAQUE_ERROR.to_string());
    }
    res
}
