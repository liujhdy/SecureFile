//! SPEC.md §3 六大异构全认证对称原语、双 AEAD 封口级联与硬编码固定测试向量 KAT。

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as GcmNonce};
use aes_gcm_siv::{Aes256GcmSiv, Nonce as SivNonce};
use argon2::{Algorithm, Argon2, Params as ArgonParams, Version};
use camellia::Camellia256;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, StreamCipher};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ctr::Ctr128BE;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use salsa20::Salsa20;
use scrypt::{scrypt as scrypt_fn, Params as ScryptParams};
use sha3::Sha3_512;
use sm4::Sm4;
use zeroize::Zeroize;

use crate::kdf::{BoundPlan, KeysV6};
use crate::mem::ct_eq;
use crate::pqc::pqc_kat;

pub const ETM_TAG_LEN: usize = 32;
pub const MAC_LEN: usize = 64;
pub const TRAILER_LEN: usize = 64;

type HmacSha3_512 = Hmac<Sha3_512>;

pub fn alg_key_len(alg_id: u8) -> Result<usize, String> {
    match alg_id {
        1 | 2 | 3 | 4 | 6 => Ok(32),
        5 => Ok(16),
        _ => Err(format!("未知算法编号：{alg_id}")),
    }
}

pub fn alg_nonce_len(alg_id: u8) -> Result<usize, String> {
    match alg_id {
        1 | 5 | 6 => Ok(12),
        2 => Ok(24),
        3 => Ok(8),
        4 => Ok(16),
        _ => Err(format!("未知算法编号：{alg_id}")),
    }
}

pub fn max_chunk_overhead(algs: &[u8], layers: u8) -> usize {
    let per: usize = algs
        .iter()
        .map(|&a| match a {
            1 | 2 | 6 => 16,
            3 | 5 => ETM_TAG_LEN,
            4 => 16 + ETM_TAG_LEN,
            _ => 0,
        })
        .sum();
    32 + (layers as usize) * per
}

pub fn min_chunk_overhead(algs: &[u8], layers: u8) -> usize {
    let per: usize = algs
        .iter()
        .map(|&a| match a {
            1 | 2 | 6 => 16,
            3 | 5 => ETM_TAG_LEN,
            4 => 1 + ETM_TAG_LEN,
            _ => 0,
        })
        .sum();
    32 + (layers as usize) * per
}

pub fn layer_aad(h_hdr: &[u8; 64], layer_idx: u32, alg_id: u8, chunk_idx: u32, is_last: bool) -> [u8; 74] {
    let mut out = [0u8; 74];
    out[0..64].copy_from_slice(h_hdr);
    out[64..68].copy_from_slice(&layer_idx.to_be_bytes());
    out[68] = alg_id;
    out[69..73].copy_from_slice(&chunk_idx.to_be_bytes());
    out[73] = u8::from(is_last);
    out
}

fn etm_tag32(mac_k: &[u8], aad: &[u8], iv_or_nonce: &[u8], ct: &[u8]) -> Result<[u8; ETM_TAG_LEN], String> {
    let mut mac = <HmacSha3_512 as Mac>::new_from_slice(mac_k).map_err(|_| "HMAC 密钥无效".to_string())?;
    mac.update(aad);
    mac.update(iv_or_nonce);
    mac.update(ct);
    let full = mac.finalize().into_bytes();
    let mut tag = [0u8; ETM_TAG_LEN];
    tag.copy_from_slice(&full[..ETM_TAG_LEN]);
    Ok(tag)
}

pub fn chunk_mac_v6(k_mac: &[u8], h_hdr: &[u8; 64], chunk_idx: u32, is_last: bool, ct: &[u8]) -> Result<[u8; MAC_LEN], String> {
    let mut mac = <HmacSha3_512 as Mac>::new_from_slice(k_mac).map_err(|_| "块 MAC 密钥无效".to_string())?;
    mac.update(h_hdr);
    mac.update(&chunk_idx.to_be_bytes());
    mac.update(&[u8::from(is_last)]);
    mac.update(&(ct.len() as u32).to_be_bytes());
    mac.update(ct);
    Ok(mac.finalize().into_bytes().into())
}

pub fn stream_trailer_v6(
    k_trailer: &[u8],
    h_hdr: &[u8; 64],
    total_chunks: u64,
    total_cipher: u64,
    rolling_digest: &[u8; 64],
) -> Result<[u8; TRAILER_LEN], String> {
    let mut mac = <HmacSha3_512 as Mac>::new_from_slice(k_trailer).map_err(|_| "尾标密钥无效".to_string())?;
    mac.update(h_hdr);
    mac.update(&total_chunks.to_be_bytes());
    mac.update(&total_cipher.to_be_bytes());
    mac.update(rolling_digest);
    Ok(mac.finalize().into_bytes().into())
}

pub fn alg_encrypt(
    alg_id: u8,
    enc_k: &[u8],
    mac_k: &[u8],
    nonce: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    match alg_id {
        1 => {
            let c = Aes256Gcm::new_from_slice(enc_k).map_err(|_| "AES-GCM 密钥无效".to_string())?;
            c.encrypt(GcmNonce::from_slice(nonce), Payload { msg: data, aad })
                .map_err(|_| "AES-GCM 加密失败".to_string())
        }
        2 => {
            let c = XChaCha20Poly1305::new_from_slice(enc_k).map_err(|_| "XChaCha 密钥无效".to_string())?;
            c.encrypt(XNonce::from_slice(nonce), Payload { msg: data, aad })
                .map_err(|_| "XChaCha20-Poly1305 加密失败".to_string())
        }
        3 => {
            let mut buf = data.to_vec();
            let mut cipher = Salsa20::new_from_slices(enc_k, nonce).map_err(|_| "Salsa20 密钥/Nonce 无效".to_string())?;
            cipher.apply_keystream(&mut buf);
            let tag = etm_tag32(mac_k, aad, nonce, &buf)?;
            buf.extend_from_slice(&tag);
            Ok(buf)
        }
        4 => {
            let enc = cbc::Encryptor::<Camellia256>::new_from_slices(enc_k, nonce)
                .map_err(|_| "Camellia 密钥/IV 无效".to_string())?;
            let mut ct = enc.encrypt_padded_vec_mut::<Pkcs7>(data);
            let tag = etm_tag32(mac_k, aad, nonce, &ct)?;
            ct.extend_from_slice(&tag);
            Ok(ct)
        }
        5 => {
            let mut iv16 = [0u8; 16];
            iv16[..12].copy_from_slice(nonce);
            let mut buf = data.to_vec();
            let mut cipher = Ctr128BE::<Sm4>::new_from_slices(enc_k, &iv16)
                .map_err(|_| "SM4-CTR 密钥/IV 无效".to_string())?;
            cipher.apply_keystream(&mut buf);
            let tag = etm_tag32(mac_k, aad, &iv16, &buf)?;
            buf.extend_from_slice(&tag);
            Ok(buf)
        }
        6 => {
            let c = Aes256GcmSiv::new_from_slice(enc_k).map_err(|_| "AES-GCM-SIV 密钥无效".to_string())?;
            c.encrypt(SivNonce::from_slice(nonce), Payload { msg: data, aad })
                .map_err(|_| "AES-GCM-SIV 加密失败".to_string())
        }
        _ => Err(format!("未知算法编号：{alg_id}")),
    }
}

pub fn alg_decrypt(
    alg_id: u8,
    enc_k: &[u8],
    mac_k: &[u8],
    nonce: &[u8],
    data: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, String> {
    match alg_id {
        1 => {
            let c = Aes256Gcm::new_from_slice(enc_k).map_err(|_| "AES-GCM 密钥无效".to_string())?;
            c.decrypt(GcmNonce::from_slice(nonce), Payload { msg: data, aad })
                .map_err(|_| "AES-GCM 认证失败".to_string())
        }
        2 => {
            let c = XChaCha20Poly1305::new_from_slice(enc_k).map_err(|_| "XChaCha 密钥无效".to_string())?;
            c.decrypt(XNonce::from_slice(nonce), Payload { msg: data, aad })
                .map_err(|_| "XChaCha20-Poly1305 认证失败".to_string())
        }
        3 => {
            if data.len() < ETM_TAG_LEN {
                return Err("Salsa20 EtM 密文过短".to_string());
            }
            let split = data.len() - ETM_TAG_LEN;
            let (ct, tag) = data.split_at(split);
            let expect = etm_tag32(mac_k, aad, nonce, ct)?;
            if !ct_eq(&expect, tag) {
                return Err("Salsa20 EtM MAC 认证失败".to_string());
            }
            let mut buf = ct.to_vec();
            let mut cipher = Salsa20::new_from_slices(enc_k, nonce).map_err(|_| "Salsa20 密钥/Nonce 无效".to_string())?;
            cipher.apply_keystream(&mut buf);
            Ok(buf)
        }
        4 => {
            if data.len() < ETM_TAG_LEN + 16 {
                return Err("Camellia EtM 密文过短".to_string());
            }
            let split = data.len() - ETM_TAG_LEN;
            let (ct, tag) = data.split_at(split);
            let expect = etm_tag32(mac_k, aad, nonce, ct)?;
            if !ct_eq(&expect, tag) {
                return Err("Camellia EtM MAC 认证失败".to_string());
            }
            if ct.len() % 16 != 0 {
                return Err("Camellia CBC 密文长度未对齐".to_string());
            }
            let dec = cbc::Decryptor::<Camellia256>::new_from_slices(enc_k, nonce)
                .map_err(|_| "Camellia 密钥/IV 无效".to_string())?;
            dec.decrypt_padded_vec_mut::<Pkcs7>(ct)
                .map_err(|_| "Camellia PKCS#7 解填失败".to_string())
        }
        5 => {
            if data.len() < ETM_TAG_LEN {
                return Err("SM4-CTR EtM 密文过短".to_string());
            }
            let split = data.len() - ETM_TAG_LEN;
            let (ct, tag) = data.split_at(split);
            let mut iv16 = [0u8; 16];
            iv16[..12].copy_from_slice(nonce);
            let expect = etm_tag32(mac_k, aad, &iv16, ct)?;
            if !ct_eq(&expect, tag) {
                return Err("SM4-CTR EtM MAC 认证失败".to_string());
            }
            let mut buf = ct.to_vec();
            let mut cipher = Ctr128BE::<Sm4>::new_from_slices(enc_k, &iv16)
                .map_err(|_| "SM4-CTR 密钥/IV 无效".to_string())?;
            cipher.apply_keystream(&mut buf);
            Ok(buf)
        }
        6 => {
            let c = Aes256GcmSiv::new_from_slice(enc_k).map_err(|_| "AES-GCM-SIV 密钥无效".to_string())?;
            c.decrypt(SivNonce::from_slice(nonce), Payload { msg: data, aad })
                .map_err(|_| "AES-GCM-SIV 认证失败".to_string())
        }
        _ => Err(format!("未知算法编号：{alg_id}")),
    }
}

pub fn encrypt_chunk_v6(
    keys: &KeysV6,
    plan: &BoundPlan,
    layers: u8,
    chunk_idx: u32,
    is_last: bool,
    pt: &[u8],
) -> Result<Vec<u8>, String> {
    let n_in = keys.chunk_nonce(&plan.nk_in, 0, 6, chunk_idx, is_last, 12)?;
    let aad_in = layer_aad(&plan.h_hdr, 0, 6, chunk_idx, is_last);
    let mut data = alg_encrypt(6, &plan.k_in, &plan.k_in, &n_in, pt, &aad_in)?;

    for (layer_idx, layer_plan) in &plan.layers {
        for spec in layer_plan {
            let nlen = alg_nonce_len(spec.alg_id)?;
            let nn = keys.chunk_nonce(&spec.nk, *layer_idx, spec.alg_id, chunk_idx, is_last, nlen)?;
            let aad = layer_aad(&plan.h_hdr, *layer_idx, spec.alg_id, chunk_idx, is_last);
            let next = alg_encrypt(spec.alg_id, &spec.ek, &spec.mk, &nn, &data, &aad)?;
            data.zeroize();
            data = next;
        }
    }

    let n_out = keys.chunk_nonce(&plan.nk_out, (layers as u32) + 1, 2, chunk_idx, is_last, 24)?;
    let aad_out = layer_aad(&plan.h_hdr, (layers as u32) + 1, 2, chunk_idx, is_last);
    let out = alg_encrypt(2, &plan.k_out, &plan.k_out, &n_out, &data, &aad_out)?;
    data.zeroize();
    Ok(out)
}

pub fn decrypt_chunk_v6(
    keys: &KeysV6,
    plan: &BoundPlan,
    layers: u8,
    chunk_idx: u32,
    is_last: bool,
    ct: &[u8],
) -> Result<Vec<u8>, String> {
    let n_out = keys.chunk_nonce(&plan.nk_out, (layers as u32) + 1, 2, chunk_idx, is_last, 24)?;
    let aad_out = layer_aad(&plan.h_hdr, (layers as u32) + 1, 2, chunk_idx, is_last);
    let mut data = alg_decrypt(2, &plan.k_out, &plan.k_out, &n_out, ct, &aad_out)?;

    for (layer_idx, layer_plan) in plan.layers.iter().rev() {
        for spec in layer_plan.iter().rev() {
            let nlen = alg_nonce_len(spec.alg_id)?;
            let nn = keys.chunk_nonce(&spec.nk, *layer_idx, spec.alg_id, chunk_idx, is_last, nlen)?;
            let aad = layer_aad(&plan.h_hdr, *layer_idx, spec.alg_id, chunk_idx, is_last);
            let next = alg_decrypt(spec.alg_id, &spec.ek, &spec.mk, &nn, &data, &aad)?;
            data.zeroize();
            data = next;
        }
    }

    let n_in = keys.chunk_nonce(&plan.nk_in, 0, 6, chunk_idx, is_last, 12)?;
    let aad_in = layer_aad(&plan.h_hdr, 0, 6, chunk_idx, is_last);
    let out = alg_decrypt(6, &plan.k_in, &plan.k_in, &n_in, &data, &aad_in)?;
    data.zeroize();
    Ok(out)
}

fn hchacha20_kat_ref(key: &[u8; 32], nonce16: &[u8; 16]) -> [u8; 32] {
    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);
    }
    let mut s = [0u32; 16];
    s[0] = 0x6170_7865; s[1] = 0x3320_646e; s[2] = 0x7962_2d32; s[3] = 0x6b20_6574;
    for i in 0..8 {
        s[4 + i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
    }
    for i in 0..4 {
        s[12 + i] = u32::from_le_bytes([nonce16[4 * i], nonce16[4 * i + 1], nonce16[4 * i + 2], nonce16[4 * i + 3]]);
    }
    for _ in 0..10 {
        qr(&mut s, 0, 4, 8, 12);  qr(&mut s, 1, 5, 9, 13);
        qr(&mut s, 2, 6, 10, 14); qr(&mut s, 3, 7, 11, 15);
        qr(&mut s, 0, 5, 10, 15); qr(&mut s, 1, 6, 11, 12);
        qr(&mut s, 2, 7, 8, 13);  qr(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].to_le_bytes());
        out[16 + 4 * i..20 + 4 * i].copy_from_slice(&s[12 + i].to_le_bytes());
    }
    out
}

pub fn run_kat() -> Result<(), String> {
    // 1. RFC HChaCha20 固定测试向量
    let mut hk_k = [0u8; 32];
    for (i, b) in hk_k.iter_mut().enumerate() {
        *b = i as u8;
    }
    let hk_n: [u8; 16] = hex::decode("000000090000004a0000000031415927")
        .unwrap()
        .try_into()
        .unwrap();
    if hex::encode(hchacha20_kat_ref(&hk_k, &hk_n))
        != "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc"
    {
        return Err("Rust KAT: HChaCha20 向量不匹配".to_string());
    }

    // 2. 六种对称原语固定密文向量（与 Plan A crypto_core.py 完全一致）
    let msg = b"SFv6-Fixed-KAT-Vector-0123456789";
    let aad = b"SFv6-KAT-AAD";
    let mut k32 = [0u8; 32];
    for i in 0..32 { k32[i] = (i + 1) as u8; }
    let mut k16 = [0u8; 16];
    for i in 0..16 { k16[i] = (i + 1) as u8; }
    let mut mk = [0u8; 64];
    for i in 0..64 { mk[i] = i as u8; }
    let mut n12 = [0u8; 12];
    for i in 0..12 { n12[i] = (0x10 + i) as u8; }
    let mut n24 = [0u8; 24];
    for i in 0..24 { n24[i] = (0x20 + i) as u8; }
    let mut n8 = [0u8; 8];
    for i in 0..8 { n8[i] = (0x30 + i) as u8; }
    let mut iv16 = [0u8; 16];
    for i in 0..16 { iv16[i] = (0x40 + i) as u8; }

    let c1 = alg_encrypt(1, &k32, &mk, &n12, msg, aad)?;
    if hex::encode(&c1) != "e1adcc2ea63d75dd2e34b2d0279efb3ce8e96df6a512c5e873fd40e39f63a84c82de90855b763abb6bd15c62221341c8" {
        return Err("Rust KAT: AES-256-GCM 向量不匹配".to_string());
    }
    let c6 = alg_encrypt(6, &k32, &mk, &n12, msg, aad)?;
    if hex::encode(&c6) != "1a045b04d01ba01f2e6982d2e037bcc269da7ce690d293b58a81cc6e003853d5294faa98d7eff2f61019d67672907bdd" {
        return Err("Rust KAT: AES-256-GCM-SIV 向量不匹配".to_string());
    }
    let c2 = alg_encrypt(2, &k32, &mk, &n24, msg, aad)?;
    if hex::encode(&c2) != "967897f1b010c5645ab1edd4439f5f27103e6c16cf439b3772de7f7b4dfd61d78397947b7f1724a9ee1403073a5e504f" {
        return Err("Rust KAT: XChaCha20-Poly1305 向量不匹配".to_string());
    }
    let c3 = alg_encrypt(3, &k32, &mk, &n8, msg, aad)?;
    if hex::encode(&c3[..c3.len() - ETM_TAG_LEN]) != "9941cabe7d13b8a4a213c63038eabe6dc790a317fe3f8f6f46cc9123cc7d0cfd" {
        return Err("Rust KAT: Salsa20/20 向量不匹配".to_string());
    }
    let c4 = alg_encrypt(4, &k32, &mk, &iv16, msg, aad)?;
    if hex::encode(&c4[..c4.len() - ETM_TAG_LEN]) != "a7cc729d50eba83a55f30adb2361d5d375083699eeb7b69b8670d6fe274c8c847992b62187d24d1be9b3c2af6d755fb4" {
        return Err("Rust KAT: Camellia-256-CBC 向量不匹配".to_string());
    }
    let c5 = alg_encrypt(5, &k16, &mk, &n12, msg, aad)?;
    if hex::encode(&c5[..c5.len() - ETM_TAG_LEN]) != "5f12cda66142d1de7fe362b8ea56d4029bcd6a82c02d8cad73234781d5715ab9" {
        return Err("Rust KAT: SM4-CTR 向量不匹配".to_string());
    }

    // 全部 6 种算法往返 + 单比特篡改拒绝
    let cases: &[(u8, &[u8], &[u8], &[u8])] = &[
        (1, &k32, &n12, &c1),
        (2, &k32, &n24, &c2),
        (3, &k32, &n8, &c3),
        (4, &k32, &iv16, &c4),
        (5, &k16, &n12, &c5),
        (6, &k32, &n12, &c6),
    ];
    for &(aid, ek, nn, ct) in cases {
        let dec = alg_decrypt(aid, ek, &mk, nn, ct, aad)?;
        if dec != msg {
            return Err(format!("Rust KAT: 算法 {aid} 往返不一致"));
        }
        let mut bad = ct.to_vec();
        bad[0] ^= 1;
        if alg_decrypt(aid, ek, &mk, nn, &bad, aad).is_ok() {
            return Err(format!("Rust KAT: 算法 {aid} 未拒绝篡改密文"));
        }
    }

    // 3. HKDF-SHA3-512 / Argon2id / scrypt / PBKDF2-SHA3-512 固定向量
    let mut hk_out = [0u8; 32];
    Hkdf::<Sha3_512>::new(Some(b"SFv6-Salt"), &k32)
        .expand(b"SFv6-Info", &mut hk_out)
        .map_err(|_| "HKDF KAT 失败".to_string())?;
    if hex::encode(hk_out) != "c705d1d626ecf6b09b668220d9a9cb64fbe964f9d7fdf603505ad5ef10a4b762" {
        return Err("Rust KAT: HKDF-SHA3-512 向量不匹配".to_string());
    }

    let mut a2_out = [0u8; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        ArgonParams::new(8192, 1, 1, Some(32)).unwrap(),
    )
    .hash_password_into(b"kat-pw", b"0123456789abcdef", &mut a2_out)
    .map_err(|e| format!("Argon2id KAT 失败：{e}"))?;
    if hex::encode(a2_out) != "9afc07f9173bdf36a0239dda3b29ebe777524f5f5eb38a3eef7574bebc4e0ea7" {
        return Err("Rust KAT: Argon2id 向量不匹配".to_string());
    }

    let mut sc_out = [0u8; 32];
    scrypt_fn(
        b"kat-pw",
        b"0123456789abcdef",
        &ScryptParams::new(10, 8, 1, 32).unwrap(),
        &mut sc_out,
    )
    .map_err(|e| format!("scrypt KAT 失败：{e}"))?;
    if hex::encode(sc_out) != "6157697406d52445ff605be0849886c99807bff33768ffe95d7dc7010d404450" {
        return Err("Rust KAT: scrypt 向量不匹配".to_string());
    }

    let mut pb_out = [0u8; 32];
    pbkdf2_hmac::<Sha3_512>(b"kat-pw", b"0123456789abcdef", 100, &mut pb_out);
    if hex::encode(pb_out) != "34796361e07081ce9404e60cda43cceea792ce4fac3688d8be274a94caba2bf5" {
        return Err("Rust KAT: PBKDF2-SHA3-512 向量不匹配".to_string());
    }

    // 4. 混合抗量子原语自检
    pqc_kat()?;
    Ok(())
}
