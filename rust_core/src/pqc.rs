//! 混合后量子密钥模块 v2 (NIST FIPS 203 ML-KEM-1024 + X25519 & FIPS 204 ML-DSA-87 + Ed25519)
//! 与 Python pqc_keys.py / SPEC.md §6 逐字节兼容。

use std::fs::File;
use std::io::Read;

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce as SivNonce};
use argon2::{Algorithm, Argon2, Params as ArgonParams, Version};
use ed25519_dalek::{Signature as EdSig, Signer as EdSigner, SigningKey as EdSk, Verifier as EdVerifier, VerifyingKey as EdPk};
use fips203::ml_kem_1024;
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips204::ml_dsa_87;
use fips204::traits::{KeyGen as DsaKeyGen, SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use scrypt::{scrypt as scrypt_fn, Params as ScryptParams};
use sha3::{Digest, Sha3_512};
use x25519_dalek::{PublicKey as X25519Pk, StaticSecret as X25519Sk};
use zeroize::Zeroizing;

use crate::mem::{ct_eq, rand_array, LockedVec};

const MAGIC_PUB_V2: &[u8; 6] = b"SFPUB\x02";
const MAGIC_SEC_V2: &[u8; 6] = b"SFSEC\x02";

pub const KEY_ID_LEN: usize = 16;
pub const MLKEM_PK_LEN: usize = 1568;
pub const MLKEM_CT_LEN: usize = 1568;
pub const X25519_LEN: usize = 32;
pub const ED25519_LEN: usize = 32;
pub const MLDSA_PK_LEN: usize = 2592;
pub const MLDSA_SIG_LEN: usize = 4627;

pub const V2_PUB_BODY_LEN: usize = 6 + KEY_ID_LEN + MLKEM_PK_LEN + X25519_LEN + ED25519_LEN + MLDSA_PK_LEN; // 4246
pub const V2_PUB_TOTAL_LEN: usize = V2_PUB_BODY_LEN + 64; // 4310

pub const V2_SEC_AAD_LEN: usize = 6 + 1 + 4 + 4 + 4 + 1 + KEY_ID_LEN + 32 + MLKEM_PK_LEN + X25519_LEN + ED25519_LEN + MLDSA_PK_LEN; // 4292
pub const V2_SEC_PT_LEN: usize = 64 + 32 + 32 + 32; // 160
pub const V2_SEC_CT_LEN: usize = V2_SEC_PT_LEN + 16; // 176
pub const V2_SEC_TOTAL_LEN: usize = V2_SEC_AAD_LEN + 12 + V2_SEC_CT_LEN; // 4480

pub const KEM_BLOB_LEN: usize = KEY_ID_LEN + MLKEM_CT_LEN + X25519_LEN; // 1616
pub const SIG_BLOB_LEN: usize = KEY_ID_LEN + 64 + MLDSA_SIG_LEN; // 4707

const SEC_MIN_M_KIB: u32 = 64 * 1024;
const SEC_MIN_SCRYPT_LOG_N: u8 = 15;
const SEC_MIN_PBKDF2: u32 = 100_000;

fn fmt_fp(key_id: &[u8; 16]) -> String {
    let hx = hex::encode_upper(&key_id[0..8]);
    format!("{}-{}-{}-{}", &hx[0..4], &hx[4..8], &hx[8..12], &hx[12..16])
}

fn compute_key_id_v2(ml_pk: &[u8], x_pk: &[u8], ed_pk: &[u8], dsa_pk: &[u8]) -> [u8; 16] {
    let mut h = Sha3_512::new();
    h.update(b"SFv6-KeyID\x00");
    h.update(ml_pk);
    h.update(x_pk);
    h.update(ed_pk);
    h.update(dsa_pk);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

fn hkdf_sha3(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<LockedVec, String> {
    let hk = Hkdf::<Sha3_512>::new(Some(salt), ikm);
    let mut out = LockedVec::zeros(len);
    hk.expand(info, out.as_mut_slice())
        .map_err(|_| "HKDF-SHA3-512 派生失败".to_string())?;
    Ok(out)
}

pub struct PubKeyV2 {
    pub key_id: [u8; 16],
    pub mlkem_pk: [u8; MLKEM_PK_LEN],
    pub x25519_pk: [u8; X25519_LEN],
    pub ed25519_pk: [u8; ED25519_LEN],
    pub mldsa_pk: [u8; MLDSA_PK_LEN],
}

pub fn read_pubkey_v2(pub_path: &str) -> Result<PubKeyV2, String> {
    let f = File::open(pub_path).map_err(|e| format!("无法打开公钥文件：{e}"))?;
    let mut raw = Vec::new();
    f.take((V2_PUB_TOTAL_LEN + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("读取公钥失败：{e}"))?;
    if raw.len() != V2_PUB_TOTAL_LEN || &raw[0..6] != MAGIC_PUB_V2 {
        return Err("v6 要求使用有效的 v2 混合后量子公钥 (.sfpub v2)".to_string());
    }
    let body = &raw[..V2_PUB_BODY_LEN];
    let chk = &raw[V2_PUB_BODY_LEN..];
    let mut h = Sha3_512::new();
    h.update(b"SFv6-PubCheck\x00");
    h.update(body);
    let expect = h.finalize();
    if !ct_eq(&expect, chk) {
        return Err("公钥文件 SHA3-512 完整性校验失败（可能已被篡改）".to_string());
    }

    let mut key_id = [0u8; 16];
    key_id.copy_from_slice(&body[6..22]);
    let mut mlkem_pk = [0u8; MLKEM_PK_LEN];
    mlkem_pk.copy_from_slice(&body[22..22 + MLKEM_PK_LEN]);
    let o1 = 22 + MLKEM_PK_LEN;
    let mut x25519_pk = [0u8; X25519_LEN];
    x25519_pk.copy_from_slice(&body[o1..o1 + X25519_LEN]);
    let o2 = o1 + X25519_LEN;
    let mut ed25519_pk = [0u8; ED25519_LEN];
    ed25519_pk.copy_from_slice(&body[o2..o2 + ED25519_LEN]);
    let o3 = o2 + ED25519_LEN;
    let mut mldsa_pk = [0u8; MLDSA_PK_LEN];
    mldsa_pk.copy_from_slice(&body[o3..o3 + MLDSA_PK_LEN]);

    if !ct_eq(&compute_key_id_v2(&mlkem_pk, &x25519_pk, &ed25519_pk, &mldsa_pk), &key_id) {
        return Err("公钥指纹自检失败".to_string());
    }
    Ok(PubKeyV2 {
        key_id,
        mlkem_pk,
        x25519_pk,
        ed25519_pk,
        mldsa_pk,
    })
}

struct SecKeyHeaderV2 {
    key_id: [u8; 16],
    salt: [u8; 32],
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    mlkem_pk: [u8; MLKEM_PK_LEN],
    x25519_pk: [u8; X25519_LEN],
    aad: Vec<u8>,
    nonce: [u8; 12],
    ct: Vec<u8>,
}

fn read_seckey_header_v2(sec_path: &str) -> Result<SecKeyHeaderV2, String> {
    let f = File::open(sec_path).map_err(|e| format!("无法打开私钥文件：{e}"))?;
    let mut raw = Vec::new();
    f.take((V2_SEC_TOTAL_LEN + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| format!("读取私钥失败：{e}"))?;
    if raw.len() != V2_SEC_TOTAL_LEN || &raw[0..6] != MAGIC_SEC_V2 {
        return Err("v6 要求使用有效的 v2 混合后量子私钥 (.sfsec v2)".to_string());
    }
    let aad = raw[..V2_SEC_AAD_LEN].to_vec();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&raw[V2_SEC_AAD_LEN..V2_SEC_AAD_LEN + 12]);
    let ct = raw[V2_SEC_AAD_LEN + 12..].to_vec();

    let scrypt_log_n = aad[6];
    let t = u32::from_be_bytes([aad[7], aad[8], aad[9], aad[10]]);
    let m = u32::from_be_bytes([aad[11], aad[12], aad[13], aad[14]]);
    let pbkdf2_iters = u32::from_be_bytes([aad[15], aad[16], aad[17], aad[18]]);
    let p = aad[19] as u32;
    let mut key_id = [0u8; 16];
    key_id.copy_from_slice(&aad[20..36]);
    let mut salt = [0u8; 32];
    salt.copy_from_slice(&aad[36..68]);

    let mut mlkem_pk = [0u8; MLKEM_PK_LEN];
    mlkem_pk.copy_from_slice(&aad[68..68 + MLKEM_PK_LEN]);
    let o1 = 68 + MLKEM_PK_LEN;
    let mut x25519_pk = [0u8; X25519_LEN];
    x25519_pk.copy_from_slice(&aad[o1..o1 + X25519_LEN]);
    let o2 = o1 + X25519_LEN;
    let ed25519_pk = &aad[o2..o2 + ED25519_LEN];
    let o3 = o2 + ED25519_LEN;
    let mldsa_pk = &aad[o3..o3 + MLDSA_PK_LEN];

    if !ct_eq(&compute_key_id_v2(&mlkem_pk, &x25519_pk, ed25519_pk, mldsa_pk), &key_id) {
        return Err("v2 私钥公钥指纹校验失败".to_string());
    }
    Ok(SecKeyHeaderV2 {
        key_id,
        salt,
        t,
        m,
        p,
        scrypt_log_n,
        pbkdf2_iters,
        mlkem_pk,
        x25519_pk,
        aad,
        nonce,
        ct,
    })
}

fn derive_sec_key_v2(
    pw: &[u8],
    salt: &[u8; 32],
    aad: &[u8],
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
) -> Result<LockedVec, String> {
    let mut ha = Sha3_512::new();
    ha.update(b"SFv6-SecArgon2\x00");
    ha.update(salt);
    let a_salt: [u8; 64] = ha.finalize().into();

    let mut hs = Sha3_512::new();
    hs.update(b"SFv6-SecScrypt\x00");
    hs.update(salt);
    let s_salt: [u8; 64] = hs.finalize().into();

    let mut hp = Sha3_512::new();
    hp.update(b"SFv6-SecPBKDF2\x00");
    hp.update(salt);
    let p_salt: [u8; 64] = hp.finalize().into();

    let mut hpw = Sha3_512::new();
    hpw.update(b"SFv6-SecPW\x00");
    hpw.update(pw);
    let pw_commit = LockedVec::from_slice(&hpw.finalize());

    let mut a_out = LockedVec::zeros(64);
    let ap = ArgonParams::new(m, t, p, Some(64)).map_err(|e| format!("Argon2id 参数无效：{e}"))?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, ap)
        .hash_password_into(pw, &a_salt[..32], a_out.as_mut_slice())
        .map_err(|e| format!("私钥 Argon2id 派生失败：{e}"))?;

    let mut s_ikm = LockedVec::zeros(128);
    s_ikm[..64].copy_from_slice(&a_out);
    s_ikm[64..].copy_from_slice(&pw_commit);
    let s_in = hkdf_sha3(&s_ikm, &s_salt[..32], b"SFv6-SecScryptIn", 64)?;

    let mut s_out = LockedVec::zeros(64);
    let sp = ScryptParams::new(scrypt_log_n, 8, 1, 64).map_err(|e| format!("scrypt 参数无效：{e}"))?;
    scrypt_fn(&s_in, &s_salt[..32], &sp, s_out.as_mut_slice())
        .map_err(|e| format!("私钥 scrypt 派生失败：{e}"))?;

    let mut p_ikm = LockedVec::zeros(192);
    p_ikm[..64].copy_from_slice(&a_out);
    p_ikm[64..128].copy_from_slice(&s_out);
    p_ikm[128..].copy_from_slice(&pw_commit);
    let p_in = hkdf_sha3(&p_ikm, &p_salt[..32], b"SFv6-SecPBKDF2In", 64)?;

    let mut p_out = LockedVec::zeros(64);
    pbkdf2_hmac::<Sha3_512>(&p_in, &p_salt[..32], pbkdf2_iters, p_out.as_mut_slice());

    let mut comb = LockedVec::zeros(256);
    comb[0..64].copy_from_slice(&a_out);
    comb[64..128].copy_from_slice(&s_out);
    comb[128..192].copy_from_slice(&p_out);
    comb[192..256].copy_from_slice(&pw_commit);

    let aad_h: [u8; 64] = Sha3_512::digest(aad).into();
    let mut info = Vec::with_capacity(13 + 64);
    info.extend_from_slice(b"SFv6-SecWrap\x00");
    info.extend_from_slice(&aad_h);
    hkdf_sha3(&comb, salt, &info, 32)
}

fn unlock_seckey_v2(
    sec_path: &str,
    sec_pw: &[u8],
    allow_weak_test_kdf: bool,
) -> Result<(SecKeyHeaderV2, LockedVec), String> {
    if sec_pw.is_empty() {
        return Err("请输入私钥保护密码".to_string());
    }
    let hdr = read_seckey_header_v2(sec_path)?;
    if !allow_weak_test_kdf
        && (hdr.m < SEC_MIN_M_KIB || hdr.scrypt_log_n < SEC_MIN_SCRYPT_LOG_N || hdr.pbkdf2_iters < SEC_MIN_PBKDF2)
    {
        return Err("私钥文件 KDF 参数低于安全下限，拒绝解封".to_string());
    }
    if !(1..=64).contains(&hdr.t)
        || !(8192..=4 * 1024 * 1024).contains(&hdr.m)
        || !(1..=64).contains(&hdr.p)
        || !(10..=20).contains(&hdr.scrypt_log_n)
        || !(100..=10_000_000).contains(&hdr.pbkdf2_iters)
    {
        return Err("私钥文件 KDF 参数越界".to_string());
    }
    let wrap_k = derive_sec_key_v2(
        sec_pw,
        &hdr.salt,
        &hdr.aad,
        hdr.t,
        hdr.m,
        hdr.p,
        hdr.scrypt_log_n,
        hdr.pbkdf2_iters,
    )?;
    let cipher = Aes256GcmSiv::new_from_slice(&wrap_k).map_err(|_| "AES-GCM-SIV 初始化失败".to_string())?;
    let pt_vec = cipher
        .decrypt(
            SivNonce::from_slice(&hdr.nonce),
            Payload {
                msg: &hdr.ct,
                aad: &hdr.aad,
            },
        )
        .map_err(|_| "私钥保护密码错误，或私钥文件已被篡改".to_string())?;
    if pt_vec.len() != V2_SEC_PT_LEN {
        return Err("私钥明文长度异常".to_string());
    }
    Ok((hdr, LockedVec::from_vec_zeroing(pt_vec)))
}

fn kem_combiner_v2(
    ss_pq: &[u8; 32],
    ss_cl: &[u8; 32],
    ct_pq: &[u8],
    eph_pk: &[u8],
    mlkem_pk: &[u8],
    x25519_pk: &[u8],
    key_id: &[u8],
) -> Result<LockedVec, String> {
    if ct_eq(ss_cl, &[0u8; 32]) {
        return Err("混合 KEM 共享秘密异常（检测到非法全零点）".to_string());
    }
    let mut tr = Sha3_512::new();
    tr.update(b"SFv6-KEM-Transcript\x00");
    for item in [ct_pq, eph_pk, mlkem_pk, x25519_pk, key_id] {
        tr.update((item.len() as u32).to_be_bytes());
        tr.update(item);
    }
    let salt: [u8; 64] = tr.finalize().into();
    let mut ikm = LockedVec::zeros(64);
    ikm[..32].copy_from_slice(ss_pq);
    ikm[32..].copy_from_slice(ss_cl);
    hkdf_sha3(&ikm, &salt, b"SFv6-HybridKEM-MLKEM1024-X25519", 64)
}

pub fn hybrid_encapsulate_v6(pub_path: &str) -> Result<(LockedVec, Vec<u8>), String> {
    let pk = read_pubkey_v2(pub_path)?;
    let ek = ml_kem_1024::EncapsKey::try_from_bytes(pk.mlkem_pk)
        .map_err(|e| format!("ML-KEM-1024 公钥解析失败：{e}"))?;
    let (ssk, ct_pq_obj) = ek
        .try_encaps()
        .map_err(|e| format!("ML-KEM-1024 封装失败：{e}"))?;
    let ss_pq = Zeroizing::new(ssk.into_bytes());
    let ct_pq = ct_pq_obj.into_bytes();

    let eph_sk_bytes = Zeroizing::new(rand_array::<32>()?);
    let eph_sk = X25519Sk::from(*eph_sk_bytes);
    let eph_pk = X25519Pk::from(&eph_sk).to_bytes();
    let ss_cl_obj = eph_sk.diffie_hellman(&X25519Pk::from(pk.x25519_pk));
    let ss_cl = Zeroizing::new(ss_cl_obj.to_bytes());

    let shared = kem_combiner_v2(
        &ss_pq,
        &ss_cl,
        &ct_pq,
        &eph_pk,
        &pk.mlkem_pk,
        &pk.x25519_pk,
        &pk.key_id,
    )?;

    let mut blob = Vec::with_capacity(KEM_BLOB_LEN);
    blob.extend_from_slice(&pk.key_id);
    blob.extend_from_slice(&ct_pq);
    blob.extend_from_slice(&eph_pk);
    Ok((shared, blob))
}

pub fn hybrid_decapsulate_v6(
    sec_path: &str,
    sec_pw: &[u8],
    kem_blob: &[u8],
    allow_weak_test_kdf: bool,
) -> Result<LockedVec, String> {
    if kem_blob.len() != KEM_BLOB_LEN {
        return Err("混合密钥封装数据长度异常".to_string());
    }
    let target_kid = &kem_blob[0..KEY_ID_LEN];
    let ct_pq_slice = &kem_blob[KEY_ID_LEN..KEY_ID_LEN + MLKEM_CT_LEN];
    let eph_pk_slice = &kem_blob[KEY_ID_LEN + MLKEM_CT_LEN..];

    let pre = read_seckey_header_v2(sec_path)?;
    if !ct_eq(&pre.key_id, target_kid) {
        return Err("后量子私钥与加密文件不匹配（密钥指纹不一致）".to_string());
    }

    let (hdr, pt) = unlock_seckey_v2(sec_path, sec_pw, allow_weak_test_kdf)?;
    let mut d_seed = Zeroizing::new([0u8; 32]);
    let mut z_seed = Zeroizing::new([0u8; 32]);
    d_seed.copy_from_slice(&pt[0..32]);
    z_seed.copy_from_slice(&pt[32..64]);
    let (_ek_chk, dk) = ml_kem_1024::KG::keygen_from_seed(*d_seed, *z_seed);

    let mut ct_arr = [0u8; MLKEM_CT_LEN];
    ct_arr.copy_from_slice(ct_pq_slice);
    let ct_obj = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
        .map_err(|e| format!("ML-KEM-1024 密文格式无效：{e}"))?;
    let ss_pq = Zeroizing::new(
        dk.try_decaps(&ct_obj)
            .map_err(|e| format!("ML-KEM-1024 解封装失败：{e}"))?
            .into_bytes(),
    );

    let mut x_sk_arr = Zeroizing::new([0u8; 32]);
    x_sk_arr.copy_from_slice(&pt[64..96]);
    let x_sk = X25519Sk::from(*x_sk_arr);
    let mut eph_arr = [0u8; 32];
    eph_arr.copy_from_slice(eph_pk_slice);
    let ss_cl = Zeroizing::new(x_sk.diffie_hellman(&X25519Pk::from(eph_arr)).to_bytes());

    kem_combiner_v2(
        &ss_pq,
        &ss_cl,
        ct_pq_slice,
        eph_pk_slice,
        &hdr.mlkem_pk,
        &hdr.x25519_pk,
        &hdr.key_id,
    )
}

pub fn sign_digest_v2(
    sec_path: &str,
    sec_pw: &[u8],
    digest64: &[u8; 64],
    allow_weak_test_kdf: bool,
) -> Result<Vec<u8>, String> {
    let (hdr, pt) = unlock_seckey_v2(sec_path, sec_pw, allow_weak_test_kdf)?;
    let mut msg = Vec::with_capacity(15 + 16 + 64);
    msg.extend_from_slice(b"SFv6-HybridSig\x00");
    msg.extend_from_slice(&hdr.key_id);
    msg.extend_from_slice(digest64);

    let mut ed_bytes = Zeroizing::new([0u8; 32]);
    ed_bytes.copy_from_slice(&pt[96..128]);
    let ed_sk = EdSk::from_bytes(&ed_bytes);
    let sig_ed = ed_sk.sign(&msg).to_bytes();

    let mut dsa_seed = Zeroizing::new([0u8; 32]);
    dsa_seed.copy_from_slice(&pt[128..160]);
    let (_dsa_pk, dsa_sk) = ml_dsa_87::KG::keygen_from_seed(&dsa_seed);
    let sig_dsa = dsa_sk
        .try_sign(&msg, &[])
        .map_err(|e| format!("ML-DSA-87 签名失败：{e}"))?;

    let mut out = Vec::with_capacity(SIG_BLOB_LEN);
    out.extend_from_slice(&hdr.key_id);
    out.extend_from_slice(&sig_ed);
    out.extend_from_slice(&sig_dsa);
    Ok(out)
}

pub fn verify_digest_v2(pub_path: &str, sig_blob: &[u8], digest64: &[u8; 64]) -> Result<String, String> {
    if sig_blob.len() != SIG_BLOB_LEN {
        return Err("混合数字签名格式或长度无效".to_string());
    }
    let pk = read_pubkey_v2(pub_path)?;
    if !ct_eq(&sig_blob[..KEY_ID_LEN], &pk.key_id) {
        return Err("签名公钥指纹与文件内发送方签名不匹配".to_string());
    }

    let mut msg = Vec::with_capacity(15 + 16 + 64);
    msg.extend_from_slice(b"SFv6-HybridSig\x00");
    msg.extend_from_slice(&pk.key_id);
    msg.extend_from_slice(digest64);

    let mut ed_sig_arr = [0u8; 64];
    ed_sig_arr.copy_from_slice(&sig_blob[KEY_ID_LEN..KEY_ID_LEN + 64]);
    let ed_vk = EdPk::from_bytes(&pk.ed25519_pk)
        .map_err(|_| "Ed25519 公钥无效".to_string())?;
    ed_vk
        .verify(&msg, &EdSig::from_bytes(&ed_sig_arr))
        .map_err(|_| "混合抗量子双签名（Ed25519 + ML-DSA-87）校验失败：身份伪造或文件被篡改".to_string())?;

    let mut dsa_sig_arr = [0u8; MLDSA_SIG_LEN];
    dsa_sig_arr.copy_from_slice(&sig_blob[KEY_ID_LEN + 64..]);
    let dsa_pk = ml_dsa_87::PublicKey::try_from_bytes(pk.mldsa_pk)
        .map_err(|_| "ML-DSA-87 公钥无效".to_string())?;
    if !dsa_pk.verify(&msg, &dsa_sig_arr, &[]) {
        return Err("混合抗量子双签名（Ed25519 + ML-DSA-87）校验失败：身份伪造或文件被篡改".to_string());
    }
    Ok(fmt_fp(&pk.key_id))
}

pub fn pqc_kat() -> Result<(), String> {
    let msg = b"SFv6-Fixed-KAT-Vector-0123456789";
    let (ek, dk) = ml_kem_1024::KG::try_keygen().map_err(|e| format!("ML-KEM KAT: {e}"))?;
    let (ss1, ct) = ek.try_encaps().map_err(|e| format!("ML-KEM encaps KAT: {e}"))?;
    let ss2 = dk.try_decaps(&ct).map_err(|e| format!("ML-KEM decaps KAT: {e}"))?;
    if !ct_eq(&ss1.into_bytes(), &ss2.into_bytes()) {
        return Err("ML-KEM-1024 自检失败".to_string());
    }
    let (pk, sk) = ml_dsa_87::KG::try_keygen().map_err(|e| format!("ML-DSA KAT: {e}"))?;
    let sig = sk.try_sign(msg, &[]).map_err(|e| format!("ML-DSA sign KAT: {e}"))?;
    if !pk.verify(msg, &sig, &[]) {
        return Err("ML-DSA-87 自检失败".to_string());
    }
    let s1 = X25519Sk::from(rand_array::<32>()?);
    let s2 = X25519Sk::from(rand_array::<32>()?);
    let p1 = X25519Pk::from(&s1);
    let p2 = X25519Pk::from(&s2);
    if !ct_eq(&s1.diffie_hellman(&p2).to_bytes(), &s2.diffie_hellman(&p1).to_bytes()) {
        return Err("X25519 自检失败".to_string());
    }
    let ed_sk = EdSk::from_bytes(&rand_array::<32>()?);
    let ed_sig = ed_sk.sign(msg);
    ed_sk
        .verifying_key()
        .verify(msg, &ed_sig)
        .map_err(|_| "Ed25519 自检失败".to_string())?;
    Ok(())
}
