//! SPEC.md §2 规范五因素帧、三重异构 KDF 链与集中锁页密钥管理器 (KeysV6)。

use std::fs::File;
use std::io::Read;

use argon2::{Algorithm, Argon2, Params as ArgonParams, Version};
use hkdf::Hkdf;
use pbkdf2::pbkdf2_hmac;
use scrypt::{scrypt as scrypt_fn, Params as ScryptParams};
use sha3::{Digest, Sha3_512};

use crate::ciphers::alg_key_len;
use crate::mem::LockedVec;

pub fn hkdf_sha3_512(ikm: &[u8], salt: &[u8], info: &[u8], len: usize) -> Result<LockedVec, String> {
    let hk = Hkdf::<Sha3_512>::new(Some(salt), ikm);
    let mut out = LockedVec::zeros(len);
    hk.expand(info, out.as_mut_slice())
        .map_err(|_| "HKDF-SHA3-512 派生失败".to_string())?;
    Ok(out)
}

pub fn hash_keyfile(path: &str) -> Result<LockedVec, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("无法访问密钥文件：{e}"))?;
    if meta.len() == 0 {
        return Err("密钥文件不能为空".to_string());
    }
    let mut f = File::open(path).map_err(|e| format!("无法打开密钥文件：{e}"))?;
    let mut h = Sha3_512::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| format!("读取密钥文件失败：{e}"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(LockedVec::from_slice(&h.finalize()))
}

fn build_factors_frame(
    password: &[u8],
    kf: Option<&[u8]>,
    sh: Option<&[u8]>,
    dp: Option<&[u8]>,
    pq: Option<&[u8]>,
) -> (LockedVec, LockedVec) {
    let mut total = 13 + 4 + password.len();
    for opt in [kf, sh, dp, pq] {
        total += 1 + 4 + opt.map_or(0, |s| s.len());
    }
    let mut frame = LockedVec::zeros(total);
    let mut pos = 0;
    let dst = frame.as_mut_slice();

    dst[pos..pos + 13].copy_from_slice(b"SFv6-Factors\x00");
    pos += 13;
    dst[pos..pos + 4].copy_from_slice(&(password.len() as u32).to_be_bytes());
    pos += 4;
    dst[pos..pos + password.len()].copy_from_slice(password);
    pos += password.len();

    for opt in [kf, sh, dp, pq] {
        match opt {
            Some(s) => {
                dst[pos] = 1;
                pos += 1;
                dst[pos..pos + 4].copy_from_slice(&(s.len() as u32).to_be_bytes());
                pos += 4;
                dst[pos..pos + s.len()].copy_from_slice(s);
                pos += s.len();
            }
            None => {
                dst[pos] = 0;
                pos += 1;
                dst[pos..pos + 4].copy_from_slice(&0u32.to_be_bytes());
                pos += 4;
            }
        }
    }
    let commit = LockedVec::from_slice(&Sha3_512::digest(&frame));
    (frame, commit)
}

pub fn derive_triple_kdf_v6(
    password: &[u8],
    kf: Option<&[u8]>,
    sh: Option<&[u8]>,
    dp: Option<&[u8]>,
    pq: Option<&[u8]>,
    salt: &[u8; 32],
    context_aad: &[u8],
    layers: u8,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
) -> Result<Vec<LockedVec>, String> {
    let (frame, f_commit) = build_factors_frame(password, kf, sh, dp, pq);
    let mut masters: Vec<LockedVec> = Vec::with_capacity(layers as usize + 1);
    let ap = ArgonParams::new(m, t, p, Some(64)).map_err(|e| format!("Argon2id 参数无效：{e}"))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, ap);

    for i in 1..=(layers as u32) {
        let mut hs = Sha3_512::new();
        hs.update(b"SFv6-Argon2Salt\x00");
        hs.update(salt);
        hs.update(i.to_be_bytes());
        let salt_i: [u8; 64] = hs.finalize().into();

        let prev_slice: &[u8] = masters.last().map_or(&[], |v| v.as_slice());
        let mut a2_in = LockedVec::zeros(8 + 8 + prev_slice.len() + frame.len());
        {
            let d = a2_in.as_mut_slice();
            d[0..8].copy_from_slice(b"SFv6-A2\x00");
            d[8..12].copy_from_slice(&i.to_be_bytes());
            d[12..16].copy_from_slice(&(prev_slice.len() as u32).to_be_bytes());
            if !prev_slice.is_empty() {
                d[16..16 + prev_slice.len()].copy_from_slice(prev_slice);
            }
            d[16 + prev_slice.len()..].copy_from_slice(&frame);
        }
        let mut mi = LockedVec::zeros(64);
        a2.hash_password_into(&a2_in, &salt_i[..32], mi.as_mut_slice())
            .map_err(|e| format!("Argon2id 第 {i} 层派生失败：{e}"))?;
        masters.push(mi);
    }

    let last_m = masters.last().ok_or_else(|| "层数无效".to_string())?.as_slice();

    // [2/3] scrypt
    let mut hs_s = Sha3_512::new();
    hs_s.update(b"SFv6-ScryptSalt\x00");
    hs_s.update(salt);
    let s_salt: [u8; 64] = hs_s.finalize().into();

    let mut s_ikm = LockedVec::zeros(128);
    s_ikm[..64].copy_from_slice(last_m);
    s_ikm[64..].copy_from_slice(&f_commit);
    let s_in = hkdf_sha3_512(&s_ikm, &s_salt[..32], b"SFv6-ScryptIn", 64)?;

    let mut s_out = LockedVec::zeros(64);
    let sp = ScryptParams::new(scrypt_log_n, 8, 1, 64).map_err(|e| format!("scrypt 参数无效：{e}"))?;
    scrypt_fn(&s_in, &s_salt[..32], &sp, s_out.as_mut_slice())
        .map_err(|e| format!("scrypt 派生失败：{e}"))?;

    // [3/3] PBKDF2-HMAC-SHA3-512
    let mut hs_p = Sha3_512::new();
    hs_p.update(b"SFv6-PBKDF2Salt\x00");
    hs_p.update(salt);
    let p_salt: [u8; 64] = hs_p.finalize().into();

    let mut p_ikm = LockedVec::zeros(192);
    p_ikm[..64].copy_from_slice(last_m);
    p_ikm[64..128].copy_from_slice(&s_out);
    p_ikm[128..].copy_from_slice(&f_commit);
    let p_in = hkdf_sha3_512(&p_ikm, &p_salt[..32], b"SFv6-PBKDF2In", 64)?;

    let mut p_out = LockedVec::zeros(64);
    pbkdf2_hmac::<Sha3_512>(&p_in, &p_salt[..32], pbkdf2_iters, p_out.as_mut_slice());

    let mut comb = LockedVec::zeros(256);
    comb[0..64].copy_from_slice(last_m);
    comb[64..128].copy_from_slice(&s_out);
    comb[128..192].copy_from_slice(&p_out);
    comb[192..256].copy_from_slice(&f_commit);

    let mut info = Vec::with_capacity(16 + context_aad.len());
    info.extend_from_slice(b"SFv6-MasterRoot\x00");
    info.extend_from_slice(context_aad);
    let root = hkdf_sha3_512(&comb, salt, &info, 64)?;
    masters.push(root);
    Ok(masters)
}

pub struct SubKeySpec {
    pub alg_id: u8,
    pub ek: LockedVec,
    pub mk: LockedVec,
    pub nk: LockedVec,
}

pub struct BoundPlan {
    pub h_hdr: [u8; 64],
    pub mac: LockedVec,
    pub trailer: LockedVec,
    pub k_in: LockedVec,
    pub nk_in: LockedVec,
    pub k_out: LockedVec,
    pub nk_out: LockedVec,
    pub layers: Vec<(u32, Vec<SubKeySpec>)>,
}

pub struct KeysV6 {
    pub salt: [u8; 32],
    pub root: LockedVec,
    pub layer_masters: Vec<LockedVec>,
    pub cfg: LockedVec,
}

impl KeysV6 {
    pub fn new(mut masters: Vec<LockedVec>, salt: [u8; 32], context_aad: &[u8]) -> Result<Self, String> {
        let root = masters.pop().ok_or_else(|| "主密钥列表为空".to_string())?;
        let cfg = hkdf_sha3_512(&root, context_aad, b"SFv6-CfgKey", 32)?;
        Ok(Self {
            salt,
            root,
            layer_masters: masters,
            cfg,
        })
    }

    pub fn bind_header(&self, full_header: &[u8], algs: &[u8]) -> Result<BoundPlan, String> {
        let h_hdr: [u8; 64] = Sha3_512::digest(full_header).into();
        let mac = hkdf_sha3_512(&self.root, &h_hdr, b"SFv6-ChunkMac", 64)?;
        let trailer = hkdf_sha3_512(&self.root, &h_hdr, b"SFv6-Trailer", 64)?;
        let in_mat = hkdf_sha3_512(&self.root, &h_hdr, b"SFv6-InnerSeal", 64)?;
        let out_mat = hkdf_sha3_512(&self.root, &h_hdr, b"SFv6-OuterSeal", 64)?;
        let k_in = LockedVec::from_slice(&in_mat[..32]);
        let nk_in = LockedVec::from_slice(&in_mat[32..]);
        let k_out = LockedVec::from_slice(&out_mat[..32]);
        let nk_out = LockedVec::from_slice(&out_mat[32..]);

        let mut layers = Vec::with_capacity(self.layer_masters.len());
        let mut comb = LockedVec::zeros(128);
        for (idx0, mi) in self.layer_masters.iter().enumerate() {
            let i = (idx0 + 1) as u32;
            comb[..64].copy_from_slice(&self.root);
            comb[64..].copy_from_slice(mi);

            let mut lm_info = [0u8; 20];
            lm_info[..16].copy_from_slice(b"SFv6-LayerMaster");
            lm_info[16..20].copy_from_slice(&i.to_be_bytes());
            let li = hkdf_sha3_512(&comb, &self.salt, &lm_info, 64)?;

            let mut p_info = [0u8; 13];
            p_info[..9].copy_from_slice(b"SFv6-Perm");
            p_info[9..13].copy_from_slice(&i.to_be_bytes());
            let perm_seed = hkdf_sha3_512(&li, &h_hdr, &p_info, 64)?;

            let mut order: Vec<u8> = algs.to_vec();
            order.sort_unstable();
            if order.len() > 1 {
                for j in (1..order.len()).rev() {
                    let mut hp = Sha3_512::new();
                    hp.update(&perm_seed);
                    hp.update((j as u32).to_be_bytes());
                    let d = hp.finalize();
                    let r = (u32::from_be_bytes([d[0], d[1], d[2], d[3]]) as usize) % (j + 1);
                    order.swap(j, r);
                }
            }

            let mut layer_plan = Vec::with_capacity(order.len());
            for a in order {
                let kl = alg_key_len(a)?;
                let mut s_info = [0u8; 13];
                s_info[..8].copy_from_slice(b"SFv6-Sub");
                s_info[8..12].copy_from_slice(&i.to_be_bytes());
                s_info[12] = a;
                let mat = hkdf_sha3_512(&li, &h_hdr, &s_info, kl + 64 + 32)?;
                let ek = LockedVec::from_slice(&mat[..kl]);
                let mk = LockedVec::from_slice(&mat[kl..kl + 64]);
                let nk = LockedVec::from_slice(&mat[kl + 64..]);
                layer_plan.push(SubKeySpec { alg_id: a, ek, mk, nk });
            }
            layers.push((i, layer_plan));
        }

        Ok(BoundPlan {
            h_hdr,
            mac,
            trailer,
            k_in,
            nk_in,
            k_out,
            nk_out,
            layers,
        })
    }

    pub fn chunk_nonce(
        &self,
        nk: &[u8],
        layer_idx: u32,
        alg_id: u8,
        chunk_idx: u32,
        is_last: bool,
        nlen: usize,
    ) -> Result<Vec<u8>, String> {
        let mut info = [0u8; 20];
        info[..10].copy_from_slice(b"SFv6-Nonce");
        info[10..14].copy_from_slice(&layer_idx.to_be_bytes());
        info[14] = alg_id;
        info[15..19].copy_from_slice(&chunk_idx.to_be_bytes());
        info[19] = u8::from(is_last);
        let hk = Hkdf::<Sha3_512>::new(Some(&self.salt), nk);
        let mut out = vec![0u8; nlen];
        hk.expand(&info, &mut out)
            .map_err(|_| "块 Nonce 派生失败".to_string())?;
        Ok(out)
    }
}
