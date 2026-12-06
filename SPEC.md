# SecureFile v6 (`SFENC v6`) 字节级密码学协议规范

本规范精确定义 **SecureFile v6** 标准加密容器、零魔数隐身/双密码抗胁迫容器、Shamir v2 门限分片与混合后量子密钥文件的二进制布局与密码学派生方程。**Plan A (`v6.0.a` C11 + OpenSSL/Rust `cryptography`)** 与 **Plan B (`v6.0.b` 纯 Rust PyO3)** 严格遵循同一份规范，密文与密钥文件 100% 字节级互通。

所有多字节整数均采用 **大端序（Big-Endian）**。

---

## 1. 通用密码原语与域分离

| 角色 | 算法 |
| :--- | :--- |
| 通用哈希 / 转录摘要 | `SHA3-512`（64 字节）、`SHA3-256`（32 字节） |
| 密钥扩展 | `HKDF-SHA3-512`（RFC 5869，`salt` 显式非空，带独立域分离 `info`） |
| 消息认证码 | `HMAC-SHA3-512`（逐层 EtM 截取前 32 字节；块 MAC 与全局尾标保留完整 64 字节） |
| 三重内存硬化 KDF | 链式 `Argon2id` ($L$ 层) → `scrypt` → `PBKDF2-HMAC-SHA3-512` |
| 六种对称算法族 | `1`: AES-256-GCM、`2`: XChaCha20-Poly1305 (`HChaCha20` + `ChaCha20-Poly1305`)、`3`: Salsa20/20 + EtM、`4`: Camellia-256-CBC (PKCS#7) + EtM、`5`: SM4-CTR + EtM、`6`: AES-256-GCM-SIV |
| 混合抗量子 KEM | NIST FIPS 203 `ML-KEM-1024` + RFC 7748 `X25519`（Transcript-Bound `HKDF-SHA3-512` 组合器） |
| 混合抗量子双签名 | RFC 8032 `Ed25519` + NIST FIPS 204 `ML-DSA-87`（双签必须同时通过） |

### 1.1 标准 `XChaCha20-Poly1305` 定义（无 PyCryptodome 依赖）
给定 32 字节密钥 $K$、24 字节 Nonce $N_{24}$、明文 $P$、附加认证数据 $A$：
1. $K_{\text{sub}} = \text{HChaCha20}(K, N_{24}[0..16])$（32 字节）；
2. $N_{12} = \texttt{0x00000000} \parallel N_{24}[16..24]$（12 字节）；
3. 输出 $\text{ChaCha20-Poly1305}(K_{\text{sub}}, N_{12}, P, A)$（返回 `ct || tag(16B)`）。

---

## 2. 多因素密钥融合与三重异构 KDF 链

支持 **五因素同时叠加**：主口令 `pw`、密钥文件摘要 `kf`（64B `SHA3-512`）、Shamir 恢复秘密 `sh`（64B）、本机 Windows DPAPI 密钥 `dp`（32B）、混合后量子共享秘密 `pq`（64B）。

### 2.1 规范长度前缀因素帧
```
factors_frame =
    b"SFv6-Factors\x00"
 || u32(len(pw)) || pw
 || u8(has_kf)   || u32(len(kf)) || kf
 || u8(has_sh)   || u32(len(sh)) || sh
 || u8(has_dp)   || u32(len(dp)) || dp
 || u8(has_pq)   || u32(len(pq)) || pq

factors_commit = SHA3-512(factors_frame)   // 64B，绑定全部五因素的域分离摘要
```

### 2.2 三重异构 KDF 派生流程（根盐 `salt` 为 32 字节 CSPRNG）
1. **阶段 1 — 链式 `Argon2id`（$i = 1 \dots L$）**：
   - `salt_i = SHA3-512(b"SFv6-Argon2Salt\x00" || salt || u32(i))[0..32]`
   - `input_i = b"SFv6-A2\x00" || u32(i) || u32(len(prev)) || prev || factors_frame`（$i=1$ 时 `prev` 为空）
   - `M_i = Argon2id(secret=input_i, salt=salt_i, t, m_kib, p, hash_len=64)`
   - 令 `prev = M_i`。
2. **阶段 2 — `scrypt`（独立盐）**：
   - `s_salt = SHA3-512(b"SFv6-ScryptSalt\x00" || salt)[0..32]`
   - `s_in = HKDF-SHA3-512(ikm = M_L || factors_commit, salt = s_salt, info = b"SFv6-ScryptIn", len = 64)`
   - `S_out = scrypt(password = s_in, salt = s_salt, N = 2^scrypt_log_n, r = 8, p = 1, dkLen = 64)`
3. **阶段 3 — `PBKDF2-HMAC-SHA3-512`（独立盐）**：
   - `p_salt = SHA3-512(b"SFv6-PBKDF2Salt\x00" || salt)[0..32]`
   - `p_in = HKDF-SHA3-512(ikm = M_L || S_out || factors_commit, salt = p_salt, info = b"SFv6-PBKDF2In", len = 64)`
   - `P_out = PBKDF2-HMAC-SHA3-512(password = p_in, salt = p_salt, iterations = pbkdf2_iters, dkLen = 64)`
4. **根主密钥融合**：
   - `M_root = HKDF-SHA3-512(ikm = M_L || S_out || P_out || factors_commit, salt = salt, info = b"SFv6-MasterRoot\x00" || context_aad, len = 64)`
   - **生产硬下限**：加密与解密（除内部测试钩子外）强制要求 `m_kib >= 65536`（64 MiB）、`scrypt_log_n >= 15`（32 MiB）、`pbkdf2_iters >= 100000`。

### 2.3 全局与逐层密钥体系（`H_hdr = SHA3-512(full_header)`）
- 配置密钥：`k_cfg = HKDF-SHA3-512(M_root, context_aad, b"SFv6-CfgKey", 32)`
- 外层块 MAC 密钥：`k_mac = HKDF-SHA3-512(M_root, H_hdr, b"SFv6-ChunkMac", 64)`
- 全局尾标密钥：`k_trailer = HKDF-SHA3-512(M_root, H_hdr, b"SFv6-Trailer", 64)`
- 内封 `AES-256-GCM-SIV` 密钥与 Nonce 根：`k_in(32), nk_in(32) = HKDF-SHA3-512(M_root, H_hdr, b"SFv6-InnerSeal", 64)`
- 外封 `XChaCha20-Poly1305` 密钥与 Nonce 根：`k_out(32), nk_out(32) = HKDF-SHA3-512(M_root, H_hdr, b"SFv6-OuterSeal", 64)`
- 对每一动态层 $i \in [1, L]$：
  - `L_i = HKDF-SHA3-512(M_root || M_i, salt, b"SFv6-LayerMaster" || u32(i), 64)`
  - 确定性 Fisher-Yates 算法置换：`perm_seed = HKDF-SHA3-512(L_i, H_hdr, b"SFv6-Perm" || u32(i), 64)`；对已排序算法列表 `algs`（长度 $m$），从 $j = m - 1$ 降至 $1$，计算 `r = u32(SHA3-512(perm_seed || u32(j))[0..4]) % (j + 1)` 并交换 `algs[j]` 与 `algs[r]`。
  - 每个 `(i, a)` 派生：`enc_key(kl)`、`mac_key(64B，非AEAD专用)`、`nonce_key(32B)` = `HKDF-SHA3-512(L_i, H_hdr, b"SFv6-Sub" || u32(i) || u8(a), kl + 64 + 32)`。
  - 每个块 `c` 的独立 Nonce/IV：`HKDF-SHA3-512(nonce_key, salt, b"SFv6-Nonce" || u32(i) || u8(a) || u32(c) || u8(is_last), nonce_len)`。
  - 层 AAD：`layer_aad = H_hdr(64) || u32(i) || u8(a) || u32(c) || u8(is_last)`（74 字节）。

---

## 3. 单块零弱层全认证级联变换

给定第 `c` 块明文 `P`（最后一块末尾已附加 `pad_len` 字节 CSPRNG 填充）：
1. **内封（Layer `0`, alg `6`）**：`X = AES-256-GCM-SIV(k_in, N12_in, P, layer_aad(0, 6))`
2. **动态中间 $L$ 层（$i = 1 \dots L$，按该层置换顺序执行）**：
   - `1` (`AES-256-GCM`): `X = AESGCM(enc_k).encrypt(N12, X, layer_aad)`
   - `2` (`XChaCha20-Poly1305`): `X = XChaCha20Poly1305(enc_k, N24, X, layer_aad)`
   - `3` (`Salsa20/20 + EtM`): `ct = Salsa20(enc_k, N8, X)`; `tag32 = HMAC-SHA3-512(mac_k, layer_aad || N8 || ct)[0..32]`; `X = ct || tag32`
   - `4` (`Camellia-256-CBC + PKCS7 + EtM`): `ct = CamelliaCBC(enc_k, IV16, PKCS7(X))`; `tag32 = HMAC-SHA3-512(mac_k, layer_aad || IV16 || ct)[0..32]`; `X = ct || tag32`
   - `5` (`SM4-CTR + EtM`): `iv16 = N12 || 0x00000000`; `ct = SM4_CTR(enc_k, iv16, X)`; `tag32 = HMAC-SHA3-512(mac_k, layer_aad || iv16 || ct)[0..32]`; `X = ct || tag32`
   - `6` (`AES-256-GCM-SIV`): `X = AESGCMSIV(enc_k).encrypt(N12, X, layer_aad)`
3. **外封（Layer `L+1`, alg `2`）**：`X = XChaCha20Poly1305(k_out, N24_out, X, layer_aad(L+1, 2))`
4. **块落盘记录**：
   - `chunk_mac = HMAC-SHA3-512(k_mac, H_hdr || u32(c) || u8(is_last) || u32(len(X)) || X)`（64 字节）
   - 写入 `u32(len(X)) || X || chunk_mac(64)`。

---

## 4. 标准 v6 文件二进制结构（`.sfenc`）

```
[Public Header: 57B]  PUB_FMT = ">6sBBBBIIIBH32s"
    magic(6)="SFENC\x00" | ver(1)=6 | flags(1) | layers(1) | scrypt_log_n(1) |
    t(4) | m_kib(4) | pbkdf2_iters(4) | p(1) | dpapi_len(2) | salt(32)
[Optional DPAPI Blob: dpapi_len bytes]    (if flags & 0x02)
[Optional Hybrid KEM Blob: 1616 bytes]    (if flags & 0x04: key_id(16) || ct_mlkem1024(1568) || eph_pk_x25519(32))
  --- 以上称为 aad_pub ---
[cfg_nonce: 12B]
[cfg_ct: 336B] = AES-256-GCM-SIV(k_cfg, cfg_nonce, cfg_pt(320B), aad_pub)
  cfg_pt(320B) = n_alg(1) | alg_ids(8, zero-padded) | chunk_size(4) | pad_len(4) | name_len(2) | orig_name_utf8(<=240) | csprng_fill
  --- 以上完整称为 full_header ---
[Chunk Record 0 .. Chunk Record K-1]
[Terminator: u32(0)]
[Global Stream Trailer: 64B] = HMAC-SHA3-512(k_trailer, H_hdr || u64(K) || u64(total_cipher_bytes) || SHA3-512(chunk_mac_0 || ... || chunk_mac_{K-1}))
[Optional Hybrid Dual Signature: 4707B] (if flags & 0x08)
    key_id(16) || ed25519_sig(64) || mldsa87_sig(4627)
    签名输入消息: SHA3-512(b"SFv6-GlobalSig\x00" || u32(len(full_header)) || full_header || u32(len(trailer)) || trailer)
```

---

## 5. 零魔数定容隐身 & 双密码抗胁迫容器（`.dat`）

- **总文件大小**：固定对齐至容量桶 `B ∈ {1 MiB, 4 MiB, 16 MiB, 64 MiB, 256 MiB}` 或用户指定的更大容量（单文件隐身与双密码抗胁迫共享完全相同的容量桶几何结构）。
- **双随机槽位（总头 800B，无任何明文魔数）**：
  - `Slot 0`（偏移 `0..400`）与 `Slot 1`（偏移 `400..800`）各 400 字节：`salt(32) || nonce(12) || cfg_ct(356)`。
  - `slot_aad = b"SFv6-Slot\x00" || u8(slot_idx) || salt`（显式绑定 `slot_idx ∈ {0, 1}`，阻止跨槽位/跨文件移植）。
  - `cfg_ct = AES-256-GCM-SIV(k_cfg, nonce, cfg_pt(340B), slot_aad)`。
  - `cfg_pt(340B) = b"SFST6\x00"(6) | n_alg(1) | alg_ids(8) | chunk_size(4) | slice_offset(8, >Q) | slice_len(8, >Q) | pad_len(4, >I) | name_len(2, >H) | orig_name_utf8(<=240) | csprng_fill`。
  - 槽位顺序（单文件放 Slot 0 或 1；双密码放 `(0,1)` 或 `(1,0)`）由 `secrets.randbelow(2)` 随机决定；切片在 Arena `[800 .. B]` 内按 **4 KiB 对齐** 随机放置且互不重叠，全部未占用字节填满 CSPRNG 噪声。
- **恒定工作量与统一模糊响应**：解密始终对 `Slot 0` 与 `Slot 1` 完整执行相同的三重 KDF（使用选定隐身档位），所有失败路径统一抛出同一模糊错误，不泄露槽位号、失败原因或阶段。

---

## 6. 混合后量子密钥文件 v2（`.sfpub` / `.sfsec`）与 Shamir v2（`.sfshare`）

### 6.1 `.sfpub` v2（4310 字节）
`b"SFPUB\x02"(6) | key_id(16) | mlkem1024_pk(1568) | x25519_pk(32) | ed25519_pk(32) | mldsa87_pk(2592) | sha3_512_check(64)`
其中 `key_id = SHA3-512(b"SFv6-KeyID\x00" || mlkem1024_pk || x25519_pk || ed25519_pk || mldsa87_pk)[0..16]`。

### 6.2 `.sfsec` v2（4480 字节）
- `aad(4292B)`: `b"SFSEC\x02"(6) | scrypt_log_n(1) | argon_t(4) | argon_m_kib(4) | pbkdf2_iters(4) | argon_p(1) | key_id(16) | salt(32) | mlkem1024_pk(1568) | x25519_pk(32) | ed25519_pk(32) | mldsa87_pk(2592)`
- `nonce(12B)` + `ct(176B)` = `AES-256-GCM-SIV(wrap_k, nonce, mlkem1024_seed(64) || x25519_sk(32) || ed25519_sk(32) || mldsa87_seed(32), aad)`
- `wrap_k` 由与第 2 节一致的三重 KDF 派生（生产强制下限）。

### 6.3 Transcript-Bound Hybrid KEM 组合器
```
transcript =
    u32(len(ct_mlkem))    || ct_mlkem
 || u32(len(eph_pk_x))    || eph_pk_x
 || u32(len(pk_mlkem))    || pk_mlkem
 || u32(len(pk_x))        || pk_x
 || u32(len(key_id))      || key_id
ss_hybrid = HKDF-SHA3-512(
    ikm  = ss_mlkem(32) || ss_x25519(32),
    salt = SHA3-512(b"SFv6-KEM-Transcript\x00" || transcript),
    info = b"SFv6-HybridKEM-MLKEM1024-X25519",
    len  = 64
)
```

### 6.4 Shamir v2（`.sfshare`）
`b"SFSHR\x02"(6) | group_id(16) | threshold_m(1) | total_n(1) | x_coord(1) | secret_len(2) | secret_commit(32) | y_bytes(secret_len) | sha3_256_mac(32)`
其中 `secret_commit = SHA3-256(b"SFv6-ShamirCommit\x00" || group_id || secret)`；恢复时通过无分支常量时间 $GF(2^8)$ 拉格朗日插值恢复 `secret` 并恒定时间校验 `secret_commit`；若传入分片数 $> M$，同时用多项式系数交叉验证所有多余分片。
