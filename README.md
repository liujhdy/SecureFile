# SecureFile v6.0 (Sovereign MAX)

**Windows 本地离线极限安全文件加解密客户端** —— 严格遵循字节级协议规范 [`SPEC.md`](SPEC.md)，提供 **Plan A (`v6.0.a` · C11 微核 + OpenSSL/Rust)** 与 **Plan B (`v6.0.b` · 纯 Rust PyO3 核心)** 双引擎并行实现，两版产物在磁盘密文格式上 **100% 逐字节互通**，并完整保留对 `v1`–`v5` 历史 `.sfenc` 文件的只读向下兼容。

---

## 双引擎版本对比 (`v6.0.a` vs `v6.0.b`)

| 发行版本 | 核心密码引擎 | 内存安全与清零机制 | 适用场景 | 密文互通 |
| :--- | :--- | :--- | :--- | :--- |
| **`v6.0.a`** (`SecureFile-v6.0.a.exe`) | **Plan A**：C11 物理锁页微核 (`secure_mem.dll`) + `cryptography 50.0.2` (OpenSSL/Rust) + Cython AOT 原生 `.pyd` | `VirtualAlloc` + `VirtualLock` + `RtlSecureZeroMemory` + C11 无分支常量时间原语 | 轻量依赖、无需 Rust 工具链即可源码复现编译 | **100% 互通** |
| **`v6.0.b`** (`SecureFile-v6.0.b.exe` / 默认 `SecureFile.exe`) | **Plan B（推荐）**：纯 Rust PyO3 原生引擎 (`securefile_rust.pyd`：`zeroize` / `subtle` / `fips203` / `fips204`) + C11 微核 + Cython AOT `.pyd` | 核心加密、KDF、Shamir、后量子全程脱离 Python 堆，Rust `LockedVec` (`VirtualLock` + `Drop` 强制 `zeroize`) | 极致内存安全、零 Python 不可变敏感对象残留、更高多层吞吐 | **100% 互通** |

---

## v6 核心安全架构

| 安全维度 | 技术实现（详见 [`SPEC.md`](SPEC.md)） |
| :--- | :--- |
| **零弱层全认证六算法级联** | 覆盖 SPN、ARX、ISO Feistel 与国密流派：`AES-256-GCM`、`XChaCha20-Poly1305`（RFC HChaCha20 192-bit Nonce）、`Salsa20/20 + EtM`、`Camellia-256-CBC (PKCS#7) + EtM`、`SM4-CTR + EtM`、`AES-256-GCM-SIV`。支持 **1–50 层**密钥派生 Fisher-Yates 动态乱序；所有非 AEAD 层强制独立 64B 密钥 `Encrypt-then-MAC (HMAC-SHA3-512)`；**最内层固定 `AES-256-GCM-SIV` + 最外层固定 `XChaCha20-Poly1305` 双 AEAD 封口**；每个 `(layer_idx, alg_id, chunk_idx, is_last)` 均经 `HKDF-SHA3-512` 独立派生密钥与 Nonce/IV。 |
| **三重异构内存硬化 KDF** | 链式 `Argon2id`（$L$ 层串行依赖，最高 **1.5 GiB**）→ `scrypt`（最高 **128 MiB**）→ `PBKDF2-HMAC-SHA3-512`（最高 **20 万轮**，轮数显式写入文件头并绑定 AAD），全链路经 `HKDF-SHA3-512` 域分离强融合；生产环境强制参数下限（`Argon2 >= 64 MiB`、`scrypt >= 32 MiB`、`PBKDF2 >= 100,000`），阻断降级攻击。 |
| **五因素全部同时叠加** | 支持同时启用 **① 高熵主密码 + ② 4096B 离线密钥文件 (`.key`) + ③ Shamir v2 门限分片 (`.sfshare`) + ④ 混合后量子公钥 (`.sfpub v2`) + ⑤ Windows 本机 DPAPI**，经规范长度前缀五因素帧编码，零拼接歧义。 |
| **NIST Level 5 混合后量子与双签名** | **混合 KEM**：NIST FIPS 203 `ML-KEM-1024` + `X25519`（显式拒绝全零点），通过标准 **Transcript-Bound `HKDF-SHA3-512` 组合器** 绑定密文、临时公钥、静态公钥与 `key_id`。<br>**混合双签名**：`Ed25519` + NIST FIPS 204 `ML-DSA-87`（4707 字节）同时签发与严格双验，覆盖完整加密头与 64B 全局滚动尾标。 |
| **Pass-1 零明文落盘预验证** | 解密先以纯只读模式扫描全部块长边界、每块 64B `HMAC-SHA3-512`、全局滚动 64B 尾标、精确 EOF 与混合双签名；**任意 1 比特篡改均在明文写盘前立即拦截**，绝不向磁盘泄露哪怕 1 字节未认证明文。 |
| **Shamir v2 门限分片 (`.sfshare`)** | 严格无分支常量时间 $GF(2^8)$ 运算（零查表、固定加法链求逆）；内嵌不可伪造主秘密根承诺 `secret_commit`；传入分片数 $> M$ 时自动多项式交叉检验全部多余分片，捕获投毒分片。 |
| **定容随机槽位隐身 & 双密码抗胁迫** | 零魔数纯随机 `.dat` 容器，总大小固定对齐至标准容量桶（`1 / 4 / 16 / 64 / 256 MiB`），单文件隐身与双密码抗胁迫共享完全一致的几何结构；外/内层随机落入 Slot 0/1（`slot_idx` 绑定 AAD 阻止跨槽位移植）及 4 KiB 对齐随机非重叠偏移；解密恒定对双槽位跑完同等三重 KDF 并统一模糊错误响应。 |
| **Windows 系统与内存加固** | 显式 64 位 Win32 原型；精确当前用户 SID 进程内核 DACL (`0x101001`) 阻断 `PROCESS_VM_READ` 与 `PROCESS_QUERY_INFORMATION`；`SetProcessWorkingSetSizeEx` 提升锁页配额；三重反调试（含内核 `NtQueryInformationProcess(ProcessDebugPort)`）；`SetWindowDisplayAffinity` 防截屏；随机布局软键盘；禁复制无剪贴板口令生成器；硬编码 11 组固定测试向量上电 KAT；原子防覆盖文件名还原与完整 Unicode Bidi 字符清洗。 |
| **原生防反编译与可复现构建** | `build_native.py` 启用加固编译参数（`DEP / ASLR / High-Entropy-VA / -fno-ident / --no-insert-timestamp`）将全部 9 个业务/兼容模块 AOT 编译为去符号 `.pyd`，锁定依赖 `requirements.lock` 与 `rust_core/Cargo.lock`，并输出含 SHA-256 / SHA3-256 校验和的 `BUILD_MANIFEST.json`。 |

---

## 目录结构

| 文件 / 目录 | 说明 |
| :--- | :--- |
| `SPEC.md` | SecureFile v6 精确到字节级的完整密码学协议规范 |
| `rust_core/` | Plan B 纯 Rust PyO3 原生密码核心源码与 `Cargo.lock` |
| `secure_mem.c` | Plan A / 公共 C11 物理锁页微核与常量时间密码原语 (`VirtualLock` / `HChaCha20` / `Salsa20` / `GF(2^8)`) |
| `crypto_core.py` | v6 协议核心（Plan A 实现 + Plan B Rust 透明桥接 + 11 组固定向量 KAT + v1–v5 路由） |
| `win_security.py` | Windows 64 位系统加固（精确 SID DACL、三重反调试、工作集提升、`LockedBuf`、DPAPI、防截屏、文件粉碎） |
| `pqc_keys.py` | 混合后量子密钥对 v2（`ML-KEM-1024 + X25519 + Ed25519 + ML-DSA-87`，含 v1 只读兼容） |
| `shamir_split.py` | Shamir v2 无分支 $GF(2^8)$ 门限分片与多项式交叉检验（含 v1 只读兼容） |
| `app.py` | v6 图形界面客户端（五因素同时选择、定容隐身/抗胁迫管理、密钥工坊 v2、`--selftest`） |
| `legacy.py` / `legacy_v3.py` / `legacy_v4.py` / `legacy_v5.py` | `v1`–`v5` 历史 `.sfenc` 只读解密兼容层（已移除全部旧加密函数） |
| `test_core.py` / `test_vectors_legacy.py` | 9 大极限红队对抗测试套件与 `v1`–`v5` 黄金兼容性测试向量 |
| `build_native.py` / `requirements.lock` | 双变体 (`--variant a|b|all`) 原生 AOT 打包与可复现依赖锁定 |

---

## 快速使用

### 1. 直接使用（Windows 64 位）
从本仓库 **GitHub Releases** 下载单文件可执行程序（推荐 `SecureFile-v6.0.b.exe` 纯 Rust 核心版，或轻量版 `SecureFile-v6.0.a.exe`）双击即可离线运行：

```powershell
# 运行内置全栈自检（验证 DACL、WorkingSet、11 组 KAT、五因素、双签名、Pass-1 零落盘与双密码容器）
.\SecureFile-v6.0.b.exe --selftest report.txt
Get-Content report.txt
```

### 2. 从源码运行与红队对抗测试
环境要求：Windows 10/11 (x64)，Python 3.11+；编译 Plan A 需 MinGW-w64 GCC，编译 Plan B 另需 Rust (`stable-x86_64-pc-windows-gnu`)。

```powershell
pip install -r requirements.lock
python test_core.py
python app.py
```

### 3. 可复现构建原生 EXE（Plan A & Plan B）

```powershell
# 同时构建 dist\SecureFile-v6.0.a.exe、dist\SecureFile-v6.0.b.exe、dist\SecureFile.exe 与 dist\BUILD_MANIFEST.json
python build_native.py --variant all

# 或单独构建指定变体
python build_native.py --variant a
python build_native.py --variant b
```

---

## 安全边界与诚实风险披露

1. **SSD / NVMe 闪存覆写局限**：现代固态硬盘内置闪存转换层（FTL）、磨损均衡与预留空间机制，软件级多轮覆写（`shred_file`）**无法保证物理闪存颗粒中不残留历史明文副本**。处理极高敏感明文文件时，请务必将操作目录置于全盘加密卷（如 BitLocker / VeraCrypt）内，并在加密完成后依赖全盘加密消除静态残留。
2. **本机 DPAPI 换机永久锁死风险**：勾选「仅限本机当前 Windows 账户解密」会将解封密钥绑定至当前机器与当前 Windows 账户的 DPAPI 凭据体系。**重装系统、更换电脑硬件、或重置 Windows 账户密码/凭据后，该密文在数学上将永久无法解密**；跨设备归档或长期备份请勿勾选此项。
3. **口令与凭据不可恢复性**：遗忘主密码、丢失离线密钥文件、丢失后量子私钥或凑不齐 $M$ 份 Shamir 门限分片时，**不存在任何后门或恢复手段**。请离线纸质抄录高熵口令，切勿手机拍照或通过联网剪贴板传递。
4. **操作系统内核（Ring 0）与物理边界**：任何运行在通用操作系统用户态的加密软件均无法抵御已获 Ring 0 内核控制权的木马、物理硬件键盘记录器或实时 DMA/冷启动内存窃取；国家级高危威胁场景下请在断网气隙离线主机中执行敏感加解密操作。
