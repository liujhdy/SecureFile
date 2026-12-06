# SecureFile v5.0 (Security MAX)

**Windows 本地离线高安全文件加解密客户端** —— 支持六算法多层自定义级联、三重异构内存硬化 KDF、混合后量子公钥加密与数字签名、Shamir $(M, N)$ 门限密钥分片、零魔数全盲隐身容器与双密码抗胁迫隐蔽容器，并支持通过 Cython + MinGW-w64 GCC 编译为去符号原生机器码（`.pyd`）单文件可执行程序。

---

## 核心安全特性

| 安全维度 | 技术实现 |
| :--- | :--- |
| **六种跨流派对称算法级联** | `AES-256-GCM`、`XChaCha20-Poly1305`（192-bit 扩展 Nonce）、`AES-256-GCM-SIV`（RFC 8452 抗 Nonce 误用）、`Salsa20/20`、`Camellia-256-CFB`、`SM4-CTR`（国密 GB/T 32907）。支持 1~50 层自由组合，每层算法执行顺序由密钥动态派生。 |
| **三重异构内存硬化 KDF** | 链式 `Argon2id`（$L$ 层串行依赖）→ `scrypt`（64~128 MiB）→ `PBKDF2-HMAC-SHA3-512`（10 万轮），经 `HKDF-SHA512` 域分离融合；所有输入采用严格长度前缀编码消除拼接碰撞。提供最高 **极限 MAX（1.5 GiB + 128 MiB）** 档位。 |
| **混合后量子加密与数字签名** | NIST FIPS 203 `ML-KEM-1024`（NIST Level 5 抗量子）⊕ `X25519` 双重混合密钥封装 + `Ed25519` 发送方签名认证（`.sfpub` / `.sfsec`）。私钥文件使用 `Argon2id + scrypt` + `AES-256-GCM-SIV` 保护。 |
| **Shamir $(M, N)$ 门限分片** | 基于 $GF(2^8)$ 无查表比特循环拉格朗日插值，支持 $2 \le M \le N \le 16$ 将 512 位主密钥拆分为多份 `.sfshare`，凑齐 $M$ 份方可解密，少于 $M$ 份泄露零信息。 |
| **零魔数隐身 & 双密码抗胁迫容器** | 无任何文件头魔数的纯随机 `.dat` 容器；抗胁迫模式下同一容器独立容纳外层伪装文件与内层真实机密文件，解密端恒定对双槽位执行等工作量三重 KDF，防计时侧信道与存在性取证。 |
| **流式完整性与隐私保护** | `256 B ~ 64 KiB` 随机尾部填充隐藏真实大小；支持加密内嵌原文件名（解密前严格清洗防路径穿越）；每块独立 `HMAC-SHA3-256` + 末尾 64 字节 `HMAC-SHA3-512` 全流汇总尾标；上电密码学自检（KAT）与加密写盘回读校验。 |
| **Windows 系统与进程加固** | 进程内核 DACL 收紧阻断同账户跨进程 `PROCESS_VM_READ`；`VirtualLock` 物理内存锁定与确定性 `memset` 清零；反调试器检测拦截；`SetWindowDisplayAffinity` 防截屏/防录屏；随机布局防钩子软键盘；无剪贴板高熵口令生成器；可选本机 DPAPI 账户绑定与 3 轮原文件粉碎。 |
| **原生编译防反编译** | 通过 `build_native.py` 将全部核心与 UI 模块编译为剥离调试符号与注释的 x86-64 原生 `.pyd` 扩展再打包，`PYZ.pyz` 内不留任何业务字节码。 |
| **向下兼容** | 完整支持解密 `v1`、`v2`、`v3`、`v4` 历史版本 `.sfenc` 文件。 |

---

## 目录结构

| 文件 | 说明 |
| :--- | :--- |
| `app.py` | 图形界面客户端（4 标签页：解密 / 加密 / 抗胁迫隐蔽容器 / 密钥工坊）、软键盘与口令生成器 |
| `crypto_core.py` | v5 核心加密协议（6 算法级联、三重 KDF、PQC/Shamir 集成、隐身/抗胁迫容器、KAT 与回读校验） |
| `win_security.py` | Windows 系统加固（进程 DACL 锁定、反调试、`VirtualLock`、DPAPI、防截屏、3 轮文件粉碎） |
| `pqc_keys.py` | `ML-KEM-1024` ⊕ `X25519` 混合封装与 `Ed25519` 签名模块（`.sfpub` / `.sfsec`） |
| `shamir_split.py` | $GF(2^8)$ Shamir $(M, N)$ 门限分片与恢复模块（`.sfshare`） |
| `legacy.py` / `legacy_v3.py` / `legacy_v4.py` | v1 / v2 / v3 / v4 历史格式解密兼容模块 |
| `test_core.py` | 全面安全与回归测试套件 |
| `build_native.py` | Cython + MinGW-w64 GCC 原生机器码编译与单文件打包脚本 |

---

## 快速使用

### 1. 直接使用（Windows 64 位）
从本仓库 **GitHub Releases** 下载单文件 `SecureFile.exe` 双击即可离线运行（无需安装 Python）。
可通过内置自检命令行验证全部密码学与系统加固组件：

```powershell
SecureFile.exe --selftest report.txt
Get-Content report.txt
```

### 2. 从源码运行与测试
环境要求：Windows 10/11 (x64)，Python 3.11+。

```powershell
pip install -r requirements.txt
python test_core.py
python app.py
```

### 3. 编译防反编译原生 EXE
需安装 MinGW-w64（默认路径 `C:\mingw64\bin\gcc.exe`，可在 `build_native.py` 中按实际路径修改）：

```powershell
python build_native.py
```

编译产物位于 `dist\SecureFile.exe`。

---

## 安全边界与使用提醒

- **妥善备份凭据**：遗忘密码、丢失密钥文件或凑不齐足够数量的门限分片时，在数学上**无法恢复**密文内容。
- **本机 DPAPI 绑定限制**：勾选「仅限本机当前 Windows 账户解密」后，重装系统、更换电脑或重置 Windows 账户凭据将导致无法解密；跨设备文件请勿勾选此项。
- **物理与内核威胁边界**：任何在通用联网操作系统上运行的软件都无法防御已取得内核驱动（Ring 0）控制权的木马或物理硬件窃听设备；极端敏感场景建议在断网离线环境配合全盘加密使用。
