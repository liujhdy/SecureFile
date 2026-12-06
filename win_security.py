"""
Windows 系统级安全加固与 C11 物理锁页微核封装模块 (v6)
  - 全部 Win32 & secure_mem.dll 函数显式声明 64 位 argtypes / restype，杜绝句柄与指针截断
  - 进程内核对象 DACL 收紧至 0x101001（仅 SYNCHRONIZE | QUERY_LIMITED | TERMINATE），
    且严格绑定 SYSTEM + 当前进程 Token 精确用户 SID（剥离 PROCESS_VM_READ/VM_WRITE/QUERY_INFORMATION 与宽泛 IU）
  - 进程缓解策略（PreferSystem32Images 防 DLL 劫持、安全 DLL 搜索路径、禁崩溃转储弹窗）
  - 三重反调试检测（IsDebuggerPresent + CheckRemoteDebuggerPresent + NtQueryInformationProcess(ProcessDebugPort)）
  - 调用 SetProcessWorkingSetSizeEx 扩大工作集并通过 secure_mem.dll 托管 VirtualAlloc+VirtualLock+SecureZeroMemory
  - 暴露 C11 无分支常量时间 GF(2^8) Shamir、HChaCha20、原地 Salsa20/20 与 ct_equal
  - 本机账户 DPAPI 绑定、防截屏（WDA_EXCLUDEFROMCAPTURE）、SHA3-256 自校验指纹、返回精确状态的 3 轮文件粉碎
"""

import ctypes
from ctypes import wintypes
import hashlib
import hmac
import os
import secrets
import sys

_IS_WIN = os.name == "nt"


class _IMG_LOAD_POLICY(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD)]


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


_k32 = _u32 = _c32 = _a32 = _nt = None
_sm = None

if _IS_WIN:
    _k32 = ctypes.windll.kernel32
    _u32 = ctypes.windll.user32
    _c32 = ctypes.windll.crypt32
    _a32 = ctypes.windll.advapi32
    try:
        _nt = ctypes.windll.ntdll
    except Exception:
        _nt = None

    # ---- kernel32 64-bit prototypes ----
    _k32.GetCurrentProcessId.argtypes = []
    _k32.GetCurrentProcessId.restype = wintypes.DWORD

    _k32.GetCurrentProcess.argtypes = []
    _k32.GetCurrentProcess.restype = wintypes.HANDLE

    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE

    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL

    _k32.LocalFree.argtypes = [ctypes.c_void_p]
    _k32.LocalFree.restype = ctypes.c_void_p

    _k32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _k32.VirtualLock.restype = wintypes.BOOL

    _k32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    _k32.VirtualUnlock.restype = wintypes.BOOL

    _k32.SetErrorMode.argtypes = [wintypes.UINT]
    _k32.SetErrorMode.restype = wintypes.UINT

    _k32.SetSearchPathMode.argtypes = [wintypes.DWORD]
    _k32.SetSearchPathMode.restype = wintypes.BOOL

    _k32.SetProcessMitigationPolicy.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    _k32.SetProcessMitigationPolicy.restype = wintypes.BOOL

    _k32.IsDebuggerPresent.argtypes = []
    _k32.IsDebuggerPresent.restype = wintypes.BOOL

    _k32.CheckRemoteDebuggerPresent.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    _k32.CheckRemoteDebuggerPresent.restype = wintypes.BOOL

    # ---- user32 64-bit prototypes ----
    _u32.GetParent.argtypes = [wintypes.HWND]
    _u32.GetParent.restype = wintypes.HWND

    _u32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
    _u32.SetWindowDisplayAffinity.restype = wintypes.BOOL

    # ---- advapi32 64-bit prototypes ----
    _a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    _a32.SetKernelObjectSecurity.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p]
    _a32.SetKernelObjectSecurity.restype = wintypes.BOOL

    _a32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    _a32.OpenProcessToken.restype = wintypes.BOOL

    _a32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    ]
    _a32.GetTokenInformation.restype = wintypes.BOOL

    _a32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    _a32.ConvertSidToStringSidW.restype = wintypes.BOOL

    # ---- crypt32 64-bit prototypes ----
    _c32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), wintypes.LPCWSTR, ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB)
    ]
    _c32.CryptProtectData.restype = wintypes.BOOL

    _c32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR), ctypes.POINTER(_DATA_BLOB),
        ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(_DATA_BLOB)
    ]
    _c32.CryptUnprotectData.restype = wintypes.BOOL

    # ---- ntdll ProcessDebugPort ----
    if _nt is not None:
        _nt.NtQueryInformationProcess.argtypes = [
            wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)
        ]
        _nt.NtQueryInformationProcess.restype = ctypes.c_long


def _load_secure_mem():
    global _sm
    if _sm is not None:
        return _sm
    if not _IS_WIN:
        return None
    candidates = []
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        candidates.append(os.path.join(sys._MEIPASS, "secure_mem.dll"))
    candidates.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "secure_mem.dll"))
    candidates.append(os.path.abspath("secure_mem.dll"))
    for p in candidates:
        if os.path.isfile(p):
            try:
                dll = ctypes.CDLL(p)
                dll.sm_secure_zero.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
                dll.sm_secure_zero.restype = None

                dll.sm_init_workingset.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
                dll.sm_init_workingset.restype = ctypes.c_int

                dll.sm_alloc_locked.argtypes = [ctypes.c_size_t, ctypes.POINTER(ctypes.c_int)]
                dll.sm_alloc_locked.restype = ctypes.c_void_p

                dll.sm_zero_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
                dll.sm_zero_free.restype = None

                dll.sm_ct_memeq.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
                dll.sm_ct_memeq.restype = ctypes.c_int

                dll.sm_gf256_mul.argtypes = [ctypes.c_uint8, ctypes.c_uint8]
                dll.sm_gf256_mul.restype = ctypes.c_uint8

                dll.sm_gf256_inv.argtypes = [ctypes.c_uint8]
                dll.sm_gf256_inv.restype = ctypes.c_uint8

                dll.sm_shamir_eval.argtypes = [
                    ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
                    ctypes.c_uint8, ctypes.c_uint8, ctypes.c_void_p,
                ]
                dll.sm_shamir_eval.restype = ctypes.c_int

                dll.sm_shamir_eval_at.argtypes = [
                    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint8,
                    ctypes.c_size_t, ctypes.c_uint8, ctypes.c_void_p,
                ]
                dll.sm_shamir_eval_at.restype = ctypes.c_int

                dll.sm_shamir_combine.argtypes = [
                    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint8,
                    ctypes.c_size_t, ctypes.c_void_p,
                ]
                dll.sm_shamir_combine.restype = ctypes.c_int

                dll.sm_hchacha20.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
                dll.sm_hchacha20.restype = None

                dll.sm_salsa20_xor.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
                dll.sm_salsa20_xor.restype = None

                _sm = dll
                return _sm
            except OSError:
                pass
    return None


def has_c11_microkernel() -> bool:
    return _load_secure_mem() is not None


def _current_user_sid_string():
    """读取当前进程 Token 的精确 Windows 用户 SID 字符串（例如 S-1-5-21-...）。"""
    if not _IS_WIN:
        return None
    tok = wintypes.HANDLE()
    if not _a32.OpenProcessToken(_k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
        return None
    try:
        need = wintypes.DWORD(0)
        _a32.GetTokenInformation(tok, 1, None, 0, ctypes.byref(need))  # TokenUser = 1
        if need.value == 0:
            return None
        buf = (ctypes.c_ubyte * need.value)()
        if not _a32.GetTokenInformation(tok, 1, ctypes.byref(buf), need.value, ctypes.byref(need)):
            return None
        tu = ctypes.cast(ctypes.byref(buf), ctypes.POINTER(_TOKEN_USER)).contents
        sid_ptr = wintypes.LPWSTR()
        if not _a32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_ptr)):
            return None
        try:
            return sid_ptr.value
        finally:
            _k32.LocalFree(sid_ptr)
    finally:
        _k32.CloseHandle(tok)


def harden_process_dacl() -> bool:
    """
    收紧当前进程内核对象 DACL：仅向 SYSTEM 和当前精确用户 SID 授予
    0x101001 = SYNCHRONIZE(0x100000) | PROCESS_QUERY_LIMITED_INFORMATION(0x1000) | PROCESS_TERMINATE(0x1)，
    全面剥离 PROCESS_VM_READ、PROCESS_VM_WRITE、PROCESS_VM_OPERATION、PROCESS_CREATE_THREAD 与 PROCESS_QUERY_INFORMATION。
    """
    if not _IS_WIN:
        return False
    hp = None
    sd = ctypes.c_void_p()
    try:
        pid = _k32.GetCurrentProcessId()
        hp = _k32.OpenProcess(0x00040000, False, pid)  # WRITE_DAC
        if not hp:
            return False
        user_sid = _current_user_sid_string()
        if user_sid:
            sddl = f"D:P(A;;0x101001;;;SY)(A;;0x101001;;;{user_sid})"
        else:
            sddl = "D:P(A;;0x101001;;;SY)(A;;0x101001;;;IU)"
        if not _a32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
            return False
        return bool(_a32.SetKernelObjectSecurity(hp, 0x00000004, sd))
    except Exception:
        return False
    finally:
        if sd.value:
            _k32.LocalFree(sd.value)
        if hp:
            _k32.CloseHandle(hp)


def is_debugger_attached() -> bool:
    """三重反调试检测：用户态 PEB、远程调试器与内核 ProcessDebugPort。"""
    if not _IS_WIN:
        return False
    if _k32.IsDebuggerPresent():
        return True
    rem_dbg = wintypes.BOOL(False)
    if _k32.CheckRemoteDebuggerPresent(_k32.GetCurrentProcess(), ctypes.byref(rem_dbg)):
        if rem_dbg.value:
            return True
    if _nt is not None:
        dbg_port = ctypes.c_size_t(0)
        ret_len = wintypes.ULONG(0)
        # ProcessDebugPort = 7
        st = _nt.NtQueryInformationProcess(
            _k32.GetCurrentProcess(), 7, ctypes.byref(dbg_port), ctypes.sizeof(dbg_port), ctypes.byref(ret_len)
        )
        if st == 0 and dbg_port.value != 0:
            return True
    return False


def self_binary_fingerprint() -> str:
    """计算当前可执行文件（冻结后为 SecureFile.exe）的 SHA3-256 自校验短指纹。"""
    target = sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__)
    try:
        h = hashlib.sha3_256()
        with open(target, "rb") as f:
            for blk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(blk)
        hx = h.hexdigest()[:16].upper()
        return f"{hx[0:4]}-{hx[4:8]}-{hx[8:12]}-{hx[12:16]}"
    except OSError:
        return "UNKNOWN-BINARY"


def harden_process() -> dict:
    """启用全部进程级安全缓解措施，返回实测启用状态（不隐藏失败状态）。"""
    status = {
        "error_mode": False,
        "safe_dll_search": False,
        "prefer_system32": False,
        "dacl_locked": False,
        "workingset_expanded": False,
        "c11_microkernel": False,
    }
    if not _IS_WIN:
        return status
    try:
        _k32.SetErrorMode(0x0001 | 0x0002 | 0x8000)
        status["error_mode"] = True
    except Exception:
        pass
    try:
        status["safe_dll_search"] = bool(_k32.SetSearchPathMode(0x0001 | 0x8000))
    except Exception:
        pass
    try:
        pol = _IMG_LOAD_POLICY(0x4)  # PreferSystem32Images
        status["prefer_system32"] = bool(
            _k32.SetProcessMitigationPolicy(10, ctypes.byref(pol), ctypes.sizeof(pol))
        )
    except Exception:
        pass
    dll = _load_secure_mem()
    status["c11_microkernel"] = dll is not None
    if dll is not None:
        # 提升最小工作集至 16 MiB / 最大 64 MiB，保障密钥与明文块 VirtualLock 成功
        status["workingset_expanded"] = bool(dll.sm_init_workingset(16 * 1024 * 1024, 64 * 1024 * 1024))
    status["dacl_locked"] = harden_process_dacl()
    return status


def set_anti_capture(tk_root, enabled: bool = True) -> bool:
    if not _IS_WIN:
        return False
    try:
        tk_root.update_idletasks()
        wid = wintypes.HWND(tk_root.winfo_id())
        hwnd = _u32.GetParent(wid) or wid
        if not enabled:
            return bool(_u32.SetWindowDisplayAffinity(hwnd, 0))
        if _u32.SetWindowDisplayAffinity(hwnd, 0x00000011):  # WDA_EXCLUDEFROMCAPTURE
            return True
        return bool(_u32.SetWindowDisplayAffinity(hwnd, 0x00000001))  # WDA_MONITOR fallback
    except Exception:
        return False


# ======================================================== 物理锁页安全内存原语
def lock_bytearray(buf: bytearray) -> bool:
    if not _IS_WIN or not isinstance(buf, bytearray) or len(buf) == 0:
        return False
    try:
        cbuf = (ctypes.c_char * len(buf)).from_buffer(buf)
        return bool(_k32.VirtualLock(ctypes.byref(cbuf), len(buf)))
    except Exception:
        return False


def secure_zero(buf) -> None:
    """使用 C11 内存屏障安全擦除 bytearray 并解锁物理内存页。"""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    n = len(buf)
    dll = _load_secure_mem()
    try:
        cbuf = (ctypes.c_char * n).from_buffer(buf)
        if dll is not None:
            dll.sm_secure_zero(ctypes.byref(cbuf), n)
        else:
            ctypes.memset(ctypes.byref(cbuf), 0, n)
        if _IS_WIN:
            _k32.VirtualUnlock(ctypes.byref(cbuf), n)
    except Exception:
        for i in range(n):
            buf[i] = 0


def make_locked(data) -> bytearray:
    b = bytearray(data)
    lock_bytearray(b)
    return b


class LockedBuf:
    """由 C11 VirtualAlloc + VirtualLock 分配的非托管物理锁页缓冲区，退出时强制屏障清零释放。"""

    def __init__(self, size: int):
        self.size = int(size)
        self.locked = False
        self._ptr = None
        self._fallback = None
        dll = _load_secure_mem()
        if dll is not None and self.size > 0:
            flag = ctypes.c_int(0)
            p = dll.sm_alloc_locked(self.size, ctypes.byref(flag))
            if p:
                self._ptr = p
                self.locked = bool(flag.value)
                self._arr = (ctypes.c_ubyte * self.size).from_address(p)
                return
        self._fallback = bytearray(self.size)
        self.locked = lock_bytearray(self._fallback)

    @property
    def view(self) -> memoryview:
        if self._ptr is not None:
            return memoryview(self._arr).cast("B")
        return memoryview(self._fallback)

    def write(self, data, offset: int = 0):
        n = len(data)
        self.view[offset:offset + n] = data

    def close(self):
        if self._ptr is not None:
            dll = _load_secure_mem()
            if dll is not None:
                dll.sm_zero_free(self._ptr, self.size, 1 if self.locked else 0)
            self._ptr = None
            self._arr = None
            self.locked = False
        elif self._fallback is not None:
            secure_zero(self._fallback)
            self._fallback = None
            self.locked = False

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __del__(self):
        self.close()


def ct_equal(a, b) -> bool:
    """严格常量时间字节比较。"""
    if len(a) != len(b):
        return False
    n = len(a)
    if n == 0:
        return True
    dll = _load_secure_mem()
    if dll is not None:
        ca = (ctypes.c_ubyte * n).from_buffer(a) if isinstance(a, bytearray) else (ctypes.c_ubyte * n).from_buffer_copy(a)
        cb = (ctypes.c_ubyte * n).from_buffer(b) if isinstance(b, bytearray) else (ctypes.c_ubyte * n).from_buffer_copy(b)
        return bool(dll.sm_ct_memeq(ctypes.byref(ca), ctypes.byref(cb), n))
    return hmac.compare_digest(a, b)


# ======================================================== C11 密码原语桥接
def hchacha20(key32: bytearray, nonce16: bytes) -> bytearray:
    """RFC draft-irtf-cfrg-xchacha HChaCha20 子密钥派生（返回锁定 bytearray）。"""
    if len(key32) != 32 or len(nonce16) != 16:
        raise ValueError("HChaCha20 需要 32B 密钥与 16B Nonce")
    dll = _load_secure_mem()
    if dll is None:
        raise RuntimeError("缺少原生微核 secure_mem.dll")
    out = bytearray(32)
    lock_bytearray(out)
    ck = (ctypes.c_ubyte * 32).from_buffer(key32) if isinstance(key32, bytearray) else (ctypes.c_ubyte * 32).from_buffer_copy(key32)
    cn = (ctypes.c_ubyte * 16).from_buffer_copy(nonce16)
    co = (ctypes.c_ubyte * 32).from_buffer(out)
    dll.sm_hchacha20(ctypes.byref(ck), ctypes.byref(cn), ctypes.byref(co))
    return out


def salsa20_xor_inplace(key32: bytearray, nonce8: bytes, buf: bytearray) -> None:
    """原地执行 DJB Salsa20/20 流加密/解密（零不可变 bytes 密钥拷贝）。"""
    if len(key32) != 32 or len(nonce8) != 8:
        raise ValueError("Salsa20/20 需要 32B 密钥与 8B Nonce")
    if len(buf) == 0:
        return
    dll = _load_secure_mem()
    if dll is None:
        raise RuntimeError("缺少原生微核 secure_mem.dll")
    ck = (ctypes.c_ubyte * 32).from_buffer(key32) if isinstance(key32, bytearray) else (ctypes.c_ubyte * 32).from_buffer_copy(key32)
    cn = (ctypes.c_ubyte * 8).from_buffer_copy(nonce8)
    cb = (ctypes.c_ubyte * len(buf)).from_buffer(buf)
    dll.sm_salsa20_xor(ctypes.byref(ck), ctypes.byref(cn), ctypes.byref(cb), len(buf))


def c11_shamir_eval(secret: bytearray, coeffs: bytearray, m: int, n: int) -> bytearray:
    dll = _load_secure_mem()
    if dll is None:
        return None
    slen = len(secret)
    out = bytearray(n * slen)
    lock_bytearray(out)
    cs = (ctypes.c_ubyte * slen).from_buffer(secret)
    cc = (ctypes.c_ubyte * len(coeffs)).from_buffer(coeffs)
    co = (ctypes.c_ubyte * len(out)).from_buffer(out)
    ok = dll.sm_shamir_eval(ctypes.byref(cs), slen, ctypes.byref(cc), m, n, ctypes.byref(co))
    if not ok:
        secure_zero(out)
        raise ValueError("C11 Shamir 求值失败")
    return out


def c11_shamir_eval_at(xs: bytes, ys_flat: bytearray, m: int, slen: int, target_x: int) -> bytearray:
    dll = _load_secure_mem()
    if dll is None:
        return None
    out = bytearray(slen)
    lock_bytearray(out)
    cx = (ctypes.c_ubyte * m).from_buffer_copy(xs)
    cy = (ctypes.c_ubyte * len(ys_flat)).from_buffer(ys_flat)
    co = (ctypes.c_ubyte * slen).from_buffer(out)
    ok = dll.sm_shamir_eval_at(ctypes.byref(cx), ctypes.byref(cy), m, slen, target_x, ctypes.byref(co))
    if not ok:
        secure_zero(out)
        raise ValueError("C11 Shamir 插值失败（坐标重复或无效）")
    return out


# ======================================================== DPAPI 与安全粉碎
def dpapi_seal(secret: bytearray, entropy: bytes) -> bytes:
    if not _IS_WIN:
        raise OSError("DPAPI 仅支持 Windows")
    n_sec = len(secret)
    in_buf = (ctypes.c_char * n_sec).from_buffer(secret)
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(n_sec, in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    try:
        if not _c32.CryptProtectData(
            ctypes.byref(in_blob), None, ctypes.byref(ent_blob),
            None, None, 0x1, ctypes.byref(out_blob)
        ):
            raise OSError("Windows DPAPI 封装失败")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            dll = _load_secure_mem()
            if dll is not None:
                dll.sm_secure_zero(out_blob.pbData, out_blob.cbData)
            else:
                ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            _k32.LocalFree(out_blob.pbData)
    finally:
        ctypes.memset(ent_buf, 0, len(entropy))


def dpapi_unseal(blob: bytes, entropy: bytes) -> bytearray:
    if not _IS_WIN:
        raise OSError("DPAPI 仅支持 Windows")
    in_buf = ctypes.create_string_buffer(blob, len(blob))
    ent_buf = ctypes.create_string_buffer(entropy, len(entropy))
    in_blob = _DATA_BLOB(len(blob), in_buf)
    ent_blob = _DATA_BLOB(len(entropy), ent_buf)
    out_blob = _DATA_BLOB()
    try:
        if not _c32.CryptUnprotectData(
            ctypes.byref(in_blob), None, ctypes.byref(ent_blob),
            None, None, 0x1, ctypes.byref(out_blob)
        ):
            raise PermissionError("当前电脑或 Windows 账户无权解封此文件（该文件已绑定加密时的本机账户）")
        try:
            res = bytearray(ctypes.string_at(out_blob.pbData, out_blob.cbData))
            lock_bytearray(res)
            return res
        finally:
            dll = _load_secure_mem()
            if dll is not None:
                dll.sm_secure_zero(out_blob.pbData, out_blob.cbData)
            else:
                ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            _k32.LocalFree(out_blob.pbData)
    finally:
        ctypes.memset(in_buf, 0, len(blob))
        ctypes.memset(ent_buf, 0, len(entropy))


def shred_file(path: str, passes: int = 3):
    """
    多轮覆写 + 截断为 0 + 随机重命名后删除。
    返回 (ok: bool, err_msg: str)，绝不静默掩盖粉碎失败。
    """
    if not path or not os.path.exists(path):
        return True, ""
    try:
        size = os.path.getsize(path)
        block = 1024 * 1024
        with open(path, "r+b", buffering=0) as f:
            for p in range(max(1, passes)):
                f.seek(0)
                rem = size
                while rem > 0:
                    n = min(block, rem)
                    if p == 0 and passes >= 3:
                        f.write(b"\x00" * n)
                    elif p == 1 and passes >= 3:
                        f.write(b"\xff" * n)
                    else:
                        f.write(secrets.token_bytes(n))
                    rem -= n
                f.flush()
                os.fsync(f.fileno())
            f.seek(0)
            f.truncate(0)
            f.flush()
            os.fsync(f.fileno())
        scrub_name = os.path.join(os.path.dirname(os.path.abspath(path)), secrets.token_hex(12) + ".tmp")
        try:
            os.replace(path, scrub_name)
            os.remove(scrub_name)
        except OSError:
            os.remove(path)
        return True, ""
    except OSError as e:
        return False, f"无法彻底粉碎文件（可能正被其他程序占用或无权限）：{e.strerror or e}"
