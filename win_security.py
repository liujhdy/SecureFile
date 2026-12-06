"""
Windows 系统级安全加固模块 (v5)
  - 进程缓解策略（防 DLL 劫持 PreferSystem32Images、安全 DLL 搜索路径、禁崩溃转储弹窗）
  - 进程内核对象 DACL 收紧（剥离 PROCESS_VM_READ / VM_WRITE / CREATE_THREAD，阻断同账户跨进程读内存）
  - 反调试器检测（IsDebuggerPresent + CheckRemoteDebuggerPresent）
  - 窗口防截屏/防录屏（SetWindowDisplayAffinity WDA_EXCLUDEFROMCAPTURE）
  - 敏感缓冲区物理内存锁定与确定性清零（VirtualLock + memset + VirtualUnlock）
  - 本机当前账户硬件/凭据绑定（Windows DPAPI CryptProtectData / CryptUnprotectData）
  - 可执行文件 SHA3-256 自校验指纹
  - 多轮覆盖 + 随机改名粉碎原明文文件
"""

import ctypes
from ctypes import wintypes
import hashlib
import os
import secrets
import sys

_IS_WIN = os.name == "nt"
if _IS_WIN:
    _k32 = ctypes.windll.kernel32
    _u32 = ctypes.windll.user32
    _c32 = ctypes.windll.crypt32
    _a32 = ctypes.windll.advapi32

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

    _k32.IsDebuggerPresent.argtypes = []
    _k32.IsDebuggerPresent.restype = wintypes.BOOL

    _k32.CheckRemoteDebuggerPresent.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    _k32.CheckRemoteDebuggerPresent.restype = wintypes.BOOL

    _a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.ULONG),
    ]
    _a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    _a32.SetKernelObjectSecurity.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p]
    _a32.SetKernelObjectSecurity.restype = wintypes.BOOL
else:
    _k32 = _u32 = _c32 = _a32 = None


class _IMG_LOAD_POLICY(ctypes.Structure):
    _fields_ = [("Flags", wintypes.DWORD)]


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def harden_process_dacl() -> bool:
    """收紧当前进程内核对象的 DACL，剥离 VM_READ/VM_WRITE/VM_OPERATION/CREATE_THREAD 权限。"""
    if not _IS_WIN:
        return False
    hp = None
    sd = ctypes.c_void_p()
    try:
        pid = _k32.GetCurrentProcessId()
        # WRITE_DAC = 0x00040000
        hp = _k32.OpenProcess(0x00040000, False, pid)
        if not hp:
            return False
        # 0x101401 = SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_QUERY_INFORMATION | PROCESS_TERMINATE
        sddl = "D:P(A;;0x101401;;;SY)(A;;0x101401;;;IU)"
        if not _a32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None):
            return False
        # DACL_SECURITY_INFORMATION = 0x00000004
        return bool(_a32.SetKernelObjectSecurity(hp, 0x00000004, sd))
    except Exception:
        return False
    finally:
        if sd.value:
            _k32.LocalFree(sd.value)
        if hp:
            _k32.CloseHandle(hp)


def is_debugger_attached() -> bool:
    """检测当前进程是否被用户态或远程调试器附加。"""
    if not _IS_WIN:
        return False
    try:
        if _k32.IsDebuggerPresent():
            return True
        rem_dbg = wintypes.BOOL(False)
        if _k32.CheckRemoteDebuggerPresent(_k32.GetCurrentProcess(), ctypes.byref(rem_dbg)):
            if rem_dbg.value:
                return True
    except Exception:
        pass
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
    """启用进程级安全缓解措施，返回各项启用状态。"""
    status = {
        "error_mode": False,
        "safe_dll_search": False,
        "prefer_system32": False,
        "dacl_locked": False,
    }
    if not _IS_WIN:
        return status
    try:
        # SEM_FAILCRITICALERRORS(0x1) | SEM_NOGPFAULTERRORBOX(0x2) | SEM_NOOPENFILEERRORBOX(0x8000)
        _k32.SetErrorMode(0x0001 | 0x0002 | 0x8000)
        status["error_mode"] = True
    except Exception:
        pass
    try:
        # BASE_SEARCH_PATH_ENABLE_SAFE_SEARCHMODE(0x1) | BASE_SEARCH_PATH_PERMANENT(0x8000)
        status["safe_dll_search"] = bool(_k32.SetSearchPathMode(0x0001 | 0x8000))
    except Exception:
        pass
    try:
        # ProcessImageLoadPolicy = 10, PreferSystem32Images = 0x4
        pol = _IMG_LOAD_POLICY(0x4)
        status["prefer_system32"] = bool(
            _k32.SetProcessMitigationPolicy(10, ctypes.byref(pol), ctypes.sizeof(pol))
        )
    except Exception:
        pass
    status["dacl_locked"] = harden_process_dacl()
    return status


def set_anti_capture(tk_root, enabled: bool = True) -> bool:
    """设置窗口防截屏/防录屏（截图、录屏、远程桌面抓屏均显示黑屏/透明）。"""
    if not _IS_WIN:
        return False
    try:
        tk_root.update_idletasks()
        wid = tk_root.winfo_id()
        hwnd = _u32.GetParent(wid) or wid
        if not enabled:
            return bool(_u32.SetWindowDisplayAffinity(wintypes.HWND(hwnd), wintypes.DWORD(0)))
        # WDA_EXCLUDEFROMCAPTURE = 0x11 (Win10 2004+)，回退 WDA_MONITOR = 0x01
        if _u32.SetWindowDisplayAffinity(wintypes.HWND(hwnd), wintypes.DWORD(0x00000011)):
            return True
        return bool(_u32.SetWindowDisplayAffinity(wintypes.HWND(hwnd), wintypes.DWORD(0x00000001)))
    except Exception:
        return False


def lock_bytearray(buf: bytearray) -> bool:
    """将 bytearray 锁定在物理内存中，尽量避免被换出到 pagefile.sys。"""
    if not _IS_WIN or not isinstance(buf, bytearray) or len(buf) == 0:
        return False
    try:
        cbuf = (ctypes.c_char * len(buf)).from_buffer(buf)
        return bool(_k32.VirtualLock(ctypes.byref(cbuf), ctypes.c_size_t(len(buf))))
    except Exception:
        return False


def secure_zero(buf) -> None:
    """原地清零敏感 bytearray 并解锁物理内存页。"""
    if not isinstance(buf, bytearray) or len(buf) == 0:
        return
    n = len(buf)
    try:
        cbuf = (ctypes.c_char * n).from_buffer(buf)
        ctypes.memset(ctypes.byref(cbuf), 0, n)
        if _IS_WIN:
            _k32.VirtualUnlock(ctypes.byref(cbuf), ctypes.c_size_t(n))
    except Exception:
        for i in range(n):
            buf[i] = 0


def make_locked(data: bytes) -> bytearray:
    """复制为锁定在物理内存中的可变 bytearray。"""
    b = bytearray(data)
    lock_bytearray(b)
    return b


def dpapi_seal(secret: bytearray, entropy: bytes) -> bytes:
    """使用当前 Windows 账户 DPAPI 加密本机绑定密钥。"""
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
            ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            _k32.LocalFree(out_blob.pbData)
    finally:
        ctypes.memset(ent_buf, 0, len(entropy))


def dpapi_unseal(blob: bytes, entropy: bytes) -> bytearray:
    """解封当前 Windows 账户 DPAPI 密钥，非本机或非原账户将直接失败。"""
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
            ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            _k32.LocalFree(out_blob.pbData)
    finally:
        ctypes.memset(in_buf, 0, len(blob))
        ctypes.memset(ent_buf, 0, len(entropy))


def shred_file(path: str, passes: int = 3) -> None:
    """多轮随机/定值覆写 + 截断为 0 + 随机重命名目录项后再删除。"""
    if not path or not os.path.exists(path):
        return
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
    except OSError:
        try:
            os.remove(path)
        except OSError:
            pass
