"""
将 SecureFile v5 (Security MAX) 的全部 8 个源码模块通过 Cython + MinGW-w64 GCC
AOT 编译为去除符号表与文档字符串的原生 x86-64 机器码 (.pyd)，
再打包为单文件 SecureFile.exe，确保最终产物不含任何业务或加密逻辑的 .py 源码与 .pyc 字节码。
"""

import os
import shutil
import subprocess
import sys
import sysconfig

from Cython.Build import cythonize
from Cython.Compiler import Options

ROOT = os.path.dirname(os.path.abspath(__file__))
STAGE = os.path.join(ROOT, "build_native_stage")
DIST = os.path.join(ROOT, "dist")
GCC = r"C:\mingw64\bin\gcc.exe"
OBJDUMP = r"C:\mingw64\bin\objdump.exe"

MODULES = [
    ("legacy.py", "legacy"),
    ("legacy_v3.py", "legacy_v3"),
    ("legacy_v4.py", "legacy_v4"),
    ("win_security.py", "win_security"),
    ("shamir_split.py", "shamir_split"),
    ("pqc_keys.py", "pqc_keys"),
    ("crypto_core.py", "crypto_core"),
    ("app.py", "app_native"),
]

HIDDEN_IMPORTS = [
    "tkinter",
    "tkinter.ttk",
    "tkinter.filedialog",
    "tkinter.messagebox",
    "queue",
    "threading",
    "hashlib",
    "hmac",
    "secrets",
    "struct",
    "ctypes",
    "ctypes.wintypes",
    "math",
    "re",
    "shutil",
    "tempfile",
    "argon2",
    "argon2.low_level",
    "_argon2_cffi_bindings",
    "cryptography",
    "cryptography.exceptions",
    "cryptography.hazmat.primitives.hashes",
    "cryptography.hazmat.primitives.kdf.hkdf",
    "cryptography.hazmat.primitives.kdf.scrypt",
    "cryptography.hazmat.primitives.kdf.pbkdf2",
    "cryptography.hazmat.primitives.ciphers",
    "cryptography.hazmat.primitives.ciphers.algorithms",
    "cryptography.hazmat.primitives.ciphers.modes",
    "cryptography.hazmat.primitives.ciphers.aead",
    "cryptography.hazmat.decrepit.ciphers.algorithms",
    "cryptography.hazmat.decrepit.ciphers.modes",
    "cryptography.hazmat.primitives.asymmetric.mlkem",
    "cryptography.hazmat.primitives.asymmetric.x25519",
    "cryptography.hazmat.primitives.asymmetric.ed25519",
]


def compile_to_pyd():
    if os.path.exists(STAGE):
        shutil.rmtree(STAGE)
    os.makedirs(STAGE, exist_ok=True)

    Options.docstrings = False
    Options.embed_pos_in_docstring = False

    py_inc = sysconfig.get_paths()["include"]
    py_dll = os.path.join(sys.base_prefix, f"python{sys.version_info.major}{sys.version_info.minor}.dll")
    if not os.path.isfile(py_dll):
        raise FileNotFoundError(f"未找到 Python DLL: {py_dll}")

    pyd_files = []
    for src_name, mod_name in MODULES:
        staged_py = os.path.join(STAGE, f"{mod_name}.py")
        shutil.copy2(os.path.join(ROOT, src_name), staged_py)

        cythonize(
            [staged_py],
            compiler_directives={
                "language_level": "3",
                "emit_code_comments": False,
                "embedsignature": False,
                "always_allow_keywords": True,
            },
            quiet=False,
        )

        c_file = os.path.join(STAGE, f"{mod_name}.c")
        pyd_file = os.path.join(STAGE, f"{mod_name}.pyd")
        cmd = [
            GCC,
            "-shared",
            "-O2",
            "-s",
            "-static-libgcc",
            "-DMS_WIN64",
            f"-I{py_inc}",
            c_file,
            py_dll,
            "-o",
            pyd_file,
        ]
        print("Compiling:", mod_name)
        subprocess.check_call(cmd)

        os.remove(staged_py)
        os.remove(c_file)
        pyd_files.append(pyd_file)

        if os.path.isfile(OBJDUMP):
            out = subprocess.check_output([OBJDUMP, "-p", pyd_file], text=True, errors="ignore")
            dlls = [ln.strip() for ln in out.splitlines() if "DLL Name:" in ln]
            print(f"  {mod_name}.pyd imports -> {dlls}")

    return pyd_files


def package_exe(pyd_files):
    boot_py = os.path.join(STAGE, "boot.py")
    with open(boot_py, "w", encoding="utf-8") as f:
        f.write("import app_native\napp_native.run()\n")

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        "SecureFile",
        "--distpath",
        DIST,
        "--workpath",
        os.path.join(STAGE, "pyi_work"),
        "--specpath",
        STAGE,
        "--paths",
        STAGE,
        "--exclude-module",
        "app",
        "--exclude-module",
        "test_core",
        "--exclude-module",
        "build_native",
        "--collect-submodules",
        "Crypto.Cipher",
        "--collect-binaries",
        "Crypto",
    ]
    for hi in HIDDEN_IMPORTS:
        cmd.extend(["--hidden-import", hi])
    for pyd in pyd_files:
        cmd.extend(["--add-binary", f"{pyd};."])
    cmd.append(boot_py)

    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    print("Packaging standalone SecureFile.exe ...")
    subprocess.check_call(cmd, cwd=STAGE, env=env)


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "all"
    if mode == "package_only":
        pyds = [os.path.join(STAGE, f"{mod_name}.pyd") for _, mod_name in MODULES]
        package_exe(pyds)
    else:
        pyds = compile_to_pyd()
        if mode == "all":
            package_exe(pyds)
            shutil.rmtree(STAGE, ignore_errors=True)
    print("DONE.")
