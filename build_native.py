"""
SecureFile v6 Sovereign MAX 可复现双引擎原生构建脚本
========================================================
支持一键构建并校验两个版本产物（全部业务与密码模块均 AOT 编译为去符号原生机器码）：
  --variant a   构建 Plan A (C11 物理锁页微核 secure_mem.dll + OpenSSL/Rust cryptography + Cython .pyd)
                -> dist/SecureFile-v6.0.a.exe
  --variant b   构建 Plan B (纯 Rust PyO3 核心 securefile_rust.pyd + C11 微核 + Cython .pyd)
                -> dist/SecureFile-v6.0.b.exe (同时同步更新本地默认 dist/SecureFile.exe)
  --variant all (默认) 同时构建 v6.0.a 与 v6.0.b，更新 dist/SecureFile.exe，并生成 dist/BUILD_MANIFEST.json
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import sysconfig
from datetime import datetime, timezone

from Cython.Build import cythonize
from Cython.Compiler import Options

ROOT = os.path.dirname(os.path.abspath(__file__))
STAGE = os.path.join(ROOT, "build_native_stage")
DIST = os.path.join(ROOT, "dist")
RUST_DIR = os.path.join(ROOT, "rust_core")
GCC = r"C:\mingw64\bin\gcc.exe"
OBJDUMP = r"C:\mingw64\bin\objdump.exe"

MODULES = [
    ("legacy.py", "legacy"),
    ("legacy_v3.py", "legacy_v3"),
    ("legacy_v4.py", "legacy_v4"),
    ("legacy_v5.py", "legacy_v5"),
    ("win_security.py", "win_security"),
    ("shamir_split.py", "shamir_split"),
    ("pqc_keys.py", "pqc_keys"),
    ("crypto_core.py", "crypto_core"),
    ("app.py", "app_native"),
]

GCC_HARDENED_FLAGS = [
    "-shared",
    "-O2",
    "-s",
    "-static-libgcc",
    "-fno-ident",
    "-Wl,--nxcompat",
    "-Wl,--dynamicbase",
    "-Wl,--high-entropy-va",
    "-Wl,--no-insert-timestamp",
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
    "cryptography.hazmat.primitives.padding",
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
    "cryptography.hazmat.primitives.asymmetric.mldsa",
    "cryptography.hazmat.primitives.asymmetric.x25519",
    "cryptography.hazmat.primitives.asymmetric.ed25519",
]


def _file_hashes(path: str) -> dict:
    h256 = hashlib.sha256()
    h3 = hashlib.sha3_256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1024 * 1024), b""):
            h256.update(blk)
            h3.update(blk)
    return {
        "size_bytes": os.path.getsize(path),
        "sha256": h256.hexdigest(),
        "sha3_256": h3.hexdigest(),
    }


def _cmd_version(args, env=None) -> str:
    try:
        out = subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, env=env)
        return out.splitlines()[0].strip()
    except Exception:
        return "unknown"


def _rust_env() -> dict:
    env = os.environ.copy()
    cargo_bin = os.path.join(os.path.expanduser("~"), ".cargo", "bin")
    parts = [p for p in env.get("PATH", "").split(os.pathsep) if p and "mingw64" not in p.lower()]
    env["PATH"] = cargo_bin + os.pathsep + os.pathsep.join(parts)
    env["PYO3_PYTHON"] = sys.executable
    env["RUSTFLAGS"] = "-C link-self-contained=yes"
    env.pop("PYTHONPATH", None)
    return env


def compile_c11_microkernel(out_dll: str):
    src_c = os.path.join(ROOT, "secure_mem.c")
    cmd = [GCC, *GCC_HARDENED_FLAGS, src_c, "-o", out_dll]
    print("Compiling C11 microkernel ->", os.path.basename(out_dll))
    subprocess.check_call(cmd)
    shutil.copy2(out_dll, os.path.join(ROOT, "secure_mem.dll"))
    if os.path.isfile(OBJDUMP):
        out = subprocess.check_output([OBJDUMP, "-p", out_dll], text=True, errors="ignore")
        dlls = [ln.strip() for ln in out.splitlines() if "DLL Name:" in ln]
        print(f"  secure_mem.dll imports -> {dlls}")


def compile_rust_core(out_pyd: str):
    env = _rust_env()
    cargo_exe = os.path.join(os.path.expanduser("~"), ".cargo", "bin", "cargo.exe")
    if not os.path.isfile(cargo_exe):
        cargo_exe = shutil.which("cargo", path=env["PATH"]) or "cargo"
    cmd = [cargo_exe, "build", "--release", "--target", "x86_64-pc-windows-gnu", "--locked"]
    print("Compiling Plan B pure Rust PyO3 core (securefile_rust.pyd)...")
    subprocess.check_call(cmd, cwd=RUST_DIR, env=env)
    built_dll = os.path.join(RUST_DIR, "target", "x86_64-pc-windows-gnu", "release", "securefile_rust.dll")
    if not os.path.isfile(built_dll):
        raise FileNotFoundError(f"Rust 产物未生成: {built_dll}")
    shutil.copy2(built_dll, out_pyd)
    shutil.copy2(built_dll, os.path.join(ROOT, "securefile_rust.pyd"))
    if os.path.isfile(OBJDUMP):
        out = subprocess.check_output([OBJDUMP, "-p", out_pyd], text=True, errors="ignore")
        dlls = [ln.strip() for ln in out.splitlines() if "DLL Name:" in ln]
        print(f"  securefile_rust.pyd imports -> {dlls}")


def compile_cython_modules(stage_dir: str):
    Options.docstrings = False
    Options.embed_pos_in_docstring = False

    py_inc = sysconfig.get_paths()["include"]
    py_dll = os.path.join(sys.base_prefix, f"python{sys.version_info.major}{sys.version_info.minor}.dll")
    if not os.path.isfile(py_dll):
        raise FileNotFoundError(f"未找到 Python DLL: {py_dll}")

    pyd_files = []
    for src_name, mod_name in MODULES:
        staged_py = os.path.join(stage_dir, f"{mod_name}.py")
        shutil.copy2(os.path.join(ROOT, src_name), staged_py)

        cythonize(
            [staged_py],
            compiler_directives={
                "language_level": "3",
                "annotation_typing": False,
                "emit_code_comments": False,
                "embedsignature": False,
                "always_allow_keywords": True,
            },
            quiet=True,
        )

        c_file = os.path.join(stage_dir, f"{mod_name}.c")
        pyd_file = os.path.join(stage_dir, f"{mod_name}.pyd")
        cmd = [
            GCC,
            *GCC_HARDENED_FLAGS,
            "-DMS_WIN64",
            f"-I{py_inc}",
            c_file,
            py_dll,
            "-o",
            pyd_file,
        ]
        print("Compiling Cython AOT:", mod_name)
        subprocess.check_call(cmd)

        os.remove(staged_py)
        os.remove(c_file)
        pyd_files.append(pyd_file)

    return pyd_files


def package_variant(variant: str, stage_dir: str, pyd_files: list, dll_path: str, rust_pyd: str = None) -> str:
    exe_name = f"SecureFile-v6.0.{variant}"
    boot_py = os.path.join(stage_dir, f"boot_{variant}.py")
    with open(boot_py, "w", encoding="utf-8") as f:
        f.write("import app_native\napp_native.run()\n")

    work_dir = os.path.join(stage_dir, f"pyi_work_{variant}")
    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--name",
        exe_name,
        "--distpath",
        DIST,
        "--workpath",
        work_dir,
        "--specpath",
        stage_dir,
        "--paths",
        stage_dir,
        "--exclude-module",
        "app",
        "--exclude-module",
        "test_core",
        "--exclude-module",
        "test_vectors_legacy",
        "--exclude-module",
        "build_native",
        "--collect-submodules",
        "Crypto.Cipher",
        "--collect-binaries",
        "Crypto",
    ]
    if variant == "a":
        cmd.extend(["--exclude-module", "securefile_rust"])
    for hi in HIDDEN_IMPORTS:
        cmd.extend(["--hidden-import", hi])
    for pyd in pyd_files:
        cmd.extend(["--add-binary", f"{pyd};."])
    cmd.extend(["--add-binary", f"{dll_path};."])
    if variant == "b" and rust_pyd:
        cmd.extend(["--add-binary", f"{rust_pyd};."])
    cmd.append(boot_py)

    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONHASHSEED"] = "0"
    print(f"\nPackaging standalone {exe_name}.exe (variant={variant.upper()}) ...")
    subprocess.check_call(cmd, cwd=stage_dir, env=env)
    return os.path.join(DIST, f"{exe_name}.exe")


def write_manifest(built: dict):
    rust_env = _rust_env()
    cargo_bin = os.path.join(os.path.expanduser("~"), ".cargo", "bin")
    rustc_exe = os.path.join(cargo_bin, "rustc.exe")
    cargo_exe = os.path.join(cargo_bin, "cargo.exe")
    manifest = {
        "project": "SecureFile",
        "version": "6.0",
        "built_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "toolchain": {
            "python": sys.version.split()[0],
            "gcc": _cmd_version([GCC, "--version"]),
            "rustc": _cmd_version([rustc_exe if os.path.isfile(rustc_exe) else "rustc", "--version"], env=rust_env),
            "cargo": _cmd_version([cargo_exe if os.path.isfile(cargo_exe) else "cargo", "--version"], env=rust_env),
        },
        "artifacts": {},
    }
    for label, path in built.items():
        if os.path.isfile(path):
            manifest["artifacts"][label] = {
                "filename": os.path.basename(path),
                **_file_hashes(path),
            }
    mpath = os.path.join(DIST, "BUILD_MANIFEST.json")
    with open(mpath, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)
    print("\nWrote reproducible build manifest:", mpath)
    print(json.dumps(manifest, indent=2, ensure_ascii=False))


def main():
    parser = argparse.ArgumentParser(description="SecureFile v6 Sovereign MAX 原生构建器")
    parser.add_argument("--variant", choices=["a", "b", "all"], default="all",
                        help="构建变体: a=Plan A (C11+OpenSSL), b=Plan B (纯Rust PyO3), all=两者全部构建")
    args = parser.parse_args()

    os.makedirs(DIST, exist_ok=True)
    if os.path.exists(STAGE):
        shutil.rmtree(STAGE)
    os.makedirs(STAGE, exist_ok=True)

    built = {}
    try:
        dll_path = os.path.join(STAGE, "secure_mem.dll")
        compile_c11_microkernel(dll_path)
        pyd_files = compile_cython_modules(STAGE)

        if args.variant in ("a", "all"):
            exe_a = package_variant("a", STAGE, pyd_files, dll_path, rust_pyd=None)
            built["v6.0.a"] = exe_a

        if args.variant in ("b", "all"):
            rust_pyd = os.path.join(STAGE, "securefile_rust.pyd")
            compile_rust_core(rust_pyd)
            exe_b = package_variant("b", STAGE, pyd_files, dll_path, rust_pyd=rust_pyd)
            built["v6.0.b"] = exe_b
            default_exe = os.path.join(DIST, "SecureFile.exe")
            shutil.copy2(exe_b, default_exe)
            built["default"] = default_exe
        elif args.variant == "a":
            default_exe = os.path.join(DIST, "SecureFile.exe")
            shutil.copy2(built["v6.0.a"], default_exe)
            built["default"] = default_exe

        write_manifest(built)
    finally:
        shutil.rmtree(STAGE, ignore_errors=True)
    print("\nALL BUILDS DONE.")


if __name__ == "__main__":
    main()
