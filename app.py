"""SecureFile 文件加解密客户端 v6（Sovereign MAX · 双引擎 Windows 加固版）"""

import math
import os
import queue
import re
import secrets
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import crypto_core as cc
import pqc_keys
import shamir_split
import win_security as ws

APP_TITLE = "SecureFile Sovereign MAX 客户端 v6"
FONT = "Microsoft YaHei UI"
IDLE_CLEAR_MS = 180_000

_WIN_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_SYS_RNG = secrets.SystemRandom()

_GEN_ALPHABET = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+?~"
_GEN_READABLE = "abcdefghijkmnopqrstuvwxyz23456789"

# 清洗全部 C0/C1 控制字符、Windows 非法字符、Unicode 双向欺骗字符与零宽字符
_UNSAFE_NAME_RE = re.compile(
    r'[\x00-\x1f\x7f-\x9f<>:"/\\|?*\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]'
)


def sanitize_filename(name: str) -> str:
    """严格清洗容器内嵌入的文件名，防止路径穿越、保留设备名、零宽及 Unicode 双向欺骗。"""
    if not name:
        return ""
    base = name.replace("\\", "/").split("/")[-1]
    base = _UNSAFE_NAME_RE.sub("_", base).strip(" .")
    if not base or base in (".", ".."):
        return ""
    stem = base.split(".")[0].upper()
    if stem in _WIN_RESERVED:
        base = "_" + base
    return base[:180]


def estimate_entropy_bits(pw: str) -> float:
    """计算密码近似信息熵（bits），对重复字符与单一字符集做惩罚。"""
    if not pw:
        return 0.0
    pool = 0
    if any(c.islower() for c in pw):
        pool += 26
    if any(c.isupper() for c in pw):
        pool += 26
    if any(c.isdigit() for c in pw):
        pool += 10
    if any(not c.isalnum() and ord(c) < 128 for c in pw):
        pool += 32
    if any(ord(c) >= 128 for c in pw):
        pool += 64
    pool = max(pool, 10)
    unique_ratio = min(1.0, len(set(pw)) / max(1, len(pw) * 0.75))
    return len(pw) * math.log2(pool) * (0.4 + 0.6 * unique_ratio)


def password_strength(pw: str):
    bits = estimate_entropy_bits(pw)
    if bits < 45:
        return f"极弱 ({bits:.0f} bits)", "#d9534f"
    if bits < 70:
        return f"中 ({bits:.0f} bits)", "#f0ad4e"
    if bits < 105:
        return f"强 ({bits:.0f} bits)", "#5cb85c"
    return f"极强 MAX ({bits:.0f} bits)", "#1b5e20"


def fmt_time(s):
    if s < 60:
        return f"{s:.0f} 秒"
    return f"{int(s // 60)} 分 {int(s % 60)} 秒"


def _bucket_bytes_from_label(label: str) -> int:
    for lbl, sz in cc.STEALTH_BUCKETS:
        if lbl == label:
            return sz
    return 0


class SecureKeypad(tk.Toplevel):
    """随机排布屏幕软键盘：防物理键盘钩子记录器与固定坐标点击侧信道，继承防截屏保护。"""

    LOWER = list("abcdefghijklmnopqrstuvwxyz")
    UPPER = list("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    DIGITS = list("0123456789")
    SYMBOLS = list("!@#$%^&*()-_=+[]{};:,.<>/?~")

    def __init__(self, master, target_entries, anti_capture: bool = True, on_change=None):
        super().__init__(master)
        self.title("⌨ 安全随机软键盘（防物理键盘记录）")
        self.resizable(False, False)
        self.transient(master)
        self.target_entries = target_entries
        self.active_idx = 0
        self.upper = False
        self.shuffle_each = tk.BooleanVar(value=False)
        self.on_change = on_change

        top = ttk.Frame(self, padding=10)
        top.pack(fill="both", expand=True)

        bar = ttk.Frame(top)
        bar.pack(fill="x", pady=(0, 6))
        if len(target_entries) > 1:
            ttk.Label(bar, text="输入目标：").pack(side="left")
            self.target_var = tk.IntVar(value=0)
            for idx, (lbl, _) in enumerate(target_entries):
                ttk.Radiobutton(
                    bar, text=lbl, value=idx, variable=self.target_var,
                    command=self._sync_target
                ).pack(side="left", padx=4)
        ttk.Checkbutton(bar, text="每次点击后自动重排按键", variable=self.shuffle_each).pack(side="right")

        self.grid_frame = ttk.Frame(top)
        self.grid_frame.pack()

        ctrl = ttk.Frame(top)
        ctrl.pack(fill="x", pady=(8, 0))
        ttk.Button(ctrl, text="⇧ 切换大小写", command=self._toggle_case).pack(side="left", padx=2)
        ttk.Button(ctrl, text="🔀 立即重排", command=self._render_keys).pack(side="left", padx=2)
        ttk.Button(ctrl, text="⌫ 退格", command=self._backspace).pack(side="left", padx=2)
        ttk.Button(ctrl, text="清空", command=self._clear).pack(side="left", padx=2)
        ttk.Button(ctrl, text="完成", command=self.destroy).pack(side="right", padx=2)

        self._render_keys()
        self.update_idletasks()
        ws.set_anti_capture(self, anti_capture)
        self.grab_set()

    def _sync_target(self):
        self.active_idx = self.target_var.get()

    def _entry(self):
        return self.target_entries[self.active_idx][1]

    def _toggle_case(self):
        self.upper = not self.upper
        self._render_keys()

    def _press(self, ch: str):
        self._entry().insert("end", ch)
        if self.on_change:
            self.on_change()
        if self.shuffle_each.get():
            self._render_keys()

    def _backspace(self):
        e = self._entry()
        cur = e.get()
        if cur:
            e.delete(len(cur) - 1, "end")
            if self.on_change:
                self.on_change()

    def _clear(self):
        self._entry().delete(0, "end")
        if self.on_change:
            self.on_change()

    def _render_keys(self):
        for child in self.grid_frame.winfo_children():
            child.destroy()
        letters = list(self.UPPER if self.upper else self.LOWER)
        digits = list(self.DIGITS)
        syms = list(self.SYMBOLS)
        _SYS_RNG.shuffle(letters)
        _SYS_RNG.shuffle(digits)
        _SYS_RNG.shuffle(syms)
        pool = digits + letters + syms
        cols = 11
        for idx, ch in enumerate(pool):
            r, c = divmod(idx, cols)
            ttk.Button(self.grid_frame, text=ch, width=4, command=lambda x=ch: self._press(x)).grid(
                row=r, column=c, padx=2, pady=2
            )


class PassphraseDialog(tk.Toplevel):
    """高熵密码生成器：生成 150~185+ bits 密码，直接注入输入框而不经过系统剪贴板。"""

    def __init__(self, master, target_entries, anti_capture: bool = True, on_fill=None):
        super().__init__(master)
        self.title("🎲 高熵密码生成器（禁止剪贴板复制）")
        self.resizable(False, False)
        self.transient(master)
        self.target_entries = target_entries
        self.on_fill = on_fill

        f = ttk.Frame(self, padding=14)
        f.pack(fill="both", expand=True)

        self.mode = tk.StringVar(value="full")
        row = ttk.Frame(f)
        row.pack(fill="x", pady=(0, 6))
        ttk.Radiobutton(row, text="28位 全符号极强随机串 (~170+ bits)", value="full",
                        variable=self.mode, command=self._regen).pack(side="left", padx=(0, 12))
        ttk.Radiobutton(row, text="6段 易记高熵短语 (~150+ bits)", value="phrase",
                        variable=self.mode, command=self._regen).pack(side="left")

        self.val = tk.StringVar()
        ent = ttk.Entry(f, textvariable=self.val, font=("Consolas", 11, "bold"), width=48, state="readonly")
        ent.pack(fill="x", pady=6)
        for seq in ("<<Copy>>", "<<Cut>>", "<Control-c>", "<Control-C>", "<Control-x>", "<Control-X>"):
            ent.bind(seq, lambda e: "break")

        self.lbl_bits = ttk.Label(f, text="", foreground="#1b5e20")
        self.lbl_bits.pack(anchor="w")

        btns = ttk.Frame(f)
        btns.pack(fill="x", pady=(10, 0))
        ttk.Button(btns, text="🔄 重新生成", command=self._regen).pack(side="left")
        ttk.Button(btns, text="✅ 直接填入密码框（不经剪贴板）", command=self._apply).pack(side="right")

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._regen()
        self.update_idletasks()
        ws.set_anti_capture(self, anti_capture)
        self.grab_set()

    def _regen(self):
        if self.mode.get() == "full":
            s = "".join(_SYS_RNG.choice(_GEN_ALPHABET) for _ in range(28))
        else:
            groups = ["".join(_SYS_RNG.choice(_GEN_READABLE) for _ in range(5)) for _ in range(6)]
            s = "-".join(groups)
        self.val.set(s)
        self.lbl_bits.config(
            text=f"估算信息熵：约 {estimate_entropy_bits(s):.0f} bits（请离线纸质抄录并物理保管，切勿手机拍照或联网截屏，关闭即销毁）"
        )

    def _apply(self):
        s = self.val.get()
        for e in self.target_entries:
            e.delete(0, "end")
            e.insert(0, s)
        self.val.set("")
        if self.on_fill:
            self.on_fill()
        self.destroy()

    def _on_close(self):
        self.val.set("")
        self.destroy()


class App(tk.Tk):
    def __init__(self, harden_info: dict):
        super().__init__()
        try:
            from ctypes import windll
            windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
        self.title(APP_TITLE)
        self.geometry("940x920")
        self.minsize(860, 820)

        style = ttk.Style(self)
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("Big.TButton", font=(FONT, 10, "bold"), padding=6)
        style.configure("TLabel", font=(FONT, 9))
        style.configure("TCheckbutton", font=(FONT, 9))
        style.configure("TLabelframe.Label", font=(FONT, 9, "bold"))
        style.configure("Head.TLabel", font=(FONT, 13, "bold"))
        style.configure("Info.TLabel", font=(FONT, 9), foreground="#1565c0")

        self.q = queue.Queue()
        self.busy = False
        self.fail_count = 0
        self.bench = None
        self._idle_job = None
        self.bin_fp = ws.self_binary_fingerprint()
        self.engine_name = cc.get_active_engine()

        hdr = ttk.Frame(self)
        hdr.pack(fill="x", padx=14, pady=(8, 2))
        ttk.Label(hdr, text="🔒 " + APP_TITLE, style="Head.TLabel").pack(side="left")
        self.anti_cap = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            hdr, text="🛡 防截屏/防录屏", variable=self.anti_cap,
            command=self._apply_anti_capture
        ).pack(side="right")

        badges = [
            f"引擎:{self.engine_name}",
            "六算法全认证+双AEAD封口",
            "ML-KEM-1024+ML-DSA-87",
        ]
        if harden_info.get("dacl_locked"):
            badges.append("DACL防内存读取")
        if harden_info.get("workingset_expanded"):
            badges.append("锁页配额已提升")
        badges.append(f"程序SHA3:{self.bin_fp}")
        ttk.Label(self, text=" ｜ ".join(badges), foreground="#1b5e20", font=(FONT, 8)).pack(anchor="w", padx=14)

        self.nb = ttk.Notebook(self)
        self.nb.pack(fill="both", expand=True, padx=12, pady=6)
        self.dec = self._build_dec_tab()
        self.enc = self._build_enc_tab()
        self.den = self._build_deniable_tab()
        self.lab = self._build_keylab_tab()
        self.nb.add(self.dec["frame"], text="  🔓 解密文件  ")
        self.nb.add(self.enc["frame"], text="  🔒 加密文件  ")
        self.nb.add(self.den["frame"], text="  🎭 抗胁迫隐蔽容器  ")
        self.nb.add(self.lab["frame"], text="  ⚛ 密钥工坊（抗量子 v2 & 门限分片 v2）  ")

        self.progress = ttk.Progressbar(self, mode="determinate", maximum=1000)
        self.progress.pack(fill="x", padx=12)
        self.status = ttk.Label(self, text="正在执行全组件固定测试向量上电自检（KAT）与性能基准测试…", foreground="#444")
        self.status.pack(anchor="w", padx=12, pady=(4, 8))

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(150, self._apply_anti_capture)
        threading.Thread(target=self._run_bench, daemon=True).start()
        self.after(100, self._poll)

    # ================================================================ 系统安全控制
    def _apply_anti_capture(self):
        ok = ws.set_anti_capture(self, self.anti_cap.get())
        if self.anti_cap.get() and not ok and os.name == "nt":
            self.status.config(text="提示：当前系统版本未能启用窗口防截屏属性", foreground="#f0ad4e")

    def _protect_pw_entry(self, entry: ttk.Entry):
        for seq in ("<<Copy>>", "<<Cut>>", "<Control-c>", "<Control-C>", "<Control-x>", "<Control-X>"):
            entry.bind(seq, lambda e: "break")
        entry.bind("<KeyRelease>", lambda e: self._reset_idle_timer(), add="+")

    def _reset_idle_timer(self):
        if self._idle_job is not None:
            try:
                self.after_cancel(self._idle_job)
            except Exception:
                pass
        self._idle_job = self.after(IDLE_CLEAR_MS, self._clear_idle_passwords)

    def _wipe_all_password_entries(self) -> bool:
        cleared = False
        pw_keys = ("pw", "pw2", "pqc_pw", "sign_pw", "outer_pw", "inner_pw", "inner_pw2", "kp_pw", "kp_pw2")
        for grp in (self.dec, self.enc, self.den, self.lab):
            for k in pw_keys:
                if k in grp and grp[k].get():
                    grp[k].delete(0, "end")
                    cleared = True
            if "strength" in grp:
                self._update_strength(grp, "pw", "strength")
            if "inner_strength" in grp:
                self._update_strength(grp, "inner_pw", "inner_strength")
        return cleared

    def _clear_idle_passwords(self):
        self._idle_job = None
        if self.busy:
            return
        if self._wipe_all_password_entries():
            self.status.config(text="安全保护：密码输入框闲置超过 3 分钟，已自动清空", foreground="#1565c0")

    def _on_close(self):
        self._wipe_all_password_entries()
        self.destroy()

    def _file_row(self, f, row, label, var, cmd, btn="浏览…"):
        ttk.Label(f, text=label).grid(row=row, column=0, sticky="w", pady=2)
        ent = ttk.Entry(f, textvariable=var)
        ent.grid(row=row, column=1, sticky="ew", padx=6)
        b = ttk.Button(f, text=btn, command=cmd)
        b.grid(row=row, column=2, sticky="ew")
        return ent, b

    # ================================================================ Tab 1: 解密
    def _build_dec_tab(self):
        f = ttk.Frame(self.nb, padding=10)
        f.columnconfigure(1, weight=1)
        w = {
            "frame": f, "in": tk.StringVar(), "out": tk.StringVar(),
            "kf": tk.StringVar(), "shamir_disp": tk.StringVar(), "shamir_list": [],
            "pqc_sec": tk.StringVar(), "verify_pub": tk.StringVar(),
            "stealth_profile": tk.StringVar(value=cc.DEFAULT_STEALTH_PROFILE),
        }
        r = 0
        self._file_row(f, r, "待解密文件：", w["in"], lambda: self._pick_in(w, True)); r += 1
        w["info"] = ttk.Label(f, text="", style="Info.TLabel")
        w["info"].grid(row=r, column=1, columnspan=2, sticky="w", padx=6); r += 1
        w["in"].trace_add("write", lambda *a: self._show_info(w))
        self._file_row(f, r, "输出到：", w["out"], lambda: self._pick_out(w), "另存为…"); r += 1

        ttk.Separator(f).grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1

        ttk.Label(f, text="① 解密主密码：").grid(row=r, column=0, sticky="w", pady=3)
        w["pw"] = ttk.Entry(f, show="●")
        w["pw"].grid(row=r, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["pw"])
        ctrl = ttk.Frame(f)
        ctrl.grid(row=r, column=2, sticky="w")
        w["show"] = tk.BooleanVar(value=False)
        ttk.Checkbutton(ctrl, text="显示", variable=w["show"],
                        command=lambda: self._toggle_show(w, ("pw", "pqc_pw"))).pack(side="left")
        ttk.Button(ctrl, text="⌨ 软键盘", width=8,
                   command=lambda: SecureKeypad(self, [("解密密码", w["pw"])], self.anti_cap.get(),
                                                self._reset_idle_timer)).pack(side="left", padx=(4, 0))
        r += 1

        # 五因素完全独立可选：密钥文件 (.key) 与 Shamir 分片 (.sfshare) 分行
        ttk.Label(f, text="② 离线密钥文件(.key)：").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(f, textvariable=w["kf"]).grid(row=r, column=1, sticky="ew", padx=6)
        kb = ttk.Frame(f)
        kb.grid(row=r, column=2, sticky="ew")
        ttk.Button(kb, text="选择…", width=6, command=lambda: self._pick_kf_only(w)).pack(side="left")
        ttk.Button(kb, text="清空", width=5, command=lambda: w["kf"].set("")).pack(side="left", padx=(2, 0))
        r += 1

        ttk.Label(f, text="③ Shamir 分片(.sfshare)：").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(f, textvariable=w["shamir_disp"], state="readonly").grid(row=r, column=1, sticky="ew", padx=6)
        sb = ttk.Frame(f)
        sb.grid(row=r, column=2, sticky="ew")
        ttk.Button(sb, text="多选…", width=6, command=lambda: self._pick_shares_only(w)).pack(side="left")
        ttk.Button(sb, text="清空", width=5, command=lambda: self._clear_shares(w)).pack(side="left", padx=(2, 0))
        r += 1

        pqc_box = ttk.LabelFrame(f, text=" ④ 混合抗量子私钥解封与双签名校验 (ML-KEM-1024 + ML-DSA-87 + Ed25519) ", padding=6)
        pqc_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=6); r += 1
        pqc_box.columnconfigure(1, weight=1)
        self._file_row(pqc_box, 0, "接收方私钥(.sfsec)：", w["pqc_sec"],
                       lambda: self._pick_any(w["pqc_sec"], "选择接收方私钥", [("抗量子私钥", "*.sfsec"), ("所有文件", "*.*")]))
        ttk.Label(pqc_box, text="私钥密码：").grid(row=1, column=0, sticky="w", pady=3)
        w["pqc_pw"] = ttk.Entry(pqc_box, show="●")
        w["pqc_pw"].grid(row=1, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["pqc_pw"])
        ttk.Button(pqc_box, text="⌨ 软键盘", width=8,
                   command=lambda: SecureKeypad(self, [("私钥密码", w["pqc_pw"])], self.anti_cap.get(),
                                                self._reset_idle_timer)).grid(row=1, column=2, sticky="ew")
        self._file_row(pqc_box, 2, "发送方公钥验签(.sfpub)：", w["verify_pub"],
                       lambda: self._pick_any(w["verify_pub"], "选择发送方公钥", [("抗量子公钥", "*.sfpub"), ("所有文件", "*.*")]))

        st_row = ttk.Frame(f)
        st_row.grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1
        ttk.Label(st_row, text="👻 隐身/抗胁迫容器解密档位（仅解无特征 .dat 容器时生效）：").pack(side="left")
        ttk.Combobox(
            st_row, textvariable=w["stealth_profile"],
            values=list(cc.STEALTH_PROFILES), state="readonly", width=38
        ).pack(side="left", padx=6)

        btn = ttk.Button(f, text="🔓 Pass-1 零落盘预验证并全认证解密", style="Big.TButton",
                         command=self._start_dec)
        btn.grid(row=r, column=0, columnspan=3, pady=12, sticky="ew")
        w["btn"] = btn
        w["pw"].bind("<Return>", lambda e: self._start_dec())
        w["pqc_pw"].bind("<Return>", lambda e: self._start_dec())
        return w

    # ================================================================ Tab 2: 加密
    def _build_enc_tab(self):
        f = ttk.Frame(self.nb, padding=8)
        f.columnconfigure(1, weight=1)
        w = {
            "frame": f, "in": tk.StringVar(), "out": tk.StringVar(),
            "kf": tk.StringVar(), "shamir_disp": tk.StringVar(), "shamir_list": [],
            "pqc_pub": tk.StringVar(), "sign_sec": tk.StringVar(),
            "stealth_profile": tk.StringVar(value=cc.DEFAULT_STEALTH_PROFILE),
            "stealth_bucket": tk.StringVar(value=cc.STEALTH_BUCKETS[0][0]),
        }
        r = 0
        self._file_row(f, r, "原始文件：", w["in"], lambda: self._pick_in(w, False)); r += 1
        w["in"].trace_add("write", lambda *a: self._update_estimate())
        self._file_row(f, r, "输出到：", w["out"], lambda: self._pick_out(w), "另存为…"); r += 1

        ttk.Separator(f).grid(row=r, column=0, columnspan=3, sticky="ew", pady=3); r += 1

        ttk.Label(f, text="① 主密码：").grid(row=r, column=0, sticky="w", pady=2)
        w["pw"] = ttk.Entry(f, show="●")
        w["pw"].grid(row=r, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["pw"])
        pc = ttk.Frame(f)
        pc.grid(row=r, column=2, sticky="w")
        w["show"] = tk.BooleanVar(value=False)
        ttk.Checkbutton(pc, text="显示", variable=w["show"],
                        command=lambda: self._toggle_show(w, ("pw", "pw2", "sign_pw"))).pack(side="left")
        ttk.Button(pc, text="⌨", width=3,
                   command=lambda: SecureKeypad(
                       self, [("主密码", w["pw"]), ("确认密码", w["pw2"])], self.anti_cap.get(),
                       lambda: (self._update_strength(w, "pw", "strength"), self._reset_idle_timer())
                   )).pack(side="left", padx=2)
        ttk.Button(pc, text="🎲 生成口令",
                   command=lambda: PassphraseDialog(
                       self, [w["pw"], w["pw2"]], self.anti_cap.get(),
                       lambda: (self._update_strength(w, "pw", "strength"), self._reset_idle_timer())
                   )).pack(side="left")
        r += 1

        ttk.Label(f, text="确认密码：").grid(row=r, column=0, sticky="w", pady=2)
        w["pw2"] = ttk.Entry(f, show="●")
        w["pw2"].grid(row=r, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["pw2"])
        w["strength"] = ttk.Label(f, text="强度：-")
        w["strength"].grid(row=r, column=2, sticky="w"); r += 1
        w["pw"].bind("<KeyRelease>", lambda e: self._update_strength(w, "pw", "strength"), add="+")

        # ② 离线密钥文件 + ③ Shamir 门限分片（独立分行，可全部同时叠加）
        ttk.Label(f, text="② 离线密钥文件(.key)：").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(f, textvariable=w["kf"]).grid(row=r, column=1, sticky="ew", padx=6)
        kb = ttk.Frame(f)
        kb.grid(row=r, column=2, sticky="ew")
        ttk.Button(kb, text="选文件…", width=7, command=lambda: self._pick_kf_only(w)).pack(side="left")
        ttk.Button(kb, text="生成", width=5, command=lambda: self._gen_kf(w)).pack(side="left", padx=2)
        ttk.Button(kb, text="清空", width=4, command=lambda: w["kf"].set("")).pack(side="left")
        r += 1

        ttk.Label(f, text="③ Shamir 分片(.sfshare)：").grid(row=r, column=0, sticky="w", pady=2)
        ttk.Entry(f, textvariable=w["shamir_disp"], state="readonly").grid(row=r, column=1, sticky="ew", padx=6)
        sb = ttk.Frame(f)
        sb.grid(row=r, column=2, sticky="ew")
        ttk.Button(sb, text="多选分片…", width=9, command=lambda: self._pick_shares_only(w)).pack(side="left")
        ttk.Button(sb, text="清空", width=5, command=lambda: self._clear_shares(w)).pack(side="left", padx=(2, 0))
        r += 1

        pqc_box = ttk.LabelFrame(f, text=" ④ 可选：混合抗量子封装 (ML-KEM-1024+X25519) 与混合双签名 (Ed25519+ML-DSA-87) ", padding=4)
        pqc_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=3); r += 1
        pqc_box.columnconfigure(1, weight=1)
        w["pqc_pub_ent"], w["pqc_pub_btn"] = self._file_row(
            pqc_box, 0, "接收方公钥(.sfpub v2)：", w["pqc_pub"],
            lambda: self._pick_any(w["pqc_pub"], "选择接收方公钥", [("抗量子公钥", "*.sfpub"), ("所有文件", "*.*")])
        )
        w["sign_sec_ent"], w["sign_sec_btn"] = self._file_row(
            pqc_box, 1, "发送方签名私钥(.sfsec v2)：", w["sign_sec"],
            lambda: self._pick_any(w["sign_sec"], "选择发送方签名私钥", [("抗量子私钥", "*.sfsec"), ("所有文件", "*.*")])
        )
        ttk.Label(pqc_box, text="签名私钥密码：").grid(row=2, column=0, sticky="w", pady=2)
        w["sign_pw"] = ttk.Entry(pqc_box, show="●")
        w["sign_pw"].grid(row=2, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["sign_pw"])
        w["pqc_clr_btn"] = ttk.Button(
            pqc_box, text="清空抗量子",
            command=lambda: (w["pqc_pub"].set(""), w["sign_sec"].set(""), w["sign_pw"].delete(0, "end"))
        )
        w["pqc_clr_btn"].grid(row=2, column=2, sticky="ew")

        box = ttk.LabelFrame(f, text=" 全认证六算法动态级联（每层秘密置换 + 非 AEAD 强制 EtM-HMAC-SHA3-512 + 内外双 AEAD 封口） ", padding=4)
        box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=3); r += 1
        box.columnconfigure(1, weight=1)
        box.columnconfigure(3, weight=1)
        w["algs"] = {}
        for i, a in enumerate(cc.ALL_ALGS):
            name, desc = cc.ALGORITHMS[a][:2]
            v = tk.BooleanVar(value=True)
            w["algs"][a] = v
            col = (i % 2) * 2
            row_i = i // 2
            ttk.Checkbutton(box, text=name, variable=v, command=self._update_estimate).grid(row=row_i, column=col, sticky="w")
            ttk.Label(box, text=desc, foreground="#777", font=(FONT, 8)).grid(row=row_i, column=col + 1, sticky="w", padx=(4, 10))

        opt = ttk.Frame(f)
        opt.grid(row=r, column=0, columnspan=3, sticky="ew", pady=2); r += 1
        ttk.Label(opt, text="加密层数：").pack(side="left")
        w["layers"] = tk.IntVar(value=5)
        w["layers_spin"] = ttk.Spinbox(opt, from_=1, to=cc.MAX_LAYERS, textvariable=w["layers"], width=4,
                                       command=self._update_estimate)
        w["layers_spin"].pack(side="left")
        ttk.Label(opt, text=f" (1~{cc.MAX_LAYERS})  安全等级：").pack(side="left")
        w["level"] = tk.StringVar(value=cc.DEFAULT_LEVEL)
        w["level_cb"] = ttk.Combobox(opt, textvariable=w["level"], values=list(cc.SECURITY_LEVELS),
                                     state="readonly", width=40)
        w["level_cb"].pack(side="left")
        w["level_cb"].bind("<<ComboboxSelected>>", lambda e: self._update_estimate())
        w["layers"].trace_add("write", lambda *a: self._update_estimate())

        sec_box = ttk.LabelFrame(f, text=" ⑤ 隐蔽定容、本机 DPAPI 绑定与销毁选项 ", padding=4)
        sec_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=3); r += 1
        w["stealth_mode"] = tk.BooleanVar(value=False)
        w["bind_dpapi"] = tk.BooleanVar(value=False)
        w["hide_name"] = tk.BooleanVar(value=False)
        w["shred_src"] = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            sec_box,
            text="👻 定容零魔数隐身模式（输出对齐至标准容量桶的纯随机 .dat，与双密码抗胁迫容器不可区分）",
            variable=w["stealth_mode"], command=lambda: self._on_stealth_toggle(w),
        ).pack(anchor="w")

        st_cfg_row = ttk.Frame(sec_box)
        st_cfg_row.pack(fill="x", padx=(20, 0), pady=2)
        ttk.Label(st_cfg_row, text="隐身档位：").pack(side="left")
        w["st_prof_cb"] = ttk.Combobox(
            st_cfg_row, textvariable=w["stealth_profile"],
            values=list(cc.STEALTH_PROFILES), state="disabled", width=36
        )
        w["st_prof_cb"].pack(side="left", padx=(2, 10))
        ttk.Label(st_cfg_row, text="容量桶：").pack(side="left")
        w["st_bkt_cb"] = ttk.Combobox(
            st_cfg_row, textvariable=w["stealth_bucket"],
            values=[lbl for lbl, _ in cc.STEALTH_BUCKETS], state="disabled", width=22
        )
        w["st_bkt_cb"].pack(side="left", padx=2)

        w["dpapi_cb"] = ttk.Checkbutton(
            sec_box,
            text="🖥 仅限本机当前 Windows 账户解密（绑定 DPAPI · ⚠ 重装系统/换机/重置账户后永久不可恢复！）",
            variable=w["bind_dpapi"],
        )
        w["dpapi_cb"].pack(anchor="w")
        ttk.Checkbutton(
            sec_box,
            text="🕵 隐藏原文件名与类型（随机文件名输出，真实文件名加密内嵌）",
            variable=w["hide_name"], command=lambda: self._refresh_enc_out_name(w),
        ).pack(anchor="w")
        ttk.Checkbutton(
            sec_box,
            text="🔥 加密回读校验后 3 轮覆写粉碎原明文（⚠ SSD/NVMe 磨损均衡可能残留闪存副本，建议配合全盘加密）",
            variable=w["shred_src"],
        ).pack(anchor="w")

        w["est"] = ttk.Label(f, text="预计解密耗时：测量性能中…", font=(FONT, 9, "bold"))
        w["est"].grid(row=r, column=0, columnspan=3, sticky="w", pady=2); r += 1

        btn = ttk.Button(f, text="🔒 开始 Sovereign MAX v6 全认证级联加密", style="Big.TButton",
                         command=self._start_enc)
        btn.grid(row=r, column=0, columnspan=3, pady=5, sticky="ew")
        w["btn"] = btn
        w["pw"].bind("<Return>", lambda e: self._start_enc())
        w["pw2"].bind("<Return>", lambda e: self._start_enc())
        return w

    def _on_stealth_toggle(self, w):
        st = w["stealth_mode"].get()
        std_state = "disabled" if st else "normal"
        for k in ("pqc_pub_ent", "pqc_pub_btn", "sign_sec_ent", "sign_sec_btn", "sign_pw", "pqc_clr_btn", "dpapi_cb", "layers_spin"):
            w[k].config(state=std_state)
        w["level_cb"].config(state="disabled" if st else "readonly")
        w["st_prof_cb"].config(state="readonly" if st else "disabled")
        w["st_bkt_cb"].config(state="readonly" if st else "disabled")
        if st:
            w["bind_dpapi"].set(False)
        self._refresh_enc_out_name(w)
        self._update_estimate()

    # ================================================================ Tab 3: 抗胁迫隐蔽容器
    def _build_deniable_tab(self):
        f = ttk.Frame(self.nb, padding=10)
        f.columnconfigure(1, weight=1)
        w = {
            "frame": f,
            "decoy_in": tk.StringVar(),
            "secret_in": tk.StringVar(),
            "outer_kf": tk.StringVar(),
            "inner_kf": tk.StringVar(),
            "out": tk.StringVar(),
            "stealth_profile": tk.StringVar(value=cc.DEFAULT_STEALTH_PROFILE),
            "stealth_bucket": tk.StringVar(value=cc.STEALTH_BUCKETS[0][0]),
        }
        r = 0
        ttk.Label(
            f,
            text="在同一个无任何特征魔数、且对齐至标准容量桶（1/4/16/64/256 MiB）的纯随机 .dat 容器中同时写入两个随机偏移空间：\n"
                 "• 外层伪装与内层机密随机落入 Slot 0 / Slot 1 及 4 KiB 对齐随机位置，与单文件隐身容器在大小与统计分布上完全不可区分；\n"
                 "• 解密恒定对双槽位跑完同等三重 KDF 并统一模糊错误响应，彻底消除计时/槽位/体积侧信道。",
            foreground="#1565c0", justify="left"
        ).grid(row=r, column=0, columnspan=3, sticky="w", pady=(0, 6)); r += 1

        outer_box = ttk.LabelFrame(f, text=" ① 外层伪装区（被胁迫时可交出的诱饵文件与凭据） ", padding=6)
        outer_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=3); r += 1
        outer_box.columnconfigure(1, weight=1)
        self._file_row(outer_box, 0, "外层伪装文件：", w["decoy_in"],
                       lambda: self._pick_any(w["decoy_in"], "选择外层伪装文件", [("所有文件", "*.*")],
                                              on_pick=lambda p: self._suggest_den_out(w, p)))
        ttk.Label(outer_box, text="外层伪装密码：").grid(row=1, column=0, sticky="w", pady=3)
        w["outer_pw"] = ttk.Entry(outer_box, show="●")
        w["outer_pw"].grid(row=1, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["outer_pw"])
        ttk.Button(outer_box, text="⌨ 软键盘",
                   command=lambda: SecureKeypad(self, [("外层伪装密码", w["outer_pw"])],
                                                self.anti_cap.get(), self._reset_idle_timer)).grid(row=1, column=2)
        self._file_row(outer_box, 2, "外层可选密钥文件：", w["outer_kf"],
                       lambda: self._pick_any(w["outer_kf"], "选择外层密钥文件", [("密钥文件", "*.key"), ("所有文件", "*.*")]))

        inner_box = ttk.LabelFrame(f, text=" ② 内层真实机密区（绝不能泄露的真实文件与强凭据） ", padding=6)
        inner_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=3); r += 1
        inner_box.columnconfigure(1, weight=1)
        self._file_row(inner_box, 0, "内层机密文件：", w["secret_in"],
                       lambda: self._pick_any(w["secret_in"], "选择内层机密文件", [("所有文件", "*.*")]))
        ttk.Label(inner_box, text="内层真实密码：").grid(row=1, column=0, sticky="w", pady=3)
        w["inner_pw"] = ttk.Entry(inner_box, show="●")
        w["inner_pw"].grid(row=1, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["inner_pw"])
        ic = ttk.Frame(inner_box)
        ic.grid(row=1, column=2, sticky="w")
        ttk.Button(ic, text="⌨", width=3,
                   command=lambda: SecureKeypad(
                       self, [("内层密码", w["inner_pw"]), ("确认内层密码", w["inner_pw2"])],
                       self.anti_cap.get(),
                       lambda: (self._update_strength(w, "inner_pw", "inner_strength"), self._reset_idle_timer())
                   )).pack(side="left", padx=2)
        ttk.Button(ic, text="🎲 生成口令",
                   command=lambda: PassphraseDialog(
                       self, [w["inner_pw"], w["inner_pw2"]], self.anti_cap.get(),
                       lambda: (self._update_strength(w, "inner_pw", "inner_strength"), self._reset_idle_timer())
                   )).pack(side="left")

        ttk.Label(inner_box, text="确认内层密码：").grid(row=2, column=0, sticky="w", pady=3)
        w["inner_pw2"] = ttk.Entry(inner_box, show="●")
        w["inner_pw2"].grid(row=2, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["inner_pw2"])
        w["inner_strength"] = ttk.Label(inner_box, text="强度：-")
        w["inner_strength"].grid(row=2, column=2, sticky="w")
        w["inner_pw"].bind("<KeyRelease>", lambda e: self._update_strength(w, "inner_pw", "inner_strength"), add="+")
        self._file_row(inner_box, 3, "内层可选密钥文件：", w["inner_kf"],
                       lambda: self._pick_any(w["inner_kf"], "选择内层密钥文件", [("密钥文件", "*.key"), ("所有文件", "*.*")]))

        w["show"] = tk.BooleanVar(value=False)
        ttk.Checkbutton(f, text="显示本页密码", variable=w["show"],
                        command=lambda: self._toggle_show(w, ("outer_pw", "inner_pw", "inner_pw2"))).grid(row=r, column=1, sticky="w"); r += 1

        self._file_row(f, r, "输出隐蔽容器：", w["out"], lambda: self._pick_out(w, ".dat"), "另存为…"); r += 1

        cfg_row = ttk.Frame(f)
        cfg_row.grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1
        ttk.Label(cfg_row, text="隐身档位：").pack(side="left")
        ttk.Combobox(cfg_row, textvariable=w["stealth_profile"], values=list(cc.STEALTH_PROFILES),
                     state="readonly", width=38).pack(side="left", padx=(2, 12))
        ttk.Label(cfg_row, text="容器标准容量桶：").pack(side="left")
        ttk.Combobox(cfg_row, textvariable=w["stealth_bucket"], values=[lbl for lbl, _ in cc.STEALTH_BUCKETS],
                     state="readonly", width=22).pack(side="left", padx=2)

        abox = ttk.LabelFrame(f, text=" 全认证六算法组合（双槽位均采用三重 KDF + 双 AEAD 封口） ", padding=5)
        abox.grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1
        w["algs"] = {}
        for i, a in enumerate(cc.ALL_ALGS):
            v = tk.BooleanVar(value=True)
            w["algs"][a] = v
            ttk.Checkbutton(abox, text=cc.ALGORITHMS[a][0], variable=v).grid(row=i // 3, column=i % 3, sticky="w", padx=8, pady=2)

        btn = ttk.Button(f, text="🎭 生成 v6 定容双密码抗胁迫隐蔽容器（双区回读校验）",
                         style="Big.TButton", command=self._start_deniable)
        btn.grid(row=r, column=0, columnspan=3, pady=10, sticky="ew")
        w["btn"] = btn
        return w

    # ================================================================ Tab 4: 密钥工坊
    def _build_keylab_tab(self):
        f = ttk.Frame(self.nb, padding=12)
        f.columnconfigure(1, weight=1)
        w = {"frame": f, "kp_dir": tk.StringVar(), "kp_name": tk.StringVar(value="my_pqc_v2"),
             "sh_dir": tk.StringVar(), "sh_name": tk.StringVar(value="vault_key_v2")}

        b1 = ttk.LabelFrame(f, text=" ⚛ 混合抗量子完整密钥对 v2 (FIPS 203 ML-KEM-1024 + X25519 + Ed25519 + FIPS 204 ML-DSA-87) ", padding=10)
        b1.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 12))
        b1.columnconfigure(1, weight=1)
        ttk.Label(b1, text="生成 v2 公钥(.sfpub, 4310B)与三重 KDF + AES-GCM-SIV 保护的私钥(.sfsec, 4480B)。\n"
                           "支持抗量子混合封装（Transcript-Bound HKDF-SHA3-512）与 Ed25519 + ML-DSA-87 混合双签名。",
                  foreground="#555").grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 6))
        self._file_row(b1, 1, "保存目录：", w["kp_dir"],
                       lambda: self._pick_dir(w["kp_dir"], "选择密钥对保存目录"), "选择目录…")
        ttk.Label(b1, text="密钥名称前缀：").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(b1, textvariable=w["kp_name"]).grid(row=2, column=1, sticky="ew", padx=6)

        ttk.Label(b1, text="私钥保护密码：").grid(row=3, column=0, sticky="w", pady=4)
        w["kp_pw"] = ttk.Entry(b1, show="●")
        w["kp_pw"].grid(row=3, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["kp_pw"])
        ttk.Button(b1, text="🎲 生成口令",
                   command=lambda: PassphraseDialog(self, [w["kp_pw"], w["kp_pw2"]], self.anti_cap.get())).grid(row=3, column=2, sticky="ew")

        ttk.Label(b1, text="确认私钥密码：").grid(row=4, column=0, sticky="w", pady=4)
        w["kp_pw2"] = ttk.Entry(b1, show="●")
        w["kp_pw2"].grid(row=4, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["kp_pw2"])

        ttk.Button(b1, text="⚛ 生成 NIST Level 5 混合抗量子完整密钥对 v2",
                   style="Big.TButton", command=self._gen_pqc_pair).grid(row=5, column=0, columnspan=3, pady=(8, 0), sticky="ew")

        b2 = ttk.LabelFrame(f, text=" 🧩 Shamir (M, N) 门限密钥分片生成器 v2 (.sfshare · 无分支 GF(2^8) + secret_commit) ", padding=10)
        b2.grid(row=1, column=0, columnspan=3, sticky="ew")
        b2.columnconfigure(1, weight=1)
        ttk.Label(b2, text="将 512 位主密钥材料拆分为 N 份带主秘密承诺与多余分片交叉检验的 v2 分片，\n"
                           "可与主密码、离线密钥文件、抗量子公钥、DPAPI 全部五因素同时叠加使用。",
                  foreground="#555").grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 6))
        self._file_row(b2, 1, "保存目录：", w["sh_dir"],
                       lambda: self._pick_dir(w["sh_dir"], "选择分片保存目录"), "选择目录…")
        ttk.Label(b2, text="分片名称前缀：").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(b2, textvariable=w["sh_name"]).grid(row=2, column=1, sticky="ew", padx=6)

        row_mn = ttk.Frame(b2)
        row_mn.grid(row=3, column=0, columnspan=3, sticky="w", pady=6)
        ttk.Label(row_mn, text="解密所需最少份数 (M)：").pack(side="left")
        w["sh_m"] = tk.IntVar(value=3)
        ttk.Spinbox(row_mn, from_=2, to=16, textvariable=w["sh_m"], width=5).pack(side="left", padx=(4, 16))
        ttk.Label(row_mn, text="生成总份数 (N)：").pack(side="left")
        w["sh_n"] = tk.IntVar(value=5)
        ttk.Spinbox(row_mn, from_=2, to=16, textvariable=w["sh_n"], width=5).pack(side="left", padx=4)

        ttk.Button(b2, text="🧩 生成 Shamir v2 门限密钥分片文件", style="Big.TButton",
                   command=self._gen_shamir_shares).grid(row=4, column=0, columnspan=3, pady=(8, 0), sticky="ew")
        return w

    # ================================================================ UI 事件辅助
    def _toggle_show(self, w, keys):
        ch = "" if w["show"].get() else "●"
        for k in keys:
            if k in w:
                w[k].config(show=ch)

    def _update_strength(self, w, pw_key, lbl_key):
        pw = w[pw_key].get()
        if not pw:
            w[lbl_key].config(text="强度：-", foreground="black")
            return
        s, color = password_strength(pw)
        w[lbl_key].config(text=f"强度：{s}", foreground=color)

    def _pick_any(self, var, title, filetypes, on_pick=None):
        p = filedialog.askopenfilename(title=title, filetypes=filetypes)
        if p:
            np = os.path.normpath(p)
            var.set(np)
            if on_pick:
                on_pick(np)

    def _pick_dir(self, var, title):
        d = filedialog.askdirectory(title=title)
        if d:
            var.set(os.path.normpath(d))

    def _suggest_den_out(self, w, decoy_path):
        if not w["out"].get().strip():
            d = os.path.dirname(decoy_path)
            w["out"].set(os.path.join(d, secrets.token_hex(6) + cc.STEALTH_EXTENSION))

    def _pick_kf_only(self, w):
        p = filedialog.askopenfilename(
            title="选择离线密钥文件 (.key)",
            filetypes=[("密钥文件", "*.key"), ("所有文件", "*.*")],
        )
        if p:
            w["kf"].set(os.path.normpath(p))

    def _pick_shares_only(self, w):
        files = filedialog.askopenfilenames(
            title="按 Ctrl 多选 Shamir 门限分片 (.sfshare)",
            filetypes=[("Shamir 门限分片", "*.sfshare"), ("所有文件", "*.*")],
        )
        if not files:
            return
        files = [os.path.normpath(x) for x in files]
        w["shamir_list"] = files
        names = ", ".join(os.path.basename(x) for x in files[:3])
        suffix = "…" if len(files) > 3 else ""
        w["shamir_disp"].set(f"[{len(files)} 个分片] {names}{suffix}")

    def _clear_shares(self, w):
        w["shamir_list"] = []
        w["shamir_disp"].set("")

    def _gen_kf(self, w):
        p = filedialog.asksaveasfilename(title="保存新密钥文件", initialfile="secure.key", defaultextension=".key")
        if not p:
            return
        try:
            cc.generate_keyfile(p)
        except OSError as e:
            return messagebox.showerror(APP_TITLE, f"生成失败：{e}")
        w["kf"].set(os.path.normpath(p))
        messagebox.showinfo(APP_TITLE, "已生成 4096 字节密码学随机密钥文件。\n请务必离线备份并与加密文件分开存放！")

    def _refresh_enc_out_name(self, w):
        src = w["in"].get().strip()
        if not src:
            return
        d = os.path.dirname(src)
        ext = cc.STEALTH_EXTENSION if w["stealth_mode"].get() else cc.EXTENSION
        if w["hide_name"].get() or w["stealth_mode"].get():
            w["out"].set(os.path.join(d, secrets.token_hex(8) + ext))
        else:
            w["out"].set(src + ext)

    def _pick_in(self, w, decrypt):
        if decrypt:
            p = filedialog.askopenfilename(title="选择待解密文件", filetypes=[
                ("加密/隐身容器", "*.sfenc;*.dat"), ("所有文件", "*.*")])
        else:
            p = filedialog.askopenfilename(title="选择要加密的文件")
        if p:
            self._set_input(w, os.path.normpath(p), decrypt)

    def _set_input(self, w, p, decrypt):
        if decrypt:
            out = p[:-len(cc.EXTENSION)] if p.lower().endswith(cc.EXTENSION) else p + ".decrypted"
            w["out"].set(out)
            w["in"].set(p)
        else:
            w["in"].set(p)
            self._refresh_enc_out_name(w)

    def _pick_out(self, w, def_ext=""):
        init = w["out"].get() or w.get("in", tk.StringVar()).get()
        p = filedialog.asksaveasfilename(
            title="输出文件",
            defaultextension=def_ext,
            initialdir=os.path.dirname(init) if init else None,
            initialfile=os.path.basename(init) if init else "",
        )
        if p:
            w["out"].set(os.path.normpath(p))

    def _show_info(self, w):
        p = w["in"].get().strip()
        if not p or not os.path.isfile(p):
            w["info"].config(text="")
            return
        info = cc.inspect_file_for_decrypt(p)
        if info is None:
            w["info"].config(text="⚠ 文件过短或不是可识别的加密文件", foreground="#c62828")
            return
        if info.get("stealth"):
            w["info"].config(text=info["algo"], foreground="#6a1b9a")
            return
        parts = [f"v{info['version']}", f"{info['layers']} 层", info["algo"], f"Argon2id {info['m'] // 1024} MiB"]
        if info.get("keyfile"):
            parts.append("🔑 需密钥文件")
        if info.get("shamir"):
            parts.append("🧩 需门限分片")
        if info.get("pqc"):
            parts.append("⚛ 需抗量子私钥")
        if info.get("dpapi"):
            parts.append("🖥 绑定本机账户")
        if info.get("signed"):
            parts.append("✍ 含混合双签名" if info["version"] >= 6 else "✍ 含发送方签名")
        w["info"].config(text=" · ".join(parts), foreground="#1565c0")

    def _selected_algs(self, w):
        return [a for a, v in w["algs"].items() if v.get()]

    def _get_layers(self):
        try:
            return int(self.enc["layers"].get())
        except (tk.TclError, ValueError):
            return 0

    def _estimate(self):
        if not self.bench:
            return None, "预计解密耗时：测量性能中…"
        algs = self._selected_algs(self.enc)
        if not algs:
            return None, "⚠ 请至少选择一种加密算法"
        if self.enc["stealth_mode"].get():
            return None, f"👻 定容隐身模式：{self.enc['stealth_profile'].get()} ｜ 桶：{self.enc['stealth_bucket'].get()}"
        layers = self._get_layers()
        if not 1 <= layers <= cc.MAX_LAYERS:
            return None, f"⚠ 层数需在 1~{cc.MAX_LAYERS} 之间"
        src = self.enc["in"].get().strip()
        size = os.path.getsize(src) if src and os.path.isfile(src) else 0
        secs = cc.estimate_seconds(self.bench, size, layers, algs, self.enc["level"].get())
        return secs, f"{layers} 层 × {len(algs)} 种全认证算法 + 双 AEAD 封口 + 三重 KDF"

    def _update_estimate(self):
        if "est" not in self.enc:
            return
        secs, desc = self._estimate()
        if secs is None:
            color = "#c62828" if "⚠" in desc else ("#6a1b9a" if "👻" in desc else "#444")
            self.enc["est"].config(text=desc, foreground=color)
            return
        ok = secs <= cc.TIME_LIMIT
        self.enc["est"].config(
            text=f"预计解密耗时（本机）：约 {fmt_time(secs)}  {'✔' if ok else '✘ 超过 10 分钟上限'}   ｜ {desc}",
            foreground="#2e7d32" if ok else "#c62828",
        )

    # ================================================================ 密钥工坊动作
    def _gen_pqc_pair(self):
        w = self.lab
        out_dir = w["kp_dir"].get().strip()
        name = w["kp_name"].get().strip() or "my_pqc_v2"
        pw1, pw2 = w["kp_pw"].get(), w["kp_pw2"].get()
        if not out_dir or not os.path.isdir(out_dir):
            return messagebox.showwarning(APP_TITLE, "请选择有效的保存目录")
        if pw1 != pw2:
            return messagebox.showwarning(APP_TITLE, "两次输入的私钥保护密码不一致")
        if len(pw1) < 8:
            return messagebox.showwarning(APP_TITLE, "私钥保护密码至少需要 8 位")
        pub_path = os.path.join(out_dir, name + pqc_keys.PUB_EXT)
        sec_path = os.path.join(out_dir, name + pqc_keys.SEC_EXT)
        if (os.path.exists(pub_path) or os.path.exists(sec_path)) and not messagebox.askyesno(
                APP_TITLE, f"目标位置已存在同名密钥文件，是否覆盖？\n{pub_path}\n{sec_path}"):
            return
        pw_buf = ws.make_locked(pw1.encode("utf-8"))
        del pw1, pw2
        w["kp_pw"].delete(0, "end")
        w["kp_pw2"].delete(0, "end")
        try:
            fp = pqc_keys.generate_keypair(pub_path, sec_path, pw_buf)
        except Exception as e:
            return messagebox.showerror(APP_TITLE, f"生成密钥对失败：{e}")
        messagebox.showinfo(
            APP_TITLE,
            f"NIST Level 5 混合抗量子密钥对 v2 生成成功！\n（ML-KEM-1024 + X25519 + Ed25519 + ML-DSA-87）\n\n"
            f"密钥指纹：{fp}\n• 公钥（可公开）：{pub_path}\n• 私钥（严密保管）：{sec_path}",
        )

    def _gen_shamir_shares(self):
        w = self.lab
        out_dir = w["sh_dir"].get().strip()
        name = w["sh_name"].get().strip() or "vault_key_v2"
        try:
            m, n = int(w["sh_m"].get()), int(w["sh_n"].get())
        except (tk.TclError, ValueError):
            return messagebox.showwarning(APP_TITLE, "请输入有效的 M 和 N 整数")
        if not out_dir or not os.path.isdir(out_dir):
            return messagebox.showwarning(APP_TITLE, "请选择有效的分片保存目录")
        try:
            paths, gid = shamir_split.create_shares(out_dir, name, m, n)
            rec = shamir_split.combine_shares(paths[:m])
            ws.secure_zero(rec)
        except Exception as e:
            return messagebox.showerror(APP_TITLE, f"生成门限分片失败：{e}")
        messagebox.showinfo(
            APP_TITLE,
            f"成功生成 {n} 份 Shamir v2 门限密钥分片（凑齐任意 {m} 份即可解密，含主秘密根承诺）！\n\n"
            f"分片组指纹：{gid}\n保存位置：{out_dir}\n\n"
            "建议将各分片分别保存在不同物理 U 盘或安全保险位置。",
        )

    # ================================================================ 后台任务启动
    def _run_bench(self):
        try:
            self.q.put(("bench", cc.benchmark()))
        except Exception as e:  # noqa
            self.q.put(("bench_err", str(e)))

    def _set_busy(self, busy):
        self.busy = busy
        state = "disabled" if busy else "normal"
        for grp in (self.dec, self.enc, self.den):
            grp["btn"].config(state=state)

    def _resolve_kf_and_shares(self, w):
        kf = w["kf"].get().strip() or None
        if kf and not os.path.isfile(kf):
            raise ValueError(f"密钥文件不存在：{kf}")
        shares = list(w.get("shamir_list") or [])
        for sp in shares:
            if not os.path.isfile(sp):
                raise ValueError(f"分片文件不存在：{sp}")
        return kf, (shares or None)

    def _start_dec(self):
        if self.busy:
            return
        w = self.dec
        src, dst = w["in"].get().strip(), w["out"].get().strip()
        if not src or not os.path.isfile(src):
            return messagebox.showwarning(APP_TITLE, "请选择有效的待解密文件")
        if not dst:
            return messagebox.showwarning(APP_TITLE, "请指定输出文件路径")
        if os.path.abspath(src).lower() == os.path.abspath(dst).lower():
            return messagebox.showwarning(APP_TITLE, "输出文件不能与输入文件相同")
        pw_str = w["pw"].get()
        if not pw_str:
            return messagebox.showwarning(APP_TITLE, "请输入解密密码")
        try:
            kf, shares = self._resolve_kf_and_shares(w)
        except ValueError as e:
            return messagebox.showwarning(APP_TITLE, str(e))

        pqc_sec = w["pqc_sec"].get().strip() or None
        pqc_pw_str = w["pqc_pw"].get()
        verify_pub = w["verify_pub"].get().strip() or None
        if pqc_sec and not os.path.isfile(pqc_sec):
            return messagebox.showwarning(APP_TITLE, "接收方私钥文件不存在")
        if verify_pub and not os.path.isfile(verify_pub):
            return messagebox.showwarning(APP_TITLE, "发送方公钥文件不存在")

        info = cc.inspect_file(src)
        if info:
            if info.get("pqc") and (not pqc_sec or not pqc_pw_str):
                return messagebox.showwarning(APP_TITLE, "此文件使用了抗量子公钥加密，请选择 .sfsec 私钥并输入私钥密码")
            if info.get("keyfile") and not kf:
                return messagebox.showwarning(APP_TITLE, "此文件需要离线密钥文件 (.key)，请先选择")
            if info.get("shamir") and not shares:
                return messagebox.showwarning(APP_TITLE, "此文件需要 Shamir 门限分片 (.sfshare)，请先多选足够份数")

        if os.path.exists(dst) and not messagebox.askyesno(APP_TITLE, f"文件已存在，是否覆盖？\n{dst}"):
            return

        pw_buf = ws.make_locked(pw_str.encode("utf-8"))
        pqc_pw_buf = ws.make_locked(pqc_pw_str.encode("utf-8")) if pqc_pw_str else None
        del pw_str, pqc_pw_str
        w["pw"].delete(0, "end")
        w["pqc_pw"].delete(0, "end")

        st_profile = w["stealth_profile"].get()
        self._set_busy(True)
        self.progress["value"] = 0
        threading.Thread(
            target=self._worker_dec, daemon=True,
            args=(src, dst, pw_buf, kf, shares, pqc_sec, pqc_pw_buf, verify_pub, st_profile)
        ).start()

    def _start_enc(self):
        if self.busy:
            return
        w = self.enc
        src, dst = w["in"].get().strip(), w["out"].get().strip()
        if not src or not os.path.isfile(src):
            return messagebox.showwarning(APP_TITLE, "请选择有效的原始文件")
        if not dst:
            return messagebox.showwarning(APP_TITLE, "请指定输出文件路径")
        if os.path.abspath(src).lower() == os.path.abspath(dst).lower():
            return messagebox.showwarning(APP_TITLE, "输出文件不能与输入文件相同")
        pw_str = w["pw"].get()
        if not pw_str:
            return messagebox.showwarning(APP_TITLE, "请输入主密码")
        if pw_str != w["pw2"].get():
            return messagebox.showwarning(APP_TITLE, "两次输入的主密码不一致")
        if len(pw_str) < 8:
            return messagebox.showwarning(APP_TITLE, "主密码至少需要 8 位")
        try:
            kf, shares = self._resolve_kf_and_shares(w)
        except ValueError as e:
            return messagebox.showwarning(APP_TITLE, str(e))

        algs, layers = self._selected_algs(w), self._get_layers()
        if not algs:
            return messagebox.showwarning(APP_TITLE, "请至少选择一种加密算法")
        stealth = w["stealth_mode"].get()
        if not stealth and not 1 <= layers <= cc.MAX_LAYERS:
            return messagebox.showwarning(APP_TITLE, f"层数需在 1~{cc.MAX_LAYERS} 之间")

        pqc_pub = None if stealth else (w["pqc_pub"].get().strip() or None)
        sign_sec = None if stealth else (w["sign_sec"].get().strip() or None)
        sign_pw_str = "" if stealth else w["sign_pw"].get()
        bind_dpapi = False if stealth else w["bind_dpapi"].get()
        shred_src = w["shred_src"].get()

        if pqc_pub and not os.path.isfile(pqc_pub):
            return messagebox.showwarning(APP_TITLE, "接收方公钥文件不存在")
        if sign_sec:
            if not os.path.isfile(sign_sec):
                return messagebox.showwarning(APP_TITLE, "发送方签名私钥文件不存在")
            if not sign_pw_str:
                return messagebox.showwarning(APP_TITLE, "请输入发送方签名私钥密码")

        secs, _ = self._estimate()
        if not stealth and secs is not None and secs > cc.TIME_LIMIT:
            return messagebox.showwarning(
                APP_TITLE, f"预计解密耗时约 {fmt_time(secs)}，超过 10 分钟上限，请减少层数或降低安全等级。"
            )
        if estimate_entropy_bits(pw_str) < 60 and not kf and not shares and not pqc_pub and not messagebox.askyesno(
                APP_TITLE, "主密码熵值偏低（建议 12 位以上混合字符或使用「生成口令」）。\n仍要继续吗？"):
            return
        if bind_dpapi and not messagebox.askyesno(
                APP_TITLE, "高风险确认：您勾选了「仅限本机当前 Windows 账户解密 (DPAPI)」。\n"
                           "重装系统、更换电脑或重置 Windows 账户凭据后，密文将永久无法解密！\n确定继续吗？"):
            return
        if shred_src and not messagebox.askyesno(
                APP_TITLE, f"高风险确认：加密回读校验通过后将 3 轮覆写并删除原明文文件：\n{src}\n\n"
                           "注：现代 SSD/NVMe 因磨损均衡机制无法保证物理闪存零残留，极端敏感文件请置于 BitLocker 全盘加密卷内。\n确定继续吗？"):
            return
        if cc.is_encrypted(src) and not messagebox.askyesno(
                APP_TITLE, "检测到输入文件本身已是加密文件，将在外部再套一层加密。继续吗？"):
            return
        if os.path.exists(dst) and not messagebox.askyesno(APP_TITLE, f"文件已存在，是否覆盖？\n{dst}"):
            return

        pw_buf = ws.make_locked(pw_str.encode("utf-8"))
        sign_pw_buf = ws.make_locked(sign_pw_str.encode("utf-8")) if sign_pw_str else None
        del pw_str, sign_pw_str
        w["pw"].delete(0, "end")
        w["pw2"].delete(0, "end")
        w["sign_pw"].delete(0, "end")
        self._update_strength(w, "pw", "strength")

        opts = {
            "algs": algs, "layers": layers, "level": w["level"].get(),
            "stealth": stealth,
            "stealth_profile": w["stealth_profile"].get(),
            "target_bucket": _bucket_bytes_from_label(w["stealth_bucket"].get()),
            "bind_dpapi": bind_dpapi, "shred_src": shred_src,
            "pqc_pub": pqc_pub, "sign_sec": (sign_sec, sign_pw_buf) if sign_sec else None,
        }
        self._set_busy(True)
        self.progress["value"] = 0
        threading.Thread(target=self._worker_enc, daemon=True, args=(src, dst, pw_buf, kf, shares, opts)).start()

    def _start_deniable(self):
        if self.busy:
            return
        w = self.den
        decoy = w["decoy_in"].get().strip()
        secret = w["secret_in"].get().strip()
        dst = w["out"].get().strip()
        opw = w["outer_pw"].get()
        ipw = w["inner_pw"].get()
        ipw2 = w["inner_pw2"].get()
        okf = w["outer_kf"].get().strip() or None
        ikf = w["inner_kf"].get().strip() or None
        if not decoy or not os.path.isfile(decoy):
            return messagebox.showwarning(APP_TITLE, "请选择有效的外层伪装文件")
        if not secret or not os.path.isfile(secret):
            return messagebox.showwarning(APP_TITLE, "请选择有效的内层机密文件")
        if os.path.abspath(decoy).lower() == os.path.abspath(secret).lower():
            return messagebox.showwarning(APP_TITLE, "外层伪装文件与内层机密文件不能是同一个文件")
        if okf and not os.path.isfile(okf):
            return messagebox.showwarning(APP_TITLE, "外层密钥文件不存在")
        if ikf and not os.path.isfile(ikf):
            return messagebox.showwarning(APP_TITLE, "内层密钥文件不存在")
        if not dst:
            return messagebox.showwarning(APP_TITLE, "请指定输出隐蔽容器路径")
        if len(opw) < 8 or len(ipw) < 8:
            return messagebox.showwarning(APP_TITLE, "外层与内层密码长度均至少需要 8 位")
        if ipw != ipw2:
            return messagebox.showwarning(APP_TITLE, "两次输入的内层真实密码不一致")
        if opw == ipw:
            return messagebox.showwarning(APP_TITLE, "外层伪装密码与内层真实密码绝对不能相同")
        algs = self._selected_algs(w)
        if not algs:
            return messagebox.showwarning(APP_TITLE, "请至少选择一种加密算法")
        if os.path.exists(dst) and not messagebox.askyesno(APP_TITLE, f"文件已存在，是否覆盖？\n{dst}"):
            return

        opw_buf = ws.make_locked(opw.encode("utf-8"))
        ipw_buf = ws.make_locked(ipw.encode("utf-8"))
        del opw, ipw, ipw2
        w["outer_pw"].delete(0, "end")
        w["inner_pw"].delete(0, "end")
        w["inner_pw2"].delete(0, "end")
        self._update_strength(w, "inner_pw", "inner_strength")

        st_profile = w["stealth_profile"].get()
        target_bucket = _bucket_bytes_from_label(w["stealth_bucket"].get())
        self._set_busy(True)
        self.progress["value"] = 0
        threading.Thread(
            target=self._worker_deniable, daemon=True,
            args=(decoy, secret, dst, opw_buf, ipw_buf, okf, ikf, algs, st_profile, target_bucket)
        ).start()

    # ================================================================ 后台线程
    def _worker_dec(self, src, dst, pw_buf, kf, shares, pqc_sec, pqc_pw_buf, verify_pub, st_profile):
        prog = lambda frac, msg: self.q.put(("progress", frac, msg))
        try:
            t0 = time.time()
            if self.fail_count >= 3:
                delay = min(2 ** (self.fail_count - 2), 60)
                self.q.put(("progress", 0, f"多次验证失败，安全退避等待 {delay} 秒…"))
                time.sleep(delay)
            meta = {}
            layers, names = cc.decrypt_file(
                src, dst, pw_buf, kf, prog, meta_out=meta,
                shamir_shares=shares, pqc_sec=pqc_sec, pqc_pw=pqc_pw_buf,
                verify_pub=verify_pub, stealth_profile=st_profile,
            )
            self.q.put(("done", "dec", dst, layers, names, time.time() - t0, meta))
        except cc.CryptoError as e:
            self.q.put(("error", True, str(e)))
        except MemoryError:
            self.q.put(("error", True, "内存不足，请关闭其他占用内存的程序"))
        except OSError as e:
            self.q.put(("error", True, f"文件读写失败：{e.strerror or e}"))
        except Exception as e:  # noqa
            self.q.put(("error", True, f"未知错误：{type(e).__name__}: {e}"))
        finally:
            cc._wipe(pw_buf)
            cc._wipe(pqc_pw_buf)

    def _worker_enc(self, src, dst, pw_buf, kf, shares, opts):
        prog = lambda frac, msg: self.q.put(("progress", frac, msg))
        try:
            t0 = time.time()
            meta = {"stealth": opts["stealth"]}
            if opts["stealth"]:
                cc.encrypt_stealth_container(
                    src, dst, pw_buf, keyfile=kf, shamir_shares=shares,
                    algs=opts["algs"], store_orig_name=True, progress=prog,
                    stealth_profile=opts["stealth_profile"],
                    target_bucket=opts["target_bucket"],
                )
                layers = cc.STEALTH_PROFILES[opts["stealth_profile"]][0]
            else:
                cc.encrypt_file(
                    src, dst, pw_buf, kf, opts["layers"], opts["algs"], opts["level"], prog,
                    bind_dpapi=opts["bind_dpapi"], store_orig_name=True, verify_after=True,
                    shamir_shares=shares, pqc_pub=opts["pqc_pub"], sign_sec=opts["sign_sec"],
                )
                layers = opts["layers"]
            if opts.get("shred_src"):
                self.q.put(("progress", 0.99, "正在 3 轮覆写粉碎原明文文件…"))
                ok_shred, err_shred = ws.shred_file(src, passes=3)
                meta["shred_attempted"] = True
                meta["shred_ok"] = ok_shred
                meta["shred_err"] = err_shred
            names = [cc.ALGORITHMS[a][0] for a in opts["algs"]]
            self.q.put(("done", "enc", dst, layers, names, time.time() - t0, meta))
        except cc.CryptoError as e:
            self.q.put(("error", False, str(e)))
        except MemoryError:
            self.q.put(("error", False, "内存不足，请降低安全等级"))
        except OSError as e:
            self.q.put(("error", False, f"文件读写失败：{e.strerror or e}"))
        except Exception as e:  # noqa
            self.q.put(("error", False, f"未知错误：{type(e).__name__}: {e}"))
        finally:
            cc._wipe(pw_buf)
            if opts.get("sign_sec"):
                cc._wipe(opts["sign_sec"][1])

    def _worker_deniable(self, decoy, secret, dst, opw_buf, ipw_buf, okf, ikf, algs, st_profile, target_bucket):
        prog = lambda frac, msg: self.q.put(("progress", frac, msg))
        try:
            t0 = time.time()
            cc.encrypt_dual_deniable(
                decoy, secret, dst, opw_buf, ipw_buf,
                outer_kf=okf, inner_kf=ikf, algs=algs, progress=prog,
                stealth_profile=st_profile, target_bucket=target_bucket,
            )
            names = [cc.ALGORITHMS[a][0] for a in algs]
            layers = cc.STEALTH_PROFILES[st_profile][0]
            self.q.put(("done", "den", dst, layers, names, time.time() - t0, {"stealth": True}))
        except cc.CryptoError as e:
            self.q.put(("error", False, str(e)))
        except MemoryError:
            self.q.put(("error", False, "内存不足"))
        except OSError as e:
            self.q.put(("error", False, f"文件读写失败：{e.strerror or e}"))
        except Exception as e:  # noqa
            self.q.put(("error", False, f"未知错误：{type(e).__name__}: {e}"))
        finally:
            cc._wipe(opw_buf)
            cc._wipe(ipw_buf)

    # ================================================================ 队列轮询与结果
    def _poll(self):
        try:
            while True:
                item = self.q.get_nowait()
                kind = item[0]
                if kind == "progress":
                    self.progress["value"] = int(item[1] * 1000)
                    self.status.config(text=item[2], foreground="#444")
                elif kind == "bench":
                    self.bench = item[1]
                    self.status.config(
                        text=f"就绪 · {self.engine_name} · 全栈固定测试向量（KAT）全部通过",
                        foreground="#1b5e20",
                    )
                    self._update_estimate()
                elif kind == "bench_err":
                    self.status.config(text="自检或性能测试失败：" + item[1], foreground="#c62828")
                elif kind == "done":
                    self._on_done(*item[1:])
                elif kind == "error":
                    _, is_dec, err = item
                    if is_dec and ("错误" in err or "无权" in err or "不一致" in err or "失败" in err or "无法解密" in err):
                        self.fail_count += 1
                    self._set_busy(False)
                    self.progress["value"] = 0
                    self.status.config(text="失败：" + err, foreground="#c62828")
                    messagebox.showerror(APP_TITLE, err)
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def _on_done(self, mode, dst, layers, names, secs, meta):
        self._set_busy(False)
        self.progress["value"] = 1000
        algos = " / ".join(names)

        if mode == "dec":
            self.fail_count = 0
            safe_orig = sanitize_filename(meta.get("orig_name", ""))
            if safe_orig and safe_orig.lower() != os.path.basename(dst).lower():
                cand = os.path.join(os.path.dirname(dst), safe_orig)
                if not os.path.exists(cand) and messagebox.askyesno(
                        APP_TITLE, f"检测到容器内保存的原文件名：\n{safe_orig}\n\n是否将解密文件恢复为该名称？"):
                    try:
                        # Windows 上 os.rename 若目标已存在会原子抛出 FileExistsError，避免 TOCTOU 静默覆盖
                        os.rename(dst, cand)
                        dst = cand
                    except OSError as e:
                        messagebox.showwarning(APP_TITLE, f"未能恢复原文件名（目标可能已存在），文件保留为：\n{dst}\n原因：{e}")
            sig_note = ""
            if meta.get("signer_fp"):
                sig_label = "Ed25519 + ML-DSA-87 混合双签名" if meta.get("version", 6) >= 6 else "Ed25519 数字签名"
                sig_note = f"\n✅ 发送方 {sig_label} 验证通过！签名指纹：{meta['signer_fp']}"
            elif meta.get("signed_unverified"):
                sig_note = "\nℹ 此文件带有发送方数字签名（本次未提供发送方公钥，未执行验签）"
            msg = f"解密成功：{layers} 层还原与全流完整性校验通过（{fmt_time(secs)}）"
            detail = f"{msg}\n算法：{algos}{sig_note}\n输出：{dst}"
        elif mode == "den":
            msg = f"v6 定容双密码抗胁迫隐蔽容器生成并校验通过（{fmt_time(secs)}）"
            detail = f"{msg}\n算法：{algos}\n输出：{dst}"
        else:
            extra = " · 定容零特征隐身" if meta.get("stealth") else " · 磁盘回读校验通过"
            shred_warn = ""
            if meta.get("shred_attempted"):
                if meta.get("shred_ok"):
                    extra += " · 原文件已 3 轮覆写删除"
                else:
                    extra += " · ⚠ 原文件粉碎未完成"
                    shred_warn = f"\n⚠ 警告：原明文文件未能彻底粉碎删除（{meta.get('shred_err', '未知错误')}），请手动检查并删除！"
            msg = f"加密成功：{layers} 层 × {len(names)} 种算法{extra}（{fmt_time(secs)}）"
            detail = f"{msg}\n算法：{algos}\n输出：{dst}{shred_warn}"

        self.status.config(text=msg, foreground="#1b5e20")
        if mode == "dec" and cc.is_encrypted(dst):
            if messagebox.askyesno(APP_TITLE, detail + "\n\n检测到输出仍是加密文件（嵌套加密）。是否继续解密内层？"):
                self._set_input(self.dec, dst, True)
                self.dec["pw"].focus_set()
                return
        if messagebox.askyesno(APP_TITLE, detail + "\n\n是否打开所在文件夹？"):
            os.startfile(os.path.dirname(dst))


def _selftest(report_path):
    """SecureFile.exe --selftest <报告文件>：验证打包后全部 Sovereign MAX v6 组件可用。"""
    import shutil
    import tempfile
    lines = []
    d = tempfile.mkdtemp()
    try:
        hinfo = ws.harden_process()
        eng = cc.get_active_engine()
        cc.run_kat(force=True)

        # 1) Shamir v2 (2, 3) 分片 + 密钥文件
        sh_paths, gid = shamir_split.create_shares(d, "st", 2, 3)
        kf_p = os.path.join(d, "self.key")
        cc.generate_keyfile(kf_p)

        # 2) ML-KEM-1024 + X25519 + Ed25519 + ML-DSA-87 密钥对 v2
        pub_p = os.path.join(d, "r.sfpub")
        sec_p = os.path.join(d, "r.sfsec")
        fp_key = pqc_keys.generate_keypair(
            pub_p, sec_p, bytearray(b"sec-pw-selftest"),
            kdf_params=(1, 8192, 1, 10, 1000), allow_weak_test_kdf=True
        )

        # 3) 标准 v6: 六算法全认证 + 全部五因素叠加 + Ed25519+ML-DSA-87 双签名
        src = os.path.join(d, "top_secret.bin")
        data = secrets.token_bytes(256 * 1024 + 321)
        with open(src, "wb") as f:
            f.write(data)
        enc_p = src + ".sfenc"
        cc.encrypt_file(
            src, enc_p, bytearray(b"pw-main-v6"),
            keyfile=kf_p, layers=3, params=(1, 8192, 1, 10, 1000), bind_dpapi=True,
            shamir_shares=sh_paths[:2], pqc_pub=pub_p,
            sign_sec=(sec_p, bytearray(b"sec-pw-selftest")), sign_verify_pub=pub_p,
            allow_weak_test_kdf=True,
        )
        meta = {}
        layers, names = cc.decrypt_file(
            enc_p, src + ".out", bytearray(b"pw-main-v6"),
            keyfile=kf_p, meta_out=meta, shamir_shares=sh_paths[1:],
            pqc_sec=sec_p, pqc_pw=bytearray(b"sec-pw-selftest"), verify_pub=pub_p,
            allow_weak_test_kdf=True,
        )
        assert open(src + ".out", "rb").read() == data
        assert meta.get("version") == 6 and meta.get("orig_name") == "top_secret.bin" and meta.get("signer_fp") == fp_key

        # 4) Pass-1 零落盘验证（篡改 1 bit 绝不能生成输出文件）
        bad_p = os.path.join(d, "bad.sfenc")
        raw_bad = bytearray(open(enc_p, "rb").read())
        raw_bad[len(raw_bad) - 12] ^= 0x01
        open(bad_p, "wb").write(raw_bad)
        never_out = os.path.join(d, "never_written.bin")
        try:
            cc.decrypt_file(
                bad_p, never_out, bytearray(b"pw-main-v6"), keyfile=kf_p, shamir_shares=sh_paths[:2],
                pqc_sec=sec_p, pqc_pw=bytearray(b"sec-pw-selftest"), verify_pub=pub_p, allow_weak_test_kdf=True,
            )
            raise AssertionError("Tampered v6 file was accepted")
        except cc.CryptoError:
            assert not os.path.exists(never_out), "Pass-1 failed: output created"

        # 5) 定容双密码抗胁迫隐蔽容器 (1 MiB 标准桶)
        decoy = os.path.join(d, "decoy.txt")
        secret = os.path.join(d, "real.txt")
        open(decoy, "wb").write(b"just grocery list")
        open(secret, "wb").write(b"real confidential payload")
        den_p = os.path.join(d, "container.dat")
        st_p = (2, 1, 8192, 1, 10, 1000)
        cc.encrypt_dual_deniable(
            decoy, secret, den_p, bytearray(b"outer-decoy-pw"), bytearray(b"inner-real-pw"),
            outer_kf=kf_p, inner_shares=sh_paths[:2],
            stealth_params=st_p, target_bucket=1024 * 1024, allow_weak_test_kdf=True,
        )
        assert not cc.is_encrypted(den_p) and os.path.getsize(den_p) == 1024 * 1024
        m1, m2 = {}, {}
        cc.decrypt_file(den_p, os.path.join(d, "o1"), bytearray(b"outer-decoy-pw"), keyfile=kf_p,
                        meta_out=m1, stealth_params=st_p, allow_weak_test_kdf=True)
        cc.decrypt_file(den_p, os.path.join(d, "o2"), bytearray(b"inner-real-pw"), shamir_shares=sh_paths[1:],
                        meta_out=m2, stealth_params=st_p, allow_weak_test_kdf=True)
        assert open(os.path.join(d, "o1"), "rb").read() == b"just grocery list"
        assert open(os.path.join(d, "o2"), "rb").read() == b"real confidential payload"

        lines.append(
            f"PASS v6 engine={eng} layers={layers} algs={names} gid={gid} fp={meta.get('signer_fp')} harden={hinfo}"
        )
    except Exception as e:  # noqa
        lines.append(f"FAIL {type(e).__name__}: {e}")
    finally:
        shutil.rmtree(d, ignore_errors=True)
    with open(report_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def run(argv=None):
    hinfo = ws.harden_process()
    args = sys.argv if argv is None else argv
    if len(args) == 3 and args[1] == "--selftest":
        _selftest(args[2])
    else:
        App(hinfo).mainloop()


if __name__ == "__main__":
    run()
