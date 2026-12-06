"""SecureFile 文件加解密客户端 v5（Security MAX · Windows 加固版）"""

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

APP_TITLE = "SecureFile Security MAX 客户端 v5"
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


def sanitize_filename(name: str) -> str:
    """严格清洗容器内嵌入的文件名，防止路径穿越、保留设备名与控制字符欺骗。"""
    if not name:
        return ""
    base = name.replace("\\", "/").split("/")[-1]
    base = re.sub(r'[\x00-\x1f<>:"/\\|?*\u202e]', "_", base).strip(" .")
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
    """高熵密码生成器：生成 155~185+ bits 密码，直接注入输入框而不经过系统剪贴板。"""

    def __init__(self, master, target_entries, anti_capture: bool = True, on_fill=None):
        super().__init__(master)
        self.title("🎲 高熵密码生成器（不经过剪贴板）")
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
        ent = ttk.Entry(f, textvariable=self.val, font=("Consolas", 11, "bold"), width=46, state="readonly")
        ent.pack(fill="x", pady=6)
        self.lbl_bits = ttk.Label(f, text="", foreground="#1b5e20")
        self.lbl_bits.pack(anchor="w")

        btns = ttk.Frame(f)
        btns.pack(fill="x", pady=(10, 0))
        ttk.Button(btns, text="🔄 重新生成", command=self._regen).pack(side="left")
        ttk.Button(btns, text="✅ 填入密码框（不经剪贴板）", command=self._apply).pack(side="right")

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
        self.lbl_bits.config(text=f"估算信息熵：约 {estimate_entropy_bits(s):.0f} bits（请拍照或抄录保存，关闭即销毁）")

    def _apply(self):
        s = self.val.get()
        for e in self.target_entries:
            e.delete(0, "end")
            e.insert(0, s)
        self.val.set("")
        if self.on_fill:
            self.on_fill()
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
        self.geometry("880x860")
        self.minsize(820, 780)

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

        hdr = ttk.Frame(self)
        hdr.pack(fill="x", padx=14, pady=(8, 2))
        ttk.Label(hdr, text="🔒 " + APP_TITLE, style="Head.TLabel").pack(side="left")
        self.anti_cap = tk.BooleanVar(value=True)
        ttk.Checkbutton(
            hdr, text="🛡 防截屏/防录屏", variable=self.anti_cap,
            command=self._apply_anti_capture
        ).pack(side="right")

        badges = ["三重KDF(Argon2id+scrypt+PBKDF2-SHA3)", "六算法级联", "ML-KEM-1024抗量子", "VirtualLock锁内存"]
        if harden_info.get("dacl_locked"):
            badges.append("进程内存防读取(DACL)")
        badges.append(f"程序SHA3指纹:{self.bin_fp}")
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
        self.nb.add(self.lab["frame"], text="  ⚛ 密钥工坊（抗量子 & 门限分片）  ")

        self.progress = ttk.Progressbar(self, mode="determinate", maximum=1000)
        self.progress.pack(fill="x", padx=12)
        self.status = ttk.Label(self, text="正在执行全组件密码学上电自检（KAT）与性能基准测试…", foreground="#444")
        self.status.pack(anchor="w", padx=12, pady=(4, 8))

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

    def _clear_idle_passwords(self):
        self._idle_job = None
        if self.busy:
            return
        cleared = False
        for grp in (self.dec, self.enc, self.den, self.lab):
            for k in ("pw", "pw2", "pqc_pw", "outer_pw", "inner_pw", "inner_pw2", "kp_pw", "kp_pw2"):
                if k in grp and grp[k].get():
                    grp[k].delete(0, "end")
                    cleared = True
            if "strength" in grp:
                self._update_strength(grp, "pw", "strength")
            if "inner_strength" in grp:
                self._update_strength(grp, "inner_pw", "inner_strength")
        if cleared:
            self.status.config(text="安全保护：密码输入框闲置超过 3 分钟，已自动清空", foreground="#1565c0")

    def _file_row(self, f, row, label, var, cmd, btn="浏览…"):
        ttk.Label(f, text=label).grid(row=row, column=0, sticky="w", pady=3)
        ttk.Entry(f, textvariable=var).grid(row=row, column=1, sticky="ew", padx=6)
        ttk.Button(f, text=btn, command=cmd).grid(row=row, column=2, sticky="ew")

    # ================================================================ Tab 1: 解密
    def _build_dec_tab(self):
        f = ttk.Frame(self.nb, padding=10)
        f.columnconfigure(1, weight=1)
        w = {
            "frame": f, "in": tk.StringVar(), "out": tk.StringVar(),
            "kf": tk.StringVar(), "shamir_list": [],
            "pqc_sec": tk.StringVar(), "verify_pub": tk.StringVar(),
        }
        r = 0
        self._file_row(f, r, "待解密文件：", w["in"], lambda: self._pick_in(w, True)); r += 1
        w["info"] = ttk.Label(f, text="", style="Info.TLabel")
        w["info"].grid(row=r, column=1, columnspan=2, sticky="w", padx=6); r += 1
        w["in"].trace_add("write", lambda *a: self._show_info(w))
        self._file_row(f, r, "输出到：", w["out"], lambda: self._pick_out(w), "另存为…"); r += 1

        ttk.Separator(f).grid(row=r, column=0, columnspan=3, sticky="ew", pady=5); r += 1

        ttk.Label(f, text="解密密码：").grid(row=r, column=0, sticky="w", pady=3)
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

        ttk.Label(f, text="密钥/门限分片：").grid(row=r, column=0, sticky="w", pady=3)
        ent_kf = ttk.Entry(f, textvariable=w["kf"])
        ent_kf.grid(row=r, column=1, sticky="ew", padx=6)
        ent_kf.bind("<KeyRelease>", lambda e: w["shamir_list"].clear())
        kb = ttk.Frame(f)
        kb.grid(row=r, column=2, sticky="ew")
        ttk.Button(kb, text="选密钥/分片…", command=lambda: self._pick_kf_or_shares(w)).pack(side="left")
        ttk.Button(kb, text="清空", width=5, command=lambda: self._clear_kf(w)).pack(side="left", padx=(2, 0))
        r += 1
        ttk.Label(f, text="支持选择单个密钥文件(.key)，或按 Ctrl 多选 Shamir 门限分片(.sfshare)",
                  foreground="#777", font=(FONT, 8)).grid(row=r, column=1, sticky="w", padx=6); r += 1

        pqc_box = ttk.LabelFrame(f, text=" 抗量子私钥与数字签名校验（如加密时启用则填写） ", padding=6)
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

        btn = ttk.Button(f, text="🔓 解密并校验全流完整性", style="Big.TButton",
                         command=lambda: self._start_dec())
        btn.grid(row=r, column=0, columnspan=3, pady=12, sticky="ew")
        w["btn"] = btn
        w["pw"].bind("<Return>", lambda e: self._start_dec())
        w["pqc_pw"].bind("<Return>", lambda e: self._start_dec())
        return w

    # ================================================================ Tab 2: 加密
    def _build_enc_tab(self):
        f = ttk.Frame(self.nb, padding=10)
        f.columnconfigure(1, weight=1)
        w = {
            "frame": f, "in": tk.StringVar(), "out": tk.StringVar(),
            "kf": tk.StringVar(), "shamir_list": [],
            "pqc_pub": tk.StringVar(), "sign_sec": tk.StringVar(),
        }
        r = 0
        self._file_row(f, r, "原始文件：", w["in"], lambda: self._pick_in(w, False)); r += 1
        w["in"].trace_add("write", lambda *a: self._update_estimate())
        self._file_row(f, r, "输出到：", w["out"], lambda: self._pick_out(w), "另存为…"); r += 1

        ttk.Separator(f).grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1

        ttk.Label(f, text="主密码：").grid(row=r, column=0, sticky="w", pady=3)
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

        ttk.Label(f, text="确认密码：").grid(row=r, column=0, sticky="w", pady=3)
        w["pw2"] = ttk.Entry(f, show="●")
        w["pw2"].grid(row=r, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["pw2"])
        w["strength"] = ttk.Label(f, text="强度：-")
        w["strength"].grid(row=r, column=2, sticky="w"); r += 1
        w["pw"].bind("<KeyRelease>", lambda e: self._update_strength(w, "pw", "strength"), add="+")

        ttk.Label(f, text="密钥/门限分片：").grid(row=r, column=0, sticky="w", pady=3)
        ent_kf = ttk.Entry(f, textvariable=w["kf"])
        ent_kf.grid(row=r, column=1, sticky="ew", padx=6)
        ent_kf.bind("<KeyRelease>", lambda e: w["shamir_list"].clear())
        kb = ttk.Frame(f)
        kb.grid(row=r, column=2, sticky="ew")
        ttk.Button(kb, text="选密钥/分片…", command=lambda: self._pick_kf_or_shares(w)).pack(side="left")
        ttk.Button(kb, text="生成", width=5, command=lambda: self._gen_kf(w)).pack(side="left", padx=(2, 0))
        r += 1

        pqc_box = ttk.LabelFrame(f, text=" 可选：混合抗量子公钥加密 (ML-KEM-1024⊕X25519) 与发送方数字签名 ", padding=5)
        pqc_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1
        pqc_box.columnconfigure(1, weight=1)
        self._file_row(pqc_box, 0, "接收方公钥(.sfpub)：", w["pqc_pub"],
                       lambda: self._pick_any(w["pqc_pub"], "选择接收方公钥", [("抗量子公钥", "*.sfpub"), ("所有文件", "*.*")]))
        self._file_row(pqc_box, 1, "发送方签名私钥(.sfsec)：", w["sign_sec"],
                       lambda: self._pick_any(w["sign_sec"], "选择发送方签名私钥", [("抗量子私钥", "*.sfsec"), ("所有文件", "*.*")]))
        ttk.Label(pqc_box, text="签名私钥密码：").grid(row=2, column=0, sticky="w", pady=2)
        w["sign_pw"] = ttk.Entry(pqc_box, show="●")
        w["sign_pw"].grid(row=2, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["sign_pw"])
        ttk.Button(pqc_box, text="清空抗量子", command=lambda: (w["pqc_pub"].set(""), w["sign_sec"].set(""), w["sign_pw"].delete(0, "end"))).grid(row=2, column=2, sticky="ew")

        box = ttk.LabelFrame(f, text=" 六算法级联组合（每层按密钥派生秘密顺序执行） ", padding=5)
        box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1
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
        opt.grid(row=r, column=0, columnspan=3, sticky="ew", pady=3); r += 1
        ttk.Label(opt, text="加密层数：").pack(side="left")
        w["layers"] = tk.IntVar(value=5)
        ttk.Spinbox(opt, from_=1, to=cc.MAX_LAYERS, textvariable=w["layers"], width=4,
                    command=self._update_estimate).pack(side="left")
        ttk.Label(opt, text=f" (1~{cc.MAX_LAYERS})  安全等级：").pack(side="left")
        w["level"] = tk.StringVar(value=cc.DEFAULT_LEVEL)
        cb = ttk.Combobox(opt, textvariable=w["level"], values=list(cc.SECURITY_LEVELS), state="readonly", width=34)
        cb.pack(side="left")
        cb.bind("<<ComboboxSelected>>", lambda e: self._update_estimate())
        w["layers"].trace_add("write", lambda *a: self._update_estimate())

        sec_box = ttk.LabelFrame(f, text=" 隐蔽性、本机绑定与销毁选项 ", padding=5)
        sec_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=3); r += 1
        w["stealth_mode"] = tk.BooleanVar(value=False)
        w["bind_dpapi"] = tk.BooleanVar(value=False)
        w["hide_name"] = tk.BooleanVar(value=False)
        w["shred_src"] = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            sec_box,
            text="👻 零魔数全盲隐身模式（输出纯随机字节流 .dat，无特征头文件；该模式不兼容 DPAPI/抗量子公钥）",
            variable=w["stealth_mode"], command=lambda: self._refresh_enc_out_name(w),
        ).pack(anchor="w")
        ttk.Checkbutton(
            sec_box,
            text="🖥 仅限本机当前 Windows 账户解密（绑定 DPAPI 硬件/系统凭据）",
            variable=w["bind_dpapi"],
        ).pack(anchor="w")
        ttk.Checkbutton(
            sec_box,
            text="🕵 隐藏原文件名与类型（随机文件名输出，真实文件名加密内嵌）",
            variable=w["hide_name"], command=lambda: self._refresh_enc_out_name(w),
        ).pack(anchor="w")
        ttk.Checkbutton(
            sec_box,
            text="🔥 加密并完成磁盘回读校验后，3 轮覆写粉碎原明文文件（不可恢复）",
            variable=w["shred_src"],
        ).pack(anchor="w")

        w["est"] = ttk.Label(f, text="预计解密耗时：测量性能中…", font=(FONT, 9, "bold"))
        w["est"].grid(row=r, column=0, columnspan=3, sticky="w", pady=2); r += 1

        btn = ttk.Button(f, text="🔒 开始安全 MAX 级联加密", style="Big.TButton",
                         command=self._start_enc)
        btn.grid(row=r, column=0, columnspan=3, pady=6, sticky="ew")
        w["btn"] = btn
        w["pw"].bind("<Return>", lambda e: self._start_enc())
        w["pw2"].bind("<Return>", lambda e: self._start_enc())
        return w

    # ================================================================ Tab 3: 抗胁迫隐蔽容器
    def _build_deniable_tab(self):
        f = ttk.Frame(self.nb, padding=10)
        f.columnconfigure(1, weight=1)
        w = {
            "frame": f,
            "decoy_in": tk.StringVar(),
            "secret_in": tk.StringVar(),
            "out": tk.StringVar(),
        }
        r = 0
        ttk.Label(
            f,
            text="在同一个无任何特征魔数的 .dat 文件中同时写入两个完全独立的加密空间：\n"
                 "• 遭遇胁迫时交出「外层伪装密码」，只会解出伪装文件，无法证明内层真实机密存在；\n"
                 "• 输入「内层真实密码」，才能解出真实机密文件。解密永远同时运算双槽位防计时侧信道。",
            foreground="#1565c0", justify="left"
        ).grid(row=r, column=0, columnspan=3, sticky="w", pady=(0, 8)); r += 1

        outer_box = ttk.LabelFrame(f, text=" ① 外层伪装区（被胁迫时可交出的诱饵文件与密码） ", padding=8)
        outer_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1
        outer_box.columnconfigure(1, weight=1)
        self._file_row(outer_box, 0, "外层伪装文件：", w["decoy_in"],
                       lambda: self._pick_any(w["decoy_in"], "选择外层伪装文件", [("所有文件", "*.*")],
                                              on_pick=lambda p: self._suggest_den_out(w, p)))
        ttk.Label(outer_box, text="外层伪装密码：").grid(row=1, column=0, sticky="w", pady=4)
        w["outer_pw"] = ttk.Entry(outer_box, show="●")
        w["outer_pw"].grid(row=1, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["outer_pw"])
        ttk.Button(outer_box, text="⌨ 软键盘",
                   command=lambda: SecureKeypad(self, [("外层伪装密码", w["outer_pw"])],
                                                self.anti_cap.get(), self._reset_idle_timer)).grid(row=1, column=2)

        inner_box = ttk.LabelFrame(f, text=" ② 内层真实机密区（绝不能泄露的真实文件与强密码） ", padding=8)
        inner_box.grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1
        inner_box.columnconfigure(1, weight=1)
        self._file_row(inner_box, 0, "内层机密文件：", w["secret_in"],
                       lambda: self._pick_any(w["secret_in"], "选择内层机密文件", [("所有文件", "*.*")]))
        ttk.Label(inner_box, text="内层真实密码：").grid(row=1, column=0, sticky="w", pady=4)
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

        ttk.Label(inner_box, text="确认内层密码：").grid(row=2, column=0, sticky="w", pady=4)
        w["inner_pw2"] = ttk.Entry(inner_box, show="●")
        w["inner_pw2"].grid(row=2, column=1, sticky="ew", padx=6)
        self._protect_pw_entry(w["inner_pw2"])
        w["inner_strength"] = ttk.Label(inner_box, text="强度：-")
        w["inner_strength"].grid(row=2, column=2, sticky="w")
        w["inner_pw"].bind("<KeyRelease>", lambda e: self._update_strength(w, "inner_pw", "inner_strength"), add="+")

        w["show"] = tk.BooleanVar(value=False)
        ttk.Checkbutton(f, text="显示本页密码", variable=w["show"],
                        command=lambda: self._toggle_show(w, ("outer_pw", "inner_pw", "inner_pw2"))).grid(row=r, column=1, sticky="w"); r += 1

        self._file_row(f, r, "输出隐蔽容器：", w["out"], lambda: self._pick_out(w, ".dat"), "另存为…"); r += 1

        abox = ttk.LabelFrame(f, text=" 加密算法组合（双槽位均采用 2 层三重 KDF 隐身级联） ", padding=6)
        abox.grid(row=r, column=0, columnspan=3, sticky="ew", pady=4); r += 1
        w["algs"] = {}
        for i, a in enumerate(cc.ALL_ALGS):
            v = tk.BooleanVar(value=True)
            w["algs"][a] = v
            ttk.Checkbutton(abox, text=cc.ALGORITHMS[a][0], variable=v).grid(row=i // 3, column=i % 3, sticky="w", padx=8, pady=2)

        btn = ttk.Button(f, text="🎭 生成双密码抗胁迫隐蔽容器（双区回读校验）",
                         style="Big.TButton", command=self._start_deniable)
        btn.grid(row=r, column=0, columnspan=3, pady=12, sticky="ew")
        w["btn"] = btn
        return w

    # ================================================================ Tab 4: 密钥工坊
    def _build_keylab_tab(self):
        f = ttk.Frame(self.nb, padding=12)
        f.columnconfigure(1, weight=1)
        w = {"frame": f, "kp_dir": tk.StringVar(), "kp_name": tk.StringVar(value="my_pqc_key"),
             "sh_dir": tk.StringVar(), "sh_name": tk.StringVar(value="vault_key")}

        # Frame A: 后量子密钥对
        b1 = ttk.LabelFrame(f, text=" ⚛ 混合抗量子非对称密钥对 (ML-KEM-1024 + X25519 + Ed25519) ", padding=10)
        b1.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 12))
        b1.columnconfigure(1, weight=1)
        ttk.Label(b1, text="生成公钥(.sfpub)与口令保护的私钥(.sfsec)。公钥可发给他人为你加密文件或校验签名。",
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

        ttk.Button(b1, text="⚛ 生成 ML-KEM-1024 + X25519 + Ed25519 密钥对",
                   style="Big.TButton", command=self._gen_pqc_pair).grid(row=5, column=0, columnspan=3, pady=(8, 0), sticky="ew")

        # Frame B: Shamir 门限分片
        b2 = ttk.LabelFrame(f, text=" 🧩 Shamir (M, N) 门限密钥分片生成器 (.sfshare) ", padding=10)
        b2.grid(row=1, column=0, columnspan=3, sticky="ew")
        b2.columnconfigure(1, weight=1)
        ttk.Label(b2, text="将 512 位主密钥材料拆分为 N 份分片：凑齐任意 M 份即可作第二因素解密，少于 M 份泄露零信息。",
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

        ttk.Button(b2, text="🧩 生成门限密钥分片文件", style="Big.TButton",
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

    def _pick_kf_or_shares(self, w):
        files = filedialog.askopenfilenames(
            title="选择密钥文件(.key) 或 多选门限分片(.sfshare)",
            filetypes=[("密钥/门限分片", "*.key;*.sfshare"), ("所有文件", "*.*")],
        )
        if not files:
            return
        files = [os.path.normpath(x) for x in files]
        if len(files) > 1 or files[0].lower().endswith(shamir_split.EXTENSION):
            w["shamir_list"] = files
            names = ", ".join(os.path.basename(x) for x in files[:3])
            suffix = "…" if len(files) > 3 else ""
            w["kf"].set(f"[Shamir {len(files)} 个分片] {names}{suffix}")
        else:
            w["shamir_list"] = []
            w["kf"].set(files[0])

    def _clear_kf(self, w):
        w["shamir_list"] = []
        w["kf"].set("")

    def _gen_kf(self, w):
        p = filedialog.asksaveasfilename(title="保存新密钥文件", initialfile="secure.key", defaultextension=".key")
        if not p:
            return
        try:
            cc.generate_keyfile(p)
        except OSError as e:
            return messagebox.showerror(APP_TITLE, f"生成失败：{e}")
        w["shamir_list"] = []
        w["kf"].set(os.path.normpath(p))
        messagebox.showinfo(APP_TITLE, "已生成 4096 字节密码学随机密钥文件。\n请务必妥善备份并与加密文件分开存放！")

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
        if info.get("pqc"):
            parts.append("⚛ 需抗量子私钥(.sfsec)")
        if info.get("shamir"):
            parts.append("🧩 需门限分片(.sfshare)")
        elif info.get("keyfile"):
            parts.append("🔑 需密钥文件")
        if info.get("dpapi"):
            parts.append("🖥 绑定本机账户")
        if info.get("signed"):
            parts.append("✍ 含发送方签名")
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
        algs, layers = self._selected_algs(self.enc), self._get_layers()
        if not algs:
            return None, "⚠ 请至少选择一种加密算法"
        if not 1 <= layers <= cc.MAX_LAYERS:
            return None, f"⚠ 层数需在 1~{cc.MAX_LAYERS} 之间"
        src = self.enc["in"].get().strip()
        size = os.path.getsize(src) if src and os.path.isfile(src) else 0
        secs = cc.estimate_seconds(self.bench, size, layers, algs, self.enc["level"].get())
        return secs, f"{layers} 层 × {len(algs)} 种算法 + 三重KDF"

    def _update_estimate(self):
        if "est" not in self.enc:
            return
        secs, desc = self._estimate()
        if secs is None:
            self.enc["est"].config(text=desc, foreground="#c62828" if "⚠" in desc else "#444")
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
        name = w["kp_name"].get().strip() or "my_pqc_key"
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
            f"混合抗量子密钥对生成成功！\n\n密钥指纹：{fp}\n"
            f"• 公钥（可公开）：{pub_path}\n"
            f"• 私钥（严密保管）：{sec_path}",
        )

    def _gen_shamir_shares(self):
        w = self.lab
        out_dir = w["sh_dir"].get().strip()
        name = w["sh_name"].get().strip() or "vault_key"
        try:
            m, n = int(w["sh_m"].get()), int(w["sh_n"].get())
        except (tk.TclError, ValueError):
            return messagebox.showwarning(APP_TITLE, "请输入有效的 M 和 N 整数")
        if not out_dir or not os.path.isdir(out_dir):
            return messagebox.showwarning(APP_TITLE, "请选择有效的分片保存目录")
        try:
            paths, gid = shamir_split.create_shares(out_dir, name, m, n)
            # 自检：取前 M 份校验可正确恢复
            rec = shamir_split.combine_shares(paths[:m])
            ws.secure_zero(rec)
        except Exception as e:
            return messagebox.showerror(APP_TITLE, f"生成门限分片失败：{e}")
        messagebox.showinfo(
            APP_TITLE,
            f"成功生成 {n} 份门限密钥分片（凑齐任意 {m} 份即可解密）！\n\n"
            f"分片组指纹：{gid}\n保存位置：{out_dir}\n\n"
            "建议将各分片分别保存在不同 U 盘或安全位置。",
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
        shares = list(w.get("shamir_list") or [])
        raw_kf = w["kf"].get().strip()
        if shares:
            for sp in shares:
                if not os.path.isfile(sp):
                    raise ValueError(f"分片文件不存在：{sp}")
            return None, shares
        if not raw_kf:
            return None, None
        if raw_kf.lower().endswith(shamir_split.EXTENSION):
            return None, [raw_kf]
        if not os.path.isfile(raw_kf):
            raise ValueError("密钥文件不存在")
        return raw_kf, None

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
            if info.get("shamir") and not shares:
                return messagebox.showwarning(APP_TITLE, "此文件使用了 Shamir 门限分片保护，请多选足够的 .sfshare 分片文件")
            if info.get("keyfile") and not kf:
                return messagebox.showwarning(APP_TITLE, "此文件需要密钥文件，请先选择密钥文件")

        if os.path.exists(dst) and not messagebox.askyesno(APP_TITLE, f"文件已存在，是否覆盖？\n{dst}"):
            return

        pw_buf = ws.make_locked(pw_str.encode("utf-8"))
        pqc_pw_buf = ws.make_locked(pqc_pw_str.encode("utf-8")) if pqc_pw_str else None
        del pw_str, pqc_pw_str
        w["pw"].delete(0, "end")
        w["pqc_pw"].delete(0, "end")

        self._set_busy(True)
        self.progress["value"] = 0
        threading.Thread(
            target=self._worker_dec, daemon=True,
            args=(src, dst, pw_buf, kf, shares, pqc_sec, pqc_pw_buf, verify_pub)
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
        if not 1 <= layers <= cc.MAX_LAYERS:
            return messagebox.showwarning(APP_TITLE, f"层数需在 1~{cc.MAX_LAYERS} 之间")

        stealth = w["stealth_mode"].get()
        pqc_pub = w["pqc_pub"].get().strip() or None
        sign_sec = w["sign_sec"].get().strip() or None
        sign_pw_str = w["sign_pw"].get()
        bind_dpapi = w["bind_dpapi"].get()
        shred_src = w["shred_src"].get()

        if stealth and (pqc_pub or sign_sec or bind_dpapi):
            return messagebox.showwarning(
                APP_TITLE, "「零魔数全盲隐身模式」不带特征头文件，无法同时使用抗量子公钥、数字签名或本机 DPAPI。\n"
                "如需这些高级功能，请取消勾选隐身模式；或清空公钥与 DPAPI 后使用隐身模式。"
            )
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
                APP_TITLE, "您勾选了「仅限本机当前 Windows 账户解密」。\n重装系统或更换电脑后将无法解封！确定继续吗？"):
            return
        if shred_src and not messagebox.askyesno(
                APP_TITLE, f"警告：加密回读校验通过后将 3 轮覆写永久粉碎原文件：\n{src}\n\n确定继续吗？"):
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
            "stealth": stealth, "bind_dpapi": bind_dpapi, "shred_src": shred_src,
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
        if not decoy or not os.path.isfile(decoy):
            return messagebox.showwarning(APP_TITLE, "请选择有效的外层伪装文件")
        if not secret or not os.path.isfile(secret):
            return messagebox.showwarning(APP_TITLE, "请选择有效的内层机密文件")
        if os.path.abspath(decoy).lower() == os.path.abspath(secret).lower():
            return messagebox.showwarning(APP_TITLE, "外层伪装文件与内层机密文件不能是同一个文件")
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

        self._set_busy(True)
        self.progress["value"] = 0
        threading.Thread(
            target=self._worker_deniable, daemon=True,
            args=(decoy, secret, dst, opw_buf, ipw_buf, algs)
        ).start()

    # ================================================================ 后台线程
    def _worker_dec(self, src, dst, pw_buf, kf, shares, pqc_sec, pqc_pw_buf, verify_pub):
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
                shamir_shares=shares, pqc_sec=pqc_sec, pqc_pw=pqc_pw_buf, verify_pub=verify_pub,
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
                )
                layers = cc.STEALTH_LAYERS
            else:
                cc.encrypt_file(
                    src, dst, pw_buf, kf, opts["layers"], opts["algs"], opts["level"], prog,
                    bind_dpapi=opts["bind_dpapi"], store_orig_name=True, verify_after=True,
                    shamir_shares=shares, pqc_pub=opts["pqc_pub"], sign_sec=opts["sign_sec"],
                )
                layers = opts["layers"]
            if opts.get("shred_src"):
                self.q.put(("progress", 0.99, "正在 3 轮覆写粉碎原明文文件…"))
                ws.shred_file(src, passes=3)
                meta["shredded"] = True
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

    def _worker_deniable(self, decoy, secret, dst, opw_buf, ipw_buf, algs):
        prog = lambda frac, msg: self.q.put(("progress", frac, msg))
        try:
            t0 = time.time()
            cc.encrypt_dual_deniable(decoy, secret, dst, opw_buf, ipw_buf, algs=algs, progress=prog)
            names = [cc.ALGORITHMS[a][0] for a in algs]
            self.q.put(("done", "den", dst, cc.STEALTH_LAYERS, names, time.time() - t0, {"stealth": True}))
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
                    self.status.config(text="就绪 · 六算法 / 三重KDF / ML-KEM-1024 上电自检（KAT）全部通过", foreground="#1b5e20")
                    self._update_estimate()
                elif kind == "bench_err":
                    self.status.config(text="自检或性能测试失败：" + item[1], foreground="#c62828")
                elif kind == "done":
                    self._on_done(*item[1:])
                elif kind == "error":
                    _, is_dec, err = item
                    if is_dec and ("错误" in err or "无权" in err or "不一致" in err or "失败" in err):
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
                        os.replace(dst, cand)
                        dst = cand
                    except OSError:
                        pass
            sig_note = ""
            if meta.get("signer_fp"):
                sig_note = f"\n✅ 发送方 Ed25519 数字签名验证通过！签名指纹：{meta['signer_fp']}"
            elif meta.get("signed_unverified"):
                sig_note = "\nℹ 此文件带有发送方数字签名（本次未选择发送方公钥，未执行验签）"
            msg = f"解密成功：{layers} 层还原与全流完整性校验通过（{fmt_time(secs)}）"
            detail = f"{msg}\n算法：{algos}{sig_note}\n输出：{dst}"
        elif mode == "den":
            msg = f"双密码抗胁迫隐蔽容器生成并校验通过（{fmt_time(secs)}）"
            detail = f"{msg}\n算法：{algos}\n输出：{dst}"
        else:
            extra = " · 零特征隐身" if meta.get("stealth") else " · 磁盘回读校验通过"
            if meta.get("shredded"):
                extra += " · 原文件已 3 轮粉碎"
            msg = f"加密成功：{layers} 层 × {len(names)} 种算法{extra}（{fmt_time(secs)}）"
            detail = f"{msg}\n算法：{algos}\n输出：{dst}"

        self.status.config(text=msg, foreground="#1b5e20")
        if mode == "dec" and cc.is_encrypted(dst):
            if messagebox.askyesno(APP_TITLE, detail + "\n\n检测到输出仍是加密文件（嵌套加密）。是否继续解密内层？"):
                self._set_input(self.dec, dst, True)
                self.dec["pw"].focus_set()
                return
        if messagebox.askyesno(APP_TITLE, detail + "\n\n是否打开所在文件夹？"):
            os.startfile(os.path.dirname(dst))


def _selftest(report_path):
    """SecureFile.exe --selftest <报告文件>：验证打包后全部安全 MAX 组件可用。"""
    import shutil
    import tempfile
    lines = []
    d = tempfile.mkdtemp()
    try:
        hinfo = ws.harden_process()
        cc.run_kat(force=True)

        # 1) Shamir (2, 3) 分片
        sh_paths, gid = shamir_split.create_shares(d, "st", 2, 3)

        # 2) ML-KEM-1024 + X25519 + Ed25519 密钥对
        pub_p = os.path.join(d, "r.sfpub")
        sec_p = os.path.join(d, "r.sfsec")
        pqc_keys.generate_keypair(pub_p, sec_p, bytearray(b"sec-pw-selftest"), fast_kdf=True)

        # 3) 标准 v5: 6算法 + Shamir + PQC + Ed25519签名 + DPAPI
        src = os.path.join(d, "top_secret.bin")
        data = secrets.token_bytes(1024 * 1024 + 321)
        with open(src, "wb") as f:
            f.write(data)
        cc.encrypt_file(
            src, src + ".sfenc", bytearray(b"pw-main-v5"),
            layers=2, params=(1, 8192, 1), bind_dpapi=True,
            shamir_shares=sh_paths[:2], pqc_pub=pub_p,
            sign_sec=(sec_p, bytearray(b"sec-pw-selftest")),
        )
        meta = {}
        layers, names = cc.decrypt_file(
            src + ".sfenc", src + ".out", bytearray(b"pw-main-v5"),
            meta_out=meta, shamir_shares=sh_paths[1:],
            pqc_sec=sec_p, pqc_pw=bytearray(b"sec-pw-selftest"), verify_pub=pub_p,
        )
        assert open(src + ".out", "rb").read() == data
        assert meta.get("orig_name") == "top_secret.bin" and meta.get("signer_fp")

        # 4) 双密码抗胁迫隐蔽容器
        decoy = os.path.join(d, "decoy.txt")
        secret = os.path.join(d, "real.txt")
        open(decoy, "wb").write(b"just grocery list")
        open(secret, "wb").write(b"real confidential payload")
        den_p = os.path.join(d, "container.dat")
        cc.encrypt_dual_deniable(
            decoy, secret, den_p, bytearray(b"outer-decoy-pw"), bytearray(b"inner-real-pw"),
            stealth_params=(1, 8192, 1, 12, 1000),
        )
        assert not cc.is_encrypted(den_p)
        m1, m2 = {}, {}
        cc.decrypt_file(den_p, os.path.join(d, "o1"), bytearray(b"outer-decoy-pw"), meta_out=m1,
                        stealth_params=(1, 8192, 1, 12, 1000))
        cc.decrypt_file(den_p, os.path.join(d, "o2"), bytearray(b"inner-real-pw"), meta_out=m2,
                        stealth_params=(1, 8192, 1, 12, 1000))
        assert open(os.path.join(d, "o1"), "rb").read() == b"just grocery list"
        assert open(os.path.join(d, "o2"), "rb").read() == b"real confidential payload"

        lines.append(f"PASS v5 layers={layers} algs={names} gid={gid} fp={meta.get('signer_fp')} harden={hinfo}")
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
