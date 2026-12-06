//! Windows 物理内存锁页、常量时间比较、CSPRNG 与安全文件粉碎模块。

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};

use subtle::ConstantTimeEq;
use zeroize::Zeroize;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn VirtualLock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
    fn VirtualUnlock(lpAddress: *const core::ffi::c_void, dwSize: usize) -> i32;
}

/// 物理锁页 + 释放强制清零的敏感字节缓冲区。
pub struct LockedVec {
    buf: Vec<u8>,
    locked_ptr: *const u8,
    locked_len: usize,
}

unsafe impl Send for LockedVec {}
unsafe impl Sync for LockedVec {}

impl LockedVec {
    pub fn zeros(len: usize) -> Self {
        let mut s = Self {
            buf: vec![0u8; len],
            locked_ptr: core::ptr::null(),
            locked_len: 0,
        };
        s.try_lock();
        s
    }

    pub fn from_slice(src: &[u8]) -> Self {
        let mut s = Self::zeros(src.len());
        s.buf.copy_from_slice(src);
        s
    }

    pub fn from_vec_zeroing(mut src: Vec<u8>) -> Self {
        let s = Self::from_slice(&src);
        src.zeroize();
        s
    }

    fn try_lock(&mut self) {
        #[cfg(windows)]
        {
            if !self.buf.is_empty() {
                let ptr = self.buf.as_ptr();
                let len = self.buf.len();
                let ok = unsafe { VirtualLock(ptr as *const core::ffi::c_void, len) };
                if ok != 0 {
                    self.locked_ptr = ptr;
                    self.locked_len = len;
                }
            }
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl Deref for LockedVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.buf
    }
}

impl DerefMut for LockedVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

impl AsRef<[u8]> for LockedVec {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for LockedVec {
    fn drop(&mut self) {
        self.buf.zeroize();
        #[cfg(windows)]
        {
            if !self.locked_ptr.is_null() && self.locked_len > 0 {
                unsafe {
                    let _ = VirtualUnlock(self.locked_ptr as *const core::ffi::c_void, self.locked_len);
                }
            }
        }
    }
}

/// 常量时间字节比较（零早停）。
#[inline]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

/// 操作系统 CSPRNG 填充字节。
pub fn rand_bytes(out: &mut [u8]) -> Result<(), String> {
    getrandom::getrandom(out).map_err(|e| format!("系统 CSPRNG 失败：{e}"))
}

pub fn rand_array<const N: usize>() -> Result<[u8; N], String> {
    let mut a = [0u8; N];
    rand_bytes(&mut a)?;
    Ok(a)
}

/// 无偏拒绝采样随机整数 [0, bound)。
pub fn rand_below_u64(bound: u64) -> Result<u64, String> {
    if bound <= 1 {
        return Ok(0);
    }
    let zone = u64::MAX - (u64::MAX % bound);
    loop {
        let b = rand_array::<8>()?;
        let v = u64::from_be_bytes(b);
        if v < zone {
            return Ok(v % bound);
        }
    }
}

pub fn tmp_path(out_path: &Path) -> Result<PathBuf, String> {
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let r = rand_array::<12>()?;
    Ok(parent.join(format!(".{}.part", hex::encode(r))))
}

pub fn shred_file_best_effort(path: &Path, passes: usize) {
    if !path.is_file() {
        return;
    }
    if let Ok(meta) = std::fs::metadata(path) {
        let size = meta.len();
        if size > 0 {
            if let Ok(mut f) = OpenOptions::new().read(true).write(true).open(path) {
                let mut blk = vec![0u8; 65536];
                for p in 0..passes {
                    if f.seek(SeekFrom::Start(0)).is_err() {
                        break;
                    }
                    let mut rem = size;
                    while rem > 0 {
                        let n = (rem.min(blk.len() as u64)) as usize;
                        if p == passes.saturating_sub(1) {
                            blk[..n].fill(0);
                        } else {
                            let _ = rand_bytes(&mut blk[..n]);
                        }
                        if f.write_all(&blk[..n]).is_err() {
                            break;
                        }
                        rem -= n as u64;
                    }
                    let _ = f.flush();
                    let _ = f.sync_all();
                }
            }
        }
    }
    let _ = std::fs::remove_file(path);
}
