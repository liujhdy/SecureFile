//! SecureFile v6 Plan B — Pure Rust PyO3 Cryptographic Engine (`securefile_rust`).

mod ciphers;
mod container;
mod kdf;
mod mem;
mod pqc;
mod shamir;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use zeroize::Zeroize;

fn to_py_err(e: String) -> PyErr {
    PyValueError::new_err(e)
}

#[pyfunction]
fn engine_info() -> String {
    "Rust 1.100 / zeroize+VirtualLock+subtle / FIPS-203+204".to_string()
}

#[pyfunction]
fn run_kat(py: Python<'_>) -> PyResult<()> {
    py.allow_threads(ciphers::run_kat).map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (
    in_path, out_path, password, keyfile, shamir_shares,
    dpapi_secret, dpapi_blob, pqc_pub, sign_sec_path, sign_sec_pw, sign_verify_pub,
    salt, layers, algs, t, m, p, scrypt_log_n, pbkdf2_iters,
    chunk, store_orig_name, verify_after, allow_weak_test_kdf
))]
#[allow(clippy::too_many_arguments)]
fn encrypt_file_v6(
    py: Python<'_>,
    in_path: String,
    out_path: String,
    password: Vec<u8>,
    keyfile: Option<String>,
    shamir_shares: Option<Vec<String>>,
    dpapi_secret: Option<Vec<u8>>,
    dpapi_blob: Option<Vec<u8>>,
    pqc_pub: Option<String>,
    sign_sec_path: Option<String>,
    sign_sec_pw: Option<Vec<u8>>,
    sign_verify_pub: Option<String>,
    salt: Vec<u8>,
    layers: u8,
    algs: Vec<u8>,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    chunk: u32,
    store_orig_name: bool,
    verify_after: bool,
    allow_weak_test_kdf: bool,
) -> PyResult<()> {
    py.allow_threads(move || {
        let mut password = password;
        let mut dpapi_secret = dpapi_secret;
        let mut sign_sec_pw = sign_sec_pw;
        let r = container::encrypt_file_v6(
            &in_path,
            &out_path,
            &password,
            keyfile.as_deref(),
            shamir_shares.as_deref(),
            dpapi_secret.as_deref(),
            dpapi_blob.as_deref(),
            pqc_pub.as_deref(),
            sign_sec_path.as_deref(),
            sign_sec_pw.as_deref(),
            sign_verify_pub.as_deref(),
            &salt,
            layers,
            &algs,
            t,
            m,
            p,
            scrypt_log_n,
            pbkdf2_iters,
            chunk,
            store_orig_name,
            verify_after,
            allow_weak_test_kdf,
        );
        password.zeroize();
        if let Some(ref mut v) = dpapi_secret { v.zeroize(); }
        if let Some(ref mut v) = sign_sec_pw { v.zeroize(); }
        r
    })
    .map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (
    in_path, out_path, password, keyfile, shamir_shares,
    dpapi_secret, pqc_sec, pqc_pw, verify_pub, allow_weak_test_kdf
))]
#[allow(clippy::too_many_arguments)]
fn decrypt_file_v6(
    py: Python<'_>,
    in_path: String,
    out_path: String,
    password: Vec<u8>,
    keyfile: Option<String>,
    shamir_shares: Option<Vec<String>>,
    dpapi_secret: Option<Vec<u8>>,
    pqc_sec: Option<String>,
    pqc_pw: Option<Vec<u8>>,
    verify_pub: Option<String>,
    allow_weak_test_kdf: bool,
) -> PyResult<(u8, Vec<u8>, String, String, bool)> {
    py.allow_threads(move || {
        let mut password = password;
        let mut dpapi_secret = dpapi_secret;
        let mut pqc_pw = pqc_pw;
        let r = container::decrypt_file_v6(
            &in_path,
            &out_path,
            &password,
            keyfile.as_deref(),
            shamir_shares.as_deref(),
            dpapi_secret.as_deref(),
            pqc_sec.as_deref(),
            pqc_pw.as_deref(),
            verify_pub.as_deref(),
            allow_weak_test_kdf,
        );
        password.zeroize();
        if let Some(ref mut v) = dpapi_secret { v.zeroize(); }
        if let Some(ref mut v) = pqc_pw { v.zeroize(); }
        r
    })
    .map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (
    in_path, out_path, password, keyfile, shamir_shares,
    algs, layers, t, m, p, scrypt_log_n, pbkdf2_iters,
    target_bucket, chunk, store_orig_name, allow_weak_test_kdf
))]
#[allow(clippy::too_many_arguments)]
fn encrypt_stealth_v6(
    py: Python<'_>,
    in_path: String,
    out_path: String,
    password: Vec<u8>,
    keyfile: Option<String>,
    shamir_shares: Option<Vec<String>>,
    algs: Vec<u8>,
    layers: u8,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    target_bucket: u64,
    chunk: u32,
    store_orig_name: bool,
    allow_weak_test_kdf: bool,
) -> PyResult<()> {
    py.allow_threads(move || {
        let mut password = password;
        let r = container::encrypt_stealth_v6(
            &in_path,
            &out_path,
            &password,
            keyfile.as_deref(),
            shamir_shares.as_deref(),
            &algs,
            layers,
            t,
            m,
            p,
            scrypt_log_n,
            pbkdf2_iters,
            target_bucket,
            chunk,
            store_orig_name,
            allow_weak_test_kdf,
        );
        password.zeroize();
        r
    })
    .map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (
    decoy_path, secret_path, out_path, outer_pw, inner_pw,
    outer_kf, inner_kf, outer_shares, inner_shares,
    algs, layers, t, m, p, scrypt_log_n, pbkdf2_iters,
    target_bucket, chunk, store_orig_name, allow_weak_test_kdf
))]
#[allow(clippy::too_many_arguments)]
fn encrypt_dual_deniable_v6(
    py: Python<'_>,
    decoy_path: String,
    secret_path: String,
    out_path: String,
    outer_pw: Vec<u8>,
    inner_pw: Vec<u8>,
    outer_kf: Option<String>,
    inner_kf: Option<String>,
    outer_shares: Option<Vec<String>>,
    inner_shares: Option<Vec<String>>,
    algs: Vec<u8>,
    layers: u8,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    target_bucket: u64,
    chunk: u32,
    store_orig_name: bool,
    allow_weak_test_kdf: bool,
) -> PyResult<()> {
    py.allow_threads(move || {
        let mut outer_pw = outer_pw;
        let mut inner_pw = inner_pw;
        let r = container::encrypt_dual_deniable_v6(
            &decoy_path,
            &secret_path,
            &out_path,
            &outer_pw,
            &inner_pw,
            outer_kf.as_deref(),
            inner_kf.as_deref(),
            outer_shares.as_deref(),
            inner_shares.as_deref(),
            &algs,
            layers,
            t,
            m,
            p,
            scrypt_log_n,
            pbkdf2_iters,
            target_bucket,
            chunk,
            store_orig_name,
            allow_weak_test_kdf,
        );
        outer_pw.zeroize();
        inner_pw.zeroize();
        r
    })
    .map_err(to_py_err)
}

#[pyfunction]
#[pyo3(signature = (
    in_path, out_path, password, keyfile, shamir_shares,
    layers, t, m, p, scrypt_log_n, pbkdf2_iters, allow_weak_test_kdf
))]
#[allow(clippy::too_many_arguments)]
fn decrypt_stealth_v6(
    py: Python<'_>,
    in_path: String,
    out_path: String,
    password: Vec<u8>,
    keyfile: Option<String>,
    shamir_shares: Option<Vec<String>>,
    layers: u8,
    t: u32,
    m: u32,
    p: u32,
    scrypt_log_n: u8,
    pbkdf2_iters: u32,
    allow_weak_test_kdf: bool,
) -> PyResult<(Vec<u8>, String)> {
    py.allow_threads(move || {
        let mut password = password;
        let r = container::decrypt_stealth_v6(
            &in_path,
            &out_path,
            &password,
            keyfile.as_deref(),
            shamir_shares.as_deref(),
            layers,
            t,
            m,
            p,
            scrypt_log_n,
            pbkdf2_iters,
            allow_weak_test_kdf,
        );
        password.zeroize();
        r
    })
    .map_err(to_py_err)
}

#[pymodule]
fn securefile_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(engine_info, m)?)?;
    m.add_function(wrap_pyfunction!(run_kat, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_file_v6, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_file_v6, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_stealth_v6, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_dual_deniable_v6, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_stealth_v6, m)?)?;
    Ok(())
}
