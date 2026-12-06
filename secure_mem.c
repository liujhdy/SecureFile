/*
 * SecureFile v6 C11 Hardened Microkernel (secure_mem.dll)
 *  - VirtualAlloc + VirtualLock + barrier-protected SecureZeroMemory
 *  - Strict branchless constant-time memory comparison (sm_ct_memeq)
 *  - Strict branchless constant-time GF(2^8) Shamir arithmetic (0x11B)
 *  - RFC draft-irtf-cfrg-xchacha HChaCha20 (stack state zeroized)
 *  - DJB Salsa20/20 in-place stream cipher (stack state zeroized)
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#ifdef _WIN32
#define SM_API __declspec(dllexport)
#else
#define SM_API
#endif

SM_API void sm_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) return;
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
}

SM_API int sm_init_workingset(size_t min_bytes, size_t max_bytes) {
    HANDLE hp = GetCurrentProcess();
    if (SetProcessWorkingSetSizeEx(hp, min_bytes, max_bytes, 0)) {
        return 1;
    }
    return SetProcessWorkingSetSize(hp, min_bytes, max_bytes) ? 1 : 0;
}

SM_API void *sm_alloc_locked(size_t len, int *out_locked) {
    if (out_locked) *out_locked = 0;
    if (len == 0) return NULL;
    void *p = VirtualAlloc(NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    if (VirtualLock(p, len)) {
        if (out_locked) *out_locked = 1;
    }
    return p;
}

SM_API void sm_zero_free(void *ptr, size_t len, int was_locked) {
    if (!ptr) return;
    sm_secure_zero(ptr, len);
    if (was_locked && len > 0) {
        VirtualUnlock(ptr, len);
    }
    VirtualFree(ptr, 0, MEM_RELEASE);
}

SM_API int sm_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    if (!a || !b) return 0;
    uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    /* Return 1 iff diff == 0, branchlessly */
    uint32_t d = (uint32_t)diff;
    return (int)(((d - 1U) >> 31) & 1U);
}

/* ================= Constant-Time Branchless GF(2^8) (poly 0x11B) ================= */
SM_API uint8_t sm_gf256_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0;
    for (int i = 0; i < 8; i++) {
        uint8_t bit_mask = (uint8_t)-(int8_t)(b & 1U);
        p ^= (uint8_t)(a & bit_mask);
        uint8_t hi_mask = (uint8_t)-(int8_t)(a >> 7);
        a = (uint8_t)((uint8_t)(a << 1) ^ (uint8_t)(0x1BU & hi_mask));
        b >>= 1;
    }
    return p;
}

/* Fixed addition chain for a^254 in GF(2^8): zero secret-dependent branches */
SM_API uint8_t sm_gf256_inv(uint8_t a) {
    uint8_t a2 = sm_gf256_mul(a, a);          /* a^2 */
    uint8_t a3 = sm_gf256_mul(a2, a);         /* a^3 */
    uint8_t a6 = sm_gf256_mul(a3, a3);        /* a^6 */
    uint8_t a7 = sm_gf256_mul(a6, a);         /* a^7 */
    uint8_t a14 = sm_gf256_mul(a7, a7);       /* a^14 */
    uint8_t a15 = sm_gf256_mul(a14, a);       /* a^15 */
    uint8_t a30 = sm_gf256_mul(a15, a15);     /* a^30 */
    uint8_t a60 = sm_gf256_mul(a30, a30);     /* a^60 */
    uint8_t a63 = sm_gf256_mul(a60, a3);      /* a^63 */
    uint8_t a126 = sm_gf256_mul(a63, a63);    /* a^126 */
    uint8_t a127 = sm_gf256_mul(a126, a);     /* a^127 */
    return sm_gf256_mul(a127, a127);          /* a^254 */
}

/* coeffs layout: secret_len * (m - 1), out_shares layout: n * secret_len */
SM_API int sm_shamir_eval(
    const uint8_t *secret, size_t secret_len,
    const uint8_t *coeffs, uint8_t m, uint8_t n,
    uint8_t *out_shares
) {
    if (!secret || !coeffs || !out_shares || m < 2 || m > n || n > 16 || secret_len == 0) {
        return 0;
    }
    size_t deg = (size_t)(m - 1);
    for (size_t idx = 0; idx < secret_len; idx++) {
        uint8_t c0 = secret[idx];
        const uint8_t *ci = coeffs + idx * deg;
        for (uint8_t x_idx = 0; x_idx < n; x_idx++) {
            uint8_t x = (uint8_t)(x_idx + 1U);
            uint8_t val = 0;
            for (size_t d = deg; d > 0; d--) {
                val = (uint8_t)(sm_gf256_mul(val, x) ^ ci[d - 1]);
            }
            out_shares[(size_t)x_idx * secret_len + idx] = (uint8_t)(sm_gf256_mul(val, x) ^ c0);
        }
    }
    return 1;
}

/* Evaluate Lagrange interpolation at any target_x (0 recovers secret, >0 cross-checks extra share) */
SM_API int sm_shamir_eval_at(
    const uint8_t *xs, const uint8_t *ys, uint8_t m,
    size_t secret_len, uint8_t target_x, uint8_t *out_buf
) {
    if (!xs || !ys || !out_buf || m < 2 || m > 16 || secret_len == 0) {
        return 0;
    }
    for (uint8_t i = 0; i < m; i++) {
        if (xs[i] == 0) return 0;
        for (uint8_t j = (uint8_t)(i + 1); j < m; j++) {
            if (xs[i] == xs[j]) return 0;
        }
    }
    memset(out_buf, 0, secret_len);
    for (uint8_t i = 0; i < m; i++) {
        uint8_t xi = xs[i];
        uint8_t li = 1;
        for (uint8_t j = 0; j < m; j++) {
            if (i == j) continue;
            uint8_t xj = xs[j];
            uint8_t num = (uint8_t)(target_x ^ xj);
            uint8_t den = (uint8_t)(xi ^ xj);
            li = sm_gf256_mul(li, sm_gf256_mul(num, sm_gf256_inv(den)));
        }
        const uint8_t *yi = ys + (size_t)i * secret_len;
        for (size_t k = 0; k < secret_len; k++) {
            out_buf[k] ^= sm_gf256_mul(yi[k], li);
        }
    }
    return 1;
}

SM_API int sm_shamir_combine(
    const uint8_t *xs, const uint8_t *ys, uint8_t m,
    size_t secret_len, uint8_t *out_secret
) {
    return sm_shamir_eval_at(xs, ys, m, secret_len, 0, out_secret);
}

/* ================= Little-Endian Helpers ================= */
static inline uint32_t load32_le(const uint8_t *p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline void store32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static inline uint32_t rotl32(uint32_t v, int c) {
    return (v << c) | (v >> (32 - c));
}

/* ================= RFC draft-irtf-cfrg-xchacha HChaCha20 ================= */
#define CC_QR(a, b, c, d) do { \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8);  \
    c += d; b ^= c; b = rotl32(b, 7);  \
} while (0)

SM_API void sm_hchacha20(const uint8_t key[32], const uint8_t nonce16[16], uint8_t out_subkey[32]) {
    uint32_t s[16];
    s[0]  = 0x61707865U; /* "expa" */
    s[1]  = 0x3320646EU; /* "nd 3" */
    s[2]  = 0x79622D32U; /* "2-by" */
    s[3]  = 0x6B206574U; /* "te k" */
    for (int i = 0; i < 8; i++) s[4 + i]  = load32_le(key + i * 4);
    for (int i = 0; i < 4; i++) s[12 + i] = load32_le(nonce16 + i * 4);

    for (int r = 0; r < 10; r++) {
        CC_QR(s[0], s[4], s[8],  s[12]);
        CC_QR(s[1], s[5], s[9],  s[13]);
        CC_QR(s[2], s[6], s[10], s[14]);
        CC_QR(s[3], s[7], s[11], s[15]);
        CC_QR(s[0], s[5], s[10], s[15]);
        CC_QR(s[1], s[6], s[11], s[12]);
        CC_QR(s[2], s[7], s[8],  s[13]);
        CC_QR(s[3], s[4], s[9],  s[14]);
    }
    for (int i = 0; i < 4; i++) store32_le(out_subkey + i * 4, s[i]);
    for (int i = 0; i < 4; i++) store32_le(out_subkey + 16 + i * 4, s[12 + i]);
    sm_secure_zero(s, sizeof(s));
}

/* ================= DJB Salsa20/20 In-Place Stream Cipher ================= */
static void salsa20_block(const uint32_t in[16], uint8_t out[64]) {
    uint32_t x[16];
    memcpy(x, in, sizeof(x));
    for (int r = 0; r < 10; r++) {
        /* Column rounds */
        x[4]  ^= rotl32(x[0]  + x[12], 7);  x[8]  ^= rotl32(x[4]  + x[0],  9);
        x[12] ^= rotl32(x[8]  + x[4],  13); x[0]  ^= rotl32(x[12] + x[8],  18);

        x[9]  ^= rotl32(x[5]  + x[1],  7);  x[13] ^= rotl32(x[9]  + x[5],  9);
        x[1]  ^= rotl32(x[13] + x[9],  13); x[5]  ^= rotl32(x[1]  + x[13], 18);

        x[14] ^= rotl32(x[10] + x[6],  7);  x[2]  ^= rotl32(x[14] + x[10], 9);
        x[6]  ^= rotl32(x[2]  + x[14], 13); x[10] ^= rotl32(x[6]  + x[2],  18);

        x[3]  ^= rotl32(x[15] + x[11], 7);  x[7]  ^= rotl32(x[3]  + x[15], 9);
        x[11] ^= rotl32(x[7]  + x[3],  13); x[15] ^= rotl32(x[11] + x[7],  18);

        /* Row rounds */
        x[1]  ^= rotl32(x[0]  + x[3],  7);  x[2]  ^= rotl32(x[1]  + x[0],  9);
        x[3]  ^= rotl32(x[2]  + x[1],  13); x[0]  ^= rotl32(x[3]  + x[2],  18);

        x[6]  ^= rotl32(x[5]  + x[4],  7);  x[7]  ^= rotl32(x[6]  + x[5],  9);
        x[4]  ^= rotl32(x[7]  + x[6],  13); x[5]  ^= rotl32(x[4]  + x[7],  18);

        x[11] ^= rotl32(x[10] + x[9],  7);  x[8]  ^= rotl32(x[11] + x[10], 9);
        x[9]  ^= rotl32(x[8]  + x[11], 13); x[10] ^= rotl32(x[9]  + x[8],  18);

        x[12] ^= rotl32(x[15] + x[14], 7);  x[13] ^= rotl32(x[12] + x[15], 9);
        x[14] ^= rotl32(x[13] + x[12], 13); x[15] ^= rotl32(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; i++) {
        store32_le(out + i * 4, x[i] + in[i]);
    }
    sm_secure_zero(x, sizeof(x));
}

SM_API void sm_salsa20_xor(const uint8_t key[32], const uint8_t nonce8[8], uint8_t *buf, size_t len) {
    if (!key || !nonce8 || !buf || len == 0) return;
    uint32_t st[16];
    uint8_t ks[64];
    st[0]  = 0x61707865U;
    st[1]  = load32_le(key + 0);
    st[2]  = load32_le(key + 4);
    st[3]  = load32_le(key + 8);
    st[4]  = load32_le(key + 12);
    st[5]  = 0x3320646EU;
    st[6]  = load32_le(nonce8 + 0);
    st[7]  = load32_le(nonce8 + 4);
    st[8]  = 0;
    st[9]  = 0;
    st[10] = 0x79622D32U;
    st[11] = load32_le(key + 16);
    st[12] = load32_le(key + 20);
    st[13] = load32_le(key + 24);
    st[14] = load32_le(key + 28);
    st[15] = 0x6B206574U;

    size_t off = 0;
    uint64_t ctr = 0;
    while (off < len) {
        st[8] = (uint32_t)(ctr & 0xFFFFFFFFULL);
        st[9] = (uint32_t)(ctr >> 32);
        salsa20_block(st, ks);
        size_t take = len - off;
        if (take > 64) take = 64;
        for (size_t i = 0; i < take; i++) {
            buf[off + i] ^= ks[i];
        }
        off += take;
        ctr++;
    }
    sm_secure_zero(st, sizeof(st));
    sm_secure_zero(ks, sizeof(ks));
}
