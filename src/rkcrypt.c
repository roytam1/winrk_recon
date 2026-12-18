/*
 * rkcrypt.c - WinRK archive encryption helpers (C89/MSVC6 compatible)
 */
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include "rkcrypt.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

static u32 rol32(u32 x, int n) { return (x << n) | (x >> (32 - n)); }

/* ===================== SHA-1 (WinRK raw output) ===================== */
typedef struct {
    u32 st[5];
    u32 cnt_lo, cnt_hi;
    u8 buf[64];
    u32 buflen;
} Sha1;

static void sha1_transform(Sha1 *s, const u8 block[64])
{
    u32 w[80];
    u32 a, b, c, d, e;
    u32 f, k, temp;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((u32)block[i * 4] << 24) | ((u32)block[i * 4 + 1] << 16) |
               ((u32)block[i * 4 + 2] << 8) | (u32)block[i * 4 + 3];
    }
    for (i = 16; i < 80; i++) {
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    a = s->st[0]; b = s->st[1]; c = s->st[2]; d = s->st[3]; e = s->st[4];
    for (i = 0; i < 80; i++) {
        if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
        temp = rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol32(b, 30); b = a; a = temp;
    }
    s->st[0] += a; s->st[1] += b; s->st[2] += c; s->st[3] += d; s->st[4] += e;
}

static void sha1_init(Sha1 *s)
{
    s->st[0] = 0x67452301u;
    s->st[1] = 0xEFCDAB89u;
    s->st[2] = 0x98BADCFEu;
    s->st[3] = 0x10325476u;
    s->st[4] = 0xC3D2E1F0u;
    s->cnt_lo = 0;
    s->cnt_hi = 0;
    s->buflen = 0;
}

static void sha1_update(Sha1 *s, const u8 *p, u32 n)
{
    u32 old = s->cnt_lo;
    s->cnt_lo += n << 3;
    if (s->cnt_lo < old) s->cnt_hi++;
    s->cnt_hi += n >> 29;
    if (s->buflen) {
        u32 need = 64u - s->buflen;
        if (n < need) {
            memcpy(s->buf + s->buflen, p, n);
            s->buflen += n;
            return;
        }
        memcpy(s->buf + s->buflen, p, need);
        sha1_transform(s, s->buf);
        p += need;
        n -= need;
        s->buflen = 0;
    }
    while (n >= 64u) {
        sha1_transform(s, p);
        p += 64;
        n -= 64u;
    }
    if (n) {
        memcpy(s->buf, p, n);
        s->buflen = n;
    }
}

/* Output the 5 state words in little-endian byte order (WinRK's raw form). */
static void sha1_final_raw(Sha1 *s, u8 out[20])
{
    int i;
    u8 block[64];
    u32 bits_lo = s->cnt_lo, bits_hi = s->cnt_hi;
    u32 pos = s->buflen;
    memset(block, 0, sizeof(block));
    if (pos) memcpy(block, s->buf, pos);
    block[pos] = 0x80;
    pos++;
    if (pos > 56u) {
        sha1_transform(s, block);
        memset(block, 0, sizeof(block));
    }
    block[56] = (u8)(bits_hi >> 24);
    block[57] = (u8)(bits_hi >> 16);
    block[58] = (u8)(bits_hi >> 8);
    block[59] = (u8)bits_hi;
    block[60] = (u8)(bits_lo >> 24);
    block[61] = (u8)(bits_lo >> 16);
    block[62] = (u8)(bits_lo >> 8);
    block[63] = (u8)bits_lo;
    sha1_transform(s, block);
    for (i = 0; i < 5; i++) {
        out[i * 4] = (u8)s->st[i];
        out[i * 4 + 1] = (u8)(s->st[i] >> 8);
        out[i * 4 + 2] = (u8)(s->st[i] >> 16);
        out[i * 4 + 3] = (u8)(s->st[i] >> 24);
    }
}

/* ===================== SHA-256 (standard FIPS 180-4) ===================== */
typedef struct {
    u32 st[8];
    u32 cnt_lo, cnt_hi;
    u8 buf[64];
    u32 buflen;
} Sha256;

static const u32 g_k256[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static u32 ror32(u32 x, int n) { return (x >> n) | (x << (32 - n)); }

static void sha256_transform(Sha256 *s, const u8 block[64])
{
    u32 w[64];
    u32 a, b, c, d, e, f, g, h;
    u32 s0, s1, ch, maj, t1, t2;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((u32)block[i * 4] << 24) | ((u32)block[i * 4 + 1] << 16) |
               ((u32)block[i * 4 + 2] << 8) | (u32)block[i * 4 + 3];
    }
    for (i = 16; i < 64; i++) {
        s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = s->st[0]; b = s->st[1]; c = s->st[2]; d = s->st[3];
    e = s->st[4]; f = s->st[5]; g = s->st[6]; h = s->st[7];
    for (i = 0; i < 64; i++) {
        s1 = ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25);
        ch = (e & f) ^ ((~e) & g);
        t1 = h + s1 + ch + g_k256[i] + w[i];
        s0 = ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22);
        maj = (a & b) ^ (a & c) ^ (b & c);
        t2 = s0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    s->st[0] += a; s->st[1] += b; s->st[2] += c; s->st[3] += d;
    s->st[4] += e; s->st[5] += f; s->st[6] += g; s->st[7] += h;
}

static void sha256_init(Sha256 *s)
{
    s->st[0] = 0x6a09e667u; s->st[1] = 0xbb67ae85u;
    s->st[2] = 0x3c6ef372u; s->st[3] = 0xa54ff53au;
    s->st[4] = 0x510e527fu; s->st[5] = 0x9b05688cu;
    s->st[6] = 0x1f83d9abu; s->st[7] = 0x5be0cd19u;
    s->cnt_lo = 0; s->cnt_hi = 0; s->buflen = 0;
}

static void sha256_update(Sha256 *s, const u8 *p, u32 n)
{
    u32 old = s->cnt_lo;
    s->cnt_lo += n << 3;
    if (s->cnt_lo < old) s->cnt_hi++;
    s->cnt_hi += n >> 29;
    if (s->buflen) {
        u32 need = 64u - s->buflen;
        if (n < need) {
            memcpy(s->buf + s->buflen, p, n);
            s->buflen += n;
            return;
        }
        memcpy(s->buf + s->buflen, p, need);
        sha256_transform(s, s->buf);
        p += need; n -= need; s->buflen = 0;
    }
    while (n >= 64u) {
        sha256_transform(s, p);
        p += 64; n -= 64u;
    }
    if (n) { memcpy(s->buf, p, n); s->buflen = n; }
}

static void sha256_final(Sha256 *s, u8 out[32])
{
    u8 block[64];
    u32 bits_lo = s->cnt_lo, bits_hi = s->cnt_hi;
    u32 pos = s->buflen;
    int i;
    memset(block, 0, sizeof(block));
    if (pos) memcpy(block, s->buf, pos);
    block[pos] = 0x80;
    pos++;
    if (pos > 56u) {
        sha256_transform(s, block);
        memset(block, 0, sizeof(block));
    }
    block[56] = (u8)(bits_hi >> 24);
    block[57] = (u8)(bits_hi >> 16);
    block[58] = (u8)(bits_hi >> 8);
    block[59] = (u8)bits_hi;
    block[60] = (u8)(bits_lo >> 24);
    block[61] = (u8)(bits_lo >> 16);
    block[62] = (u8)(bits_lo >> 8);
    block[63] = (u8)bits_lo;
    sha256_transform(s, block);
    for (i = 0; i < 8; i++) {
        out[i * 4] = (u8)(s->st[i] >> 24);
        out[i * 4 + 1] = (u8)(s->st[i] >> 16);
        out[i * 4 + 2] = (u8)(s->st[i] >> 8);
        out[i * 4 + 3] = (u8)s->st[i];
    }
}

static void sha256_bytes(const u8 *p, u32 n, u8 out[32])
{
    Sha256 s;
    sha256_init(&s);
    sha256_update(&s, p, n);
    sha256_final(&s, out);
}

/* ===================== password conversion ===================== */
/* Convert a narrow password string from code page `cp` (CP_ACP or CP_UTF8)
 * to UTF-16LE bytes.  This matches the Unicode text entered in WinRK's
 * password dialog on Windows.  Returns malloc'ed buffer or NULL on failure;
 * *outlen receives the byte count excluding any NUL terminator. */
static u8 *password_utf16_cp(UINT cp, const char *password, u32 *outlen)
{
    int wlen;
    WCHAR *w = 0;
    u8 *buf;
    u32 n;
    u32 i;
    if (!password) return 0;
    wlen = MultiByteToWideChar(cp, 0, password, -1, (LPWSTR)0, 0);
    if (wlen > 0) {
        w = (WCHAR *)malloc(sizeof(WCHAR) * (size_t)wlen);
        if (!w) return 0;
        if (MultiByteToWideChar(cp, 0, password, -1, w, wlen) <= 0) {
            free(w);
            w = 0;
        }
    }
    if (w) {
        n = (u32)(wlen - 1);
        buf = (u8 *)malloc((size_t)n * 2u + 2u);
        if (!buf) { free(w); return 0; }
        for (i = 0; i < n; i++) {
            unsigned int c = (unsigned int)w[i];
            buf[i * 2] = (u8)(c & 0xFFu);
            buf[i * 2 + 1] = (u8)((c >> 8) & 0xFFu);
        }
        free(w);
    } else {
        /* No conversion possible (empty environment/error): preserve the
         * legacy byte-wise behavior rather than silently changing input. */
        n = (u32)strlen(password);
        buf = (u8 *)malloc((size_t)n * 2u + 2u);
        if (!buf) return 0;
        for (i = 0; i < n; i++) {
            buf[i * 2] = (u8)password[i];
            buf[i * 2 + 1] = 0;
        }
    }
    buf[n * 2] = 0;
    buf[n * 2 + 1] = 0;
    *outlen = n * 2u;
    return buf;
}

static void kdf_legacy_utf16(int method, const u8 *pw, u32 pwlen,
                             unsigned char key[32])
{
    int keylen = rk_cipher_keylen(method);
    u8 h[32], tmp[32];
    int i;
    if (keylen <= 0 || !pw) { memset(key, 0, 32); return; }
    sha256_bytes(pw, pwlen, h);
    for (i = 0; i < 20000; i++) {
        sha256_bytes(h, 32, tmp);
        memcpy(h, tmp, 32);
    }
    memcpy(key, h, (size_t)keylen);
}

static void kdf_salted_utf16(int method, const u8 *pw, u32 pwlen,
                             const unsigned char *salt, unsigned int saltlen,
                             unsigned char key[32])
{
    int keylen = rk_cipher_keylen(method);
    u8 h[32];
    u8 buf[96];
    int i;
    if (keylen <= 0 || !pw || !salt || saltlen > 64u) {
        memset(key, 0, 32);
        return;
    }
    sha256_bytes(pw, pwlen, h);
    for (i = 0; i < 20000; i++) {
        memcpy(buf, h, 32);
        memcpy(buf + 32, salt, saltlen);
        sha256_bytes(buf, 32u + saltlen, h);
    }
    memcpy(key, h, (size_t)keylen);
}

/* ===================== KDF / verifier ===================== */
void rk_kdf_legacy(int method, const char *password, unsigned char key[32])
{
    u8 *pw;
    u32 pwlen = 0;
    if (!password) { memset(key, 0, 32); return; }
    pw = password_utf16_cp(CP_ACP, password, &pwlen);
    if (!pw) { memset(key, 0, 32); return; }
    kdf_legacy_utf16(method, pw, pwlen, key);
    free(pw);
}

void rk_kdf_salted(int method, const char *password,
                   const unsigned char *salt, unsigned int saltlen,
                   unsigned char key[32])
{
    u8 *pw;
    u32 pwlen = 0;
    if (!password) { memset(key, 0, 32); return; }
    pw = password_utf16_cp(CP_ACP, password, &pwlen);
    if (!pw) { memset(key, 0, 32); return; }
    kdf_salted_utf16(method, pw, pwlen, salt, saltlen, key);
    free(pw);
}

void rk_kdf_legacy_utf8(int method, const char *password_utf8,
                        unsigned char key[32])
{
    u8 *pw;
    u32 pwlen = 0;
    if (!password_utf8) { memset(key, 0, 32); return; }
    pw = password_utf16_cp(CP_UTF8, password_utf8, &pwlen);
    if (!pw) { memset(key, 0, 32); return; }
    kdf_legacy_utf16(method, pw, pwlen, key);
    free(pw);
}

void rk_kdf_salted_utf8(int method, const char *password_utf8,
                        const unsigned char *salt, unsigned int saltlen,
                        unsigned char key[32])
{
    u8 *pw;
    u32 pwlen = 0;
    if (!password_utf8) { memset(key, 0, 32); return; }
    pw = password_utf16_cp(CP_UTF8, password_utf8, &pwlen);
    if (!pw) { memset(key, 0, 32); return; }
    kdf_salted_utf16(method, pw, pwlen, salt, saltlen, key);
    free(pw);
}

void rk_verifier(const unsigned char *key, unsigned int keylen,
                 unsigned char out[20])
{
    Sha1 s;
    int i;
    sha1_init(&s);
    sha1_update(&s, key, keylen);
    sha1_final_raw(&s, out);
    for (i = 0; i < 10000; i++) {
        sha1_init(&s);
        sha1_update(&s, out, 20);
        sha1_final_raw(&s, out);
    }
}

int rk_cipher_from_name(const char *name)
{
    char buf[64];
    unsigned int i, n;
    if (!name) return -1;
    n = (unsigned int)strlen(name);
    if (n >= sizeof(buf)) return -1;
    for (i = 0; i < n; i++) {
        char c = name[i];
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        buf[i] = c;
    }
    buf[n] = 0;
    if (!strcmp(buf, "square") || !strcmp(buf, "1")) return RK_CIPHER_SQUARE;
    if (!strcmp(buf, "rijndael-128") || !strcmp(buf, "rijndael128") ||
        !strcmp(buf, "aes") || !strcmp(buf, "aes128") || !strcmp(buf, "aes-128") ||
        !strcmp(buf, "rijndael") || !strcmp(buf, "2"))
        return RK_CIPHER_RIJNDAEL128;
    if (!strcmp(buf, "rijndael-192") || !strcmp(buf, "rijndael192") ||
        !strcmp(buf, "aes192") || !strcmp(buf, "aes-192") || !strcmp(buf, "3"))
        return RK_CIPHER_RIJNDAEL192;
    if (!strcmp(buf, "rijndael-256") || !strcmp(buf, "rijndael256") ||
        !strcmp(buf, "aes256") || !strcmp(buf, "aes-256") || !strcmp(buf, "4"))
        return RK_CIPHER_RIJNDAEL256;
    if (!strcmp(buf, "twofish-128") || !strcmp(buf, "twofish128") ||
        !strcmp(buf, "twofish") || !strcmp(buf, "5"))
        return RK_CIPHER_TWOFISH128;
    if (!strcmp(buf, "twofish-192") || !strcmp(buf, "twofish192") || !strcmp(buf, "6"))
        return RK_CIPHER_TWOFISH192;
    if (!strcmp(buf, "twofish-256") || !strcmp(buf, "twofish256") || !strcmp(buf, "7"))
        return RK_CIPHER_TWOFISH256;
    return -1;
}

int rk_cipher_keylen(int method)
{
    switch (method) {
    case RK_CIPHER_SQUARE:
    case RK_CIPHER_RIJNDAEL128:
    case RK_CIPHER_TWOFISH128:
        return 16;
    case RK_CIPHER_RIJNDAEL192:
    case RK_CIPHER_TWOFISH192:
        return 24;
    case RK_CIPHER_RIJNDAEL256:
    case RK_CIPHER_TWOFISH256:
        return 32;
    default:
        return -1;
    }
}

int rk_block_setkey(RkBlockCipher *ctx, int method,
                    const unsigned char *key, unsigned int keylen)
{
    if (!ctx || !key) return 0;
    ctx->method = method;
    ctx->keylen = (int)keylen;
    switch (method) {
    case RK_CIPHER_SQUARE:
        if (keylen != 16u) return 0;
        rk_square_setkey(&ctx->u.sq, key);
        return 1;
    case RK_CIPHER_RIJNDAEL128:
    case RK_CIPHER_RIJNDAEL192:
    case RK_CIPHER_RIJNDAEL256:
        return rk_aes_setkey(&ctx->u.aes, key, keylen);
    case RK_CIPHER_TWOFISH128:
    case RK_CIPHER_TWOFISH192:
    case RK_CIPHER_TWOFISH256:
        return rk_twofish_setkey(&ctx->u.tf, key, keylen);
    default:
        return 0;
    }
}

void rk_block_encrypt_block(const RkBlockCipher *ctx,
                            const unsigned char in[16],
                            unsigned char out[16])
{
    if (ctx->method == RK_CIPHER_SQUARE)
        rk_square_encrypt_block(&ctx->u.sq, in, out);
    else if (ctx->method >= RK_CIPHER_RIJNDAEL128 &&
             ctx->method <= RK_CIPHER_RIJNDAEL256)
        rk_aes_encrypt_block(&ctx->u.aes, in, out);
    else if (ctx->method >= RK_CIPHER_TWOFISH128 &&
             ctx->method <= RK_CIPHER_TWOFISH256)
        rk_twofish_encrypt_block(&ctx->u.tf, in, out);
}

void rk_block_decrypt_block(const RkBlockCipher *ctx,
                            const unsigned char in[16],
                            unsigned char out[16])
{
    if (ctx->method == RK_CIPHER_SQUARE)
        rk_square_decrypt_block(&ctx->u.sq, in, out);
    else if (ctx->method >= RK_CIPHER_RIJNDAEL128 &&
             ctx->method <= RK_CIPHER_RIJNDAEL256)
        rk_aes_decrypt_block(&ctx->u.aes, in, out);
    else if (ctx->method >= RK_CIPHER_TWOFISH128 &&
             ctx->method <= RK_CIPHER_TWOFISH256)
        rk_twofish_decrypt_block(&ctx->u.tf, in, out);
}

unsigned char *rk_encrypt_zeros(const RkBlockCipher *ctx,
                                const unsigned char *in, unsigned int inlen,
                                unsigned int *outlen)
{
    unsigned int n = (inlen + 15u) & ~15u;
    unsigned char *out;
    unsigned int i;
    if (n == 0u) n = 16u;
    out = (unsigned char *)malloc((size_t)n);
    if (!out) return 0;
    memset(out, 0, n);
    if (inlen) memcpy(out, in, inlen);
    for (i = 0; i < n; i += 16u)
        rk_block_encrypt_block(ctx, out + i, out + i);
    *outlen = n;
    return out;
}

int rk_decrypt_buffer(const RkBlockCipher *ctx,
                      const unsigned char *in, unsigned int inlen,
                      unsigned char *out)
{
    unsigned int i;
    unsigned char tmp[16];
    if (!ctx || !in || !out || (inlen & 15u) != 0u) return 0;
    for (i = 0; i < inlen; i += 16u) {
        rk_block_decrypt_block(ctx, in + i, tmp);
        memcpy(out + i, tmp, 16);
    }
    return 1;
}
