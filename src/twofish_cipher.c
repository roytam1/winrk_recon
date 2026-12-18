/* Twofish block cipher (128-bit block, 128/192/256-bit keys).
 * Plain C89; no dynamic allocation. */

#include "twofish_cipher.h"

typedef unsigned char u8;
typedef unsigned int u32;

/* Internal state stored inside RkTwofishCtx.opaque (2048 bytes). */
typedef struct {
    u32 subkeys[40];          /* 160 bytes */
    u8 sbox[4][256];          /* 1024 bytes: key-dependent S-box bytes */
} TfState;

/* Fixed q0 and q1 permutations (generated from the Twofish nibble tables). */
static const u8 tf_q0[256] = {
    0xA9, 0x67, 0xB3, 0xE8, 0x04, 0xFD, 0xA3, 0x76, 0x9A, 0x92, 0x80, 0x78, 0xE4, 0xDD, 0xD1, 0x38,
    0x0D, 0xC6, 0x35, 0x98, 0x18, 0xF7, 0xEC, 0x6C, 0x43, 0x75, 0x37, 0x26, 0xFA, 0x13, 0x94, 0x48,
    0xF2, 0xD0, 0x8B, 0x30, 0x84, 0x54, 0xDF, 0x23, 0x19, 0x5B, 0x3D, 0x59, 0xF3, 0xAE, 0xA2, 0x82,
    0x63, 0x01, 0x83, 0x2E, 0xD9, 0x51, 0x9B, 0x7C, 0xA6, 0xEB, 0xA5, 0xBE, 0x16, 0x0C, 0xE3, 0x61,
    0xC0, 0x8C, 0x3A, 0xF5, 0x73, 0x2C, 0x25, 0x0B, 0xBB, 0x4E, 0x89, 0x6B, 0x53, 0x6A, 0xB4, 0xF1,
    0xE1, 0xE6, 0xBD, 0x45, 0xE2, 0xF4, 0xB6, 0x66, 0xCC, 0x95, 0x03, 0x56, 0xD4, 0x1C, 0x1E, 0xD7,
    0xFB, 0xC3, 0x8E, 0xB5, 0xE9, 0xCF, 0xBF, 0xBA, 0xEA, 0x77, 0x39, 0xAF, 0x33, 0xC9, 0x62, 0x71,
    0x81, 0x79, 0x09, 0xAD, 0x24, 0xCD, 0xF9, 0xD8, 0xE5, 0xC5, 0xB9, 0x4D, 0x44, 0x08, 0x86, 0xE7,
    0xA1, 0x1D, 0xAA, 0xED, 0x06, 0x70, 0xB2, 0xD2, 0x41, 0x7B, 0xA0, 0x11, 0x31, 0xC2, 0x27, 0x90,
    0x20, 0xF6, 0x60, 0xFF, 0x96, 0x5C, 0xB1, 0xAB, 0x9E, 0x9C, 0x52, 0x1B, 0x5F, 0x93, 0x0A, 0xEF,
    0x91, 0x85, 0x49, 0xEE, 0x2D, 0x4F, 0x8F, 0x3B, 0x47, 0x87, 0x6D, 0x46, 0xD6, 0x3E, 0x69, 0x64,
    0x2A, 0xCE, 0xCB, 0x2F, 0xFC, 0x97, 0x05, 0x7A, 0xAC, 0x7F, 0xD5, 0x1A, 0x4B, 0x0E, 0xA7, 0x5A,
    0x28, 0x14, 0x3F, 0x29, 0x88, 0x3C, 0x4C, 0x02, 0xB8, 0xDA, 0xB0, 0x17, 0x55, 0x1F, 0x8A, 0x7D,
    0x57, 0xC7, 0x8D, 0x74, 0xB7, 0xC4, 0x9F, 0x72, 0x7E, 0x15, 0x22, 0x12, 0x58, 0x07, 0x99, 0x34,
    0x6E, 0x50, 0xDE, 0x68, 0x65, 0xBC, 0xDB, 0xF8, 0xC8, 0xA8, 0x2B, 0x40, 0xDC, 0xFE, 0x32, 0xA4,
    0xCA, 0x10, 0x21, 0xF0, 0xD3, 0x5D, 0x0F, 0x00, 0x6F, 0x9D, 0x36, 0x42, 0x4A, 0x5E, 0xC1, 0xE0
};

static const u8 tf_q1[256] = {
    0x75, 0xF3, 0xC6, 0xF4, 0xDB, 0x7B, 0xFB, 0xC8, 0x4A, 0xD3, 0xE6, 0x6B, 0x45, 0x7D, 0xE8, 0x4B,
    0xD6, 0x32, 0xD8, 0xFD, 0x37, 0x71, 0xF1, 0xE1, 0x30, 0x0F, 0xF8, 0x1B, 0x87, 0xFA, 0x06, 0x3F,
    0x5E, 0xBA, 0xAE, 0x5B, 0x8A, 0x00, 0xBC, 0x9D, 0x6D, 0xC1, 0xB1, 0x0E, 0x80, 0x5D, 0xD2, 0xD5,
    0xA0, 0x84, 0x07, 0x14, 0xB5, 0x90, 0x2C, 0xA3, 0xB2, 0x73, 0x4C, 0x54, 0x92, 0x74, 0x36, 0x51,
    0x38, 0xB0, 0xBD, 0x5A, 0xFC, 0x60, 0x62, 0x96, 0x6C, 0x42, 0xF7, 0x10, 0x7C, 0x28, 0x27, 0x8C,
    0x13, 0x95, 0x9C, 0xC7, 0x24, 0x46, 0x3B, 0x70, 0xCA, 0xE3, 0x85, 0xCB, 0x11, 0xD0, 0x93, 0xB8,
    0xA6, 0x83, 0x20, 0xFF, 0x9F, 0x77, 0xC3, 0xCC, 0x03, 0x6F, 0x08, 0xBF, 0x40, 0xE7, 0x2B, 0xE2,
    0x79, 0x0C, 0xAA, 0x82, 0x41, 0x3A, 0xEA, 0xB9, 0xE4, 0x9A, 0xA4, 0x97, 0x7E, 0xDA, 0x7A, 0x17,
    0x66, 0x94, 0xA1, 0x1D, 0x3D, 0xF0, 0xDE, 0xB3, 0x0B, 0x72, 0xA7, 0x1C, 0xEF, 0xD1, 0x53, 0x3E,
    0x8F, 0x33, 0x26, 0x5F, 0xEC, 0x76, 0x2A, 0x49, 0x81, 0x88, 0xEE, 0x21, 0xC4, 0x1A, 0xEB, 0xD9,
    0xC5, 0x39, 0x99, 0xCD, 0xAD, 0x31, 0x8B, 0x01, 0x18, 0x23, 0xDD, 0x1F, 0x4E, 0x2D, 0xF9, 0x48,
    0x4F, 0xF2, 0x65, 0x8E, 0x78, 0x5C, 0x58, 0x19, 0x8D, 0xE5, 0x98, 0x57, 0x67, 0x7F, 0x05, 0x64,
    0xAF, 0x63, 0xB6, 0xFE, 0xF5, 0xB7, 0x3C, 0xA5, 0xCE, 0xE9, 0x68, 0x44, 0xE0, 0x4D, 0x43, 0x69,
    0x29, 0x2E, 0xAC, 0x15, 0x59, 0xA8, 0x0A, 0x9E, 0x6E, 0x47, 0xDF, 0x34, 0x35, 0x6A, 0xCF, 0xDC,
    0x22, 0xC9, 0xC0, 0x9B, 0x89, 0xD4, 0xED, 0xAB, 0x12, 0xA2, 0x0D, 0x52, 0xBB, 0x02, 0x2F, 0xA9,
    0xD7, 0x61, 0x1E, 0xB4, 0x50, 0x04, 0xF6, 0xC2, 0x16, 0x25, 0x86, 0x56, 0x55, 0x09, 0xBE, 0x91
};

/* q-permutation choices for each column and key size.  For a k-word key
 * (k = 2, 3, or 4), use the last k+1 entries of each row: the first k
 * entries select q0/q1 for the k key-mixing stages and the last entry is
 * the final q applied by h().  (Matches LibTomCrypt's qord table.) */
static const u8 tf_qord[4][5] = {
    { 1, 1, 0, 0, 1 },
    { 0, 1, 1, 0, 0 },
    { 0, 0, 0, 1, 1 },
    { 1, 0, 1, 1, 0 }
};

/* Reed-Solomon MDS matrix over GF(2^8), polynomial 0x14D. */
static const u8 tf_rs[4][8] = {
    { 0x01, 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E },
    { 0xA4, 0x56, 0x82, 0xF3, 0x1E, 0xC6, 0x68, 0xE5 },
    { 0x02, 0xA1, 0xFC, 0xC1, 0x47, 0xAE, 0x3D, 0x19 },
    { 0xA4, 0x55, 0x87, 0x5A, 0x58, 0xDB, 0x9E, 0x03 }
};

static u32 tf_rol32(u32 x, int n)
{
    return (x << n) | (x >> (32 - n));
}

static u32 tf_ror32(u32 x, int n)
{
    return (x >> n) | (x << (32 - n));
}

static u32 tf_load32(const u8 *p)
{
    return ((u32)p[0]) | ((u32)p[1] << 8) |
           ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static void tf_store32(u8 *p, u32 v)
{
    p[0] = (u8)v;
    p[1] = (u8)(v >> 8);
    p[2] = (u8)(v >> 16);
    p[3] = (u8)(v >> 24);
}

/* GF(2^8) multiply; poly is the low 8 bits of the reduction polynomial. */
static u8 tf_gmul(u8 a, u8 b, u8 poly)
{
    u8 r;
    int i;

    r = 0;
    for (i = 0; i < 8; i++) {
        if (b & 1)
            r ^= a;
        if (a & 0x80)
            a = (u8)((a << 1) ^ poly);
        else
            a = (u8)(a << 1);
        b >>= 1;
    }
    return r;
}

/* RS_MDS_Encode(Me_i, Mo_i): 8 bytes -> one 32-bit S-box key word. */
static u32 tf_rs_encode(u32 k0, u32 k1)
{
    u8 in[8];
    u8 out[4];
    u8 acc;
    int r;
    int c;
    int i;

    for (i = 0; i < 4; i++) {
        in[i] = (u8)(k0 >> (8 * i));
        in[4 + i] = (u8)(k1 >> (8 * i));
    }
    for (r = 0; r < 4; r++) {
        acc = 0;
        for (c = 0; c < 8; c++)
            acc ^= tf_gmul(tf_rs[r][c], in[c], 0x4D);
        out[r] = acc;
    }
    return ((u32)out[0]) | ((u32)out[1] << 8) |
           ((u32)out[2] << 16) | ((u32)out[3] << 24);
}

/* MDS matrix over GF(2^8), polynomial 0x169. */
static u32 tf_mds(const u8 y[4])
{
    u8 z0;
    u8 z1;
    u8 z2;
    u8 z3;

    z0 = tf_gmul(0x01, y[0], 0x69) ^ tf_gmul(0xEF, y[1], 0x69) ^
         tf_gmul(0x5B, y[2], 0x69) ^ tf_gmul(0x5B, y[3], 0x69);
    z1 = tf_gmul(0x5B, y[0], 0x69) ^ tf_gmul(0xEF, y[1], 0x69) ^
         tf_gmul(0xEF, y[2], 0x69) ^ tf_gmul(0x01, y[3], 0x69);
    z2 = tf_gmul(0xEF, y[0], 0x69) ^ tf_gmul(0x5B, y[1], 0x69) ^
         tf_gmul(0x01, y[2], 0x69) ^ tf_gmul(0xEF, y[3], 0x69);
    z3 = tf_gmul(0xEF, y[0], 0x69) ^ tf_gmul(0x01, y[1], 0x69) ^
         tf_gmul(0xEF, y[2], 0x69) ^ tf_gmul(0x5B, y[3], 0x69);
    return ((u32)z0) | ((u32)z1 << 8) |
           ((u32)z2 << 16) | ((u32)z3 << 24);
}

/* Apply one 8-bit h() column: q chain plus stage key XORs. */
static u8 tf_h_byte(u8 x, const u8 *key_stages, int k, int col)
{
    u8 v;
    int t;
    int stage;

    v = x;
    for (t = 0; t < k; t++) {
        stage = k - 1 - t;
        if (tf_qord[col][4 - k + t])
            v = tf_q1[v];
        else
            v = tf_q0[v];
        v ^= key_stages[stage * 4 + col];
    }
    if (tf_qord[col][4])
        v = tf_q1[v];
    else
        v = tf_q0[v];
    return v;
}

/* 32-bit h() used by the key schedule, with all input bytes equal to b. */
static u32 tf_h_word(u8 b, const u8 *key_stages, int k)
{
    u8 y[4];
    int col;

    for (col = 0; col < 4; col++)
        y[col] = tf_h_byte(b, key_stages, k, col);
    return tf_mds(y);
}

/* Key-dependent g() function using the precomputed S-box bytes. */
static u32 tf_g(const TfState *st, u32 x)
{
    u8 y[4];
    int col;

    for (col = 0; col < 4; col++)
        y[col] = st->sbox[col][(x >> (8 * col)) & 0xFF];
    return tf_mds(y);
}

int rk_twofish_setkey(RkTwofishCtx *ctx, const unsigned char *key,
                      unsigned int keylen)
{
    TfState *st;
    u32 M[8];
    u32 S[4];
    u32 A;
    u32 B;
    u8 me[16];
    u8 mo[16];
    u8 sk[16];
    u8 v;
    int k;
    int i;
    int s;
    int col;
    int stage;
    int x;

    if (ctx == (RkTwofishCtx *)0 || key == (const unsigned char *)0)
        return 0;
    if (keylen != 16 && keylen != 24 && keylen != 32) {
        ctx->rounds = 0;
        return 0;
    }

    ctx->rounds = 16;
    st = (TfState *)(void *)ctx->opaque;
    k = (int)(keylen / 8);   /* 2, 3, or 4 */

    for (i = 0; i < 2 * k; i++)
        M[i] = tf_load32(key + 4 * i);

    /* Even and odd key-word byte arrays in stage order. */
    for (s = 0; s < k; s++) {
        u32 we = M[2 * s];
        u32 wo = M[2 * s + 1];
        for (col = 0; col < 4; col++) {
            me[s * 4 + col] = (u8)(we >> (8 * col));
            mo[s * 4 + col] = (u8)(wo >> (8 * col));
        }
        S[s] = tf_rs_encode(we, wo);
    }

    /* 40 round subkeys: K0-K3 input whitening, K4-K7 output whitening,
     * K8-K39 round keys. */
    for (i = 0; i < 20; i++) {
        A = tf_h_word((u8)(2 * i), me, k);
        B = tf_rol32(tf_h_word((u8)(2 * i + 1), mo, k), 8);
        st->subkeys[2 * i] = A + B;
        st->subkeys[2 * i + 1] = tf_rol32(A + 2 * B, 9);
    }

    /* S-box key bytes for each 64-bit key chunk (ascending chunk order,
     * byte column col from each RS output word). */
    for (i = 0; i < k; i++) {
        for (col = 0; col < 4; col++)
            sk[i * 4 + col] = (u8)(S[i] >> (8 * col));
    }

    /* Build the four key-dependent 8-bit S-boxes. */
    for (col = 0; col < 4; col++) {
        for (x = 0; x < 256; x++) {
            v = (u8)x;
            for (stage = 0; stage < k; stage++) {
                if (tf_qord[col][4 - k + stage])
                    v = tf_q1[v];
                else
                    v = tf_q0[v];
                v ^= sk[stage * 4 + col];
            }
            if (tf_qord[col][4])
                v = tf_q1[v];
            else
                v = tf_q0[v];
            st->sbox[col][x] = v;
        }
    }

    return 1;
}

void rk_twofish_encrypt_block(const RkTwofishCtx *ctx,
                              const unsigned char in[16],
                              unsigned char out[16])
{
    const TfState *st;
    u32 x0;
    u32 x1;
    u32 x2;
    u32 x3;
    u32 t0;
    u32 t1;
    u32 tmp;
    int r;

    st = (const TfState *)(const void *)ctx->opaque;

    x0 = tf_load32(in + 0) ^ st->subkeys[0];
    x1 = tf_load32(in + 4) ^ st->subkeys[1];
    x2 = tf_load32(in + 8) ^ st->subkeys[2];
    x3 = tf_load32(in + 12) ^ st->subkeys[3];

    for (r = 0; r < 16; r++) {
        t0 = tf_g(st, x0);
        t1 = tf_g(st, tf_rol32(x1, 8));
        x2 = tf_ror32(x2 ^ (t0 + t1 + st->subkeys[8 + 2 * r]), 1);
        x3 = tf_rol32(x3, 1) ^ (t0 + 2 * t1 + st->subkeys[9 + 2 * r]);

        tmp = x0;
        x0 = x2;
        x2 = tmp;
        tmp = x1;
        x1 = x3;
        x3 = tmp;
    }

    tf_store32(out + 0, x2 ^ st->subkeys[4]);
    tf_store32(out + 4, x3 ^ st->subkeys[5]);
    tf_store32(out + 8, x0 ^ st->subkeys[6]);
    tf_store32(out + 12, x1 ^ st->subkeys[7]);
}

void rk_twofish_decrypt_block(const RkTwofishCtx *ctx,
                              const unsigned char in[16],
                              unsigned char out[16])
{
    const TfState *st;
    u32 c0;
    u32 c1;
    u32 c2;
    u32 c3;
    u32 x0;
    u32 x1;
    u32 x2;
    u32 x3;
    u32 t0;
    u32 t1;
    u32 f0;
    u32 f1;
    u32 old2;
    u32 old3;
    int r;

    st = (const TfState *)(const void *)ctx->opaque;

    c0 = tf_load32(in + 0);
    c1 = tf_load32(in + 4);
    c2 = tf_load32(in + 8);
    c3 = tf_load32(in + 12);

    /* Undo output whitening and the final swap. */
    x0 = c2 ^ st->subkeys[6];
    x1 = c3 ^ st->subkeys[7];
    x2 = c0 ^ st->subkeys[4];
    x3 = c1 ^ st->subkeys[5];

    for (r = 15; r >= 0; r--) {
        t0 = tf_g(st, x2);
        t1 = tf_g(st, tf_rol32(x3, 8));
        f0 = t0 + t1 + st->subkeys[8 + 2 * r];
        f1 = t0 + 2 * t1 + st->subkeys[9 + 2 * r];

        old2 = tf_rol32(x0, 1) ^ f0;
        old3 = tf_ror32(x1 ^ f1, 1);

        x0 = x2;
        x1 = x3;
        x2 = old2;
        x3 = old3;
    }

    tf_store32(out + 0, x0 ^ st->subkeys[0]);
    tf_store32(out + 4, x1 ^ st->subkeys[1]);
    tf_store32(out + 8, x2 ^ st->subkeys[2]);
    tf_store32(out + 12, x3 ^ st->subkeys[3]);
}
