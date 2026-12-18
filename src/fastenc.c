/* Real WinRK Fast compressor (methods 11, 12 and 15).
   Port of the FastCompressor / FastCompressor.cpp model and token format.
   Compatible with the decoder in fastdec.c.  C89 / MSVC6 compatible. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "fastdec_tables.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

#define FC_DEFAULT_MEM 0x01000000u
#define FC_A5 8
#define FC_MAX_MATCH 4096
#define FC_HASH_BITS 18
#define FC_HASH_SIZE (1u << FC_HASH_BITS)
#define FC_NONE 0xFFFFFFFFu

typedef struct {
    u32 low, high;
    u8 *out;
    u32 len, cap;
} Enc;

typedef struct {
    u8 *bufA;
    u8 *probsB;
    u8 *ctxBuf;
    short byteProb[256];
    u16 *P[33];
    u16 probT[4097];
    u32 ctx, midx;
    short weights[4];
} M1Model;

typedef struct {
    int has_hash, mode;
    u32 hash_n, buf_cap;
    u32 pos;

    u16 *t40, *t44, *t48, *t52;
    u16 *t56, *t60, *t64;
    u16 *t68, *t72, *t76;
    u16 *t80, *t84, *t88, *t92;
    u16 *level[6];
    u16 w160, w162, w164, w166;
    u32 bitcnt[256], baseval[256];
    u32 f2216, f2220;
    u32 state2224;
    u32 dist[8];
    u32 f2308, f2312, f2316;
    u16 w2304;
    u16 *tree2300;

    M1Model *m1;

    u32 *hash_pos[256];
    u32 hash_count[256], hash_base[256];

    u32 *head;
    u32 *prev;
} EState;

static void *xcalloc(size_t n, size_t s)
{
    void *p = calloc(n, s);
    if (!p) { fprintf(stderr, "out of memory\n"); exit(1); }
    return p;
}

static u16 *alloc_probs(size_t n)
{
    size_t i;
    u16 *p = (u16*)xcalloc(n, sizeof(u16));
    for (i = 0; i < n; i++) p[i] = 1024;
    return p;
}

static u16 R16(const u8 *p, u32 off) { return *(const u16*)(p + off); }
static void W16(u8 *p, u32 off, u16 v) { *(u16*)(p + off) = v; }

/* ---------------- static arithmetic coded model tables ---------------- */

static short fenc_inv_sig[4096];
static short fenc_word5[256];
static short fenc_word7[256];
static u16 fenc_logtab[4097];
static int fenc_tables_ready = 0;

static int fenc_sig_func(int a1)
{
    if (a1 > 2047) return 4095;
    if (a1 >= -2047)
        return (fdec_sig_t[(a1 >> 7) + 16] * (128 - (a1 & 127)) +
                fdec_sig_t[(a1 >> 7) + 17] * (a1 & 127) + 64) >> 7;
    return 0;
}

static void fenc_init_tables(void)
{
    int i, edi, esi, ecx, eax;
    if (fenc_tables_ready) return;
    edi = 0;
    esi = -2047;
    while (esi <= 2047) {
        eax = fenc_sig_func(esi);
        if (edi <= eax) {
            for (ecx = edi; ecx <= eax; ecx++)
                fenc_inv_sig[ecx] = (short)esi;
        }
        edi = eax + 1;
        esi++;
    }
    fenc_inv_sig[4095] = 2047;
    for (i = 0; i < 256; i++) {
        int a = fdec_src_pairs[i * 2];
        int b = fdec_src_pairs[i * 2 + 1];
        long num = ((long)(8 * b + 1)) << 12;
        long den = (long)(8 * (a + b) + 2);
        int q = (int)(num / den);
        fenc_word5[i] = (short)q;
        if (q < 0) q = -q;
        if (q > 4095) q = 4095;
        fenc_word7[i] = fenc_inv_sig[q];
    }
    for (i = 0; i < 4096; i++) {
        double v = log(((double)i + 0.5) / (4095.5 - (double)i)) * 64.0 + 512.0;
        long lv = (long)v;
        if (lv > 1023) lv = 1023;
        if (lv < 0) lv = 0;
        fenc_logtab[i] = (u16)lv;
    }
    fenc_logtab[4096] = fenc_logtab[4095];
    fenc_tables_ready = 1;
}

static M1Model *m1_new(void)
{
    M1Model *m;
    int i, j;
    fenc_init_tables();
    m = (M1Model*)xcalloc(1, sizeof(M1Model));
    m->bufA = (u8*)xcalloc(768, 1);
    m->probsB = (u8*)xcalloc(196608, 1);
    m->ctxBuf = (u8*)xcalloc(0x80000, 1);
    for (i = 0; i < 256; i++)
        m->byteProb[i] = (short)(fenc_word5[i] * 8);
    for (j = 0; j < 33; j++) {
        m->P[j] = (u16*)xcalloc(1024, sizeof(u16));
        for (i = 0; i < 1024; i++)
            m->P[j][i] = (u16)fdec_init_probs[j];
    }
    memcpy(m->probT, fenc_logtab, sizeof(fenc_logtab));
    return m;
}

static void m1_free(M1Model *m)
{
    int j;
    if (!m) return;
    for (j = 0; j < 33; j++) free(m->P[j]);
    free(m->bufA);
    free(m->probsB);
    free(m->ctxBuf);
    free(m);
}

/* ---------------- arithmetic encoder ---------------- */

static void enc_emit(Enc *e, u8 b)
{
    if (e->len >= e->cap) {
        u32 nc = e->cap ? e->cap * 2 : 256;
        u8 *np = (u8*)realloc(e->out, nc);
        if (!np) { fprintf(stderr, "out of memory\n"); exit(1); }
        e->out = np;
        e->cap = nc;
    }
    e->out[e->len++] = b;
}

static void enc_norm(Enc *e)
{
    while (((e->low ^ e->high) & 0xFF000000u) == 0) {
        enc_emit(e, (u8)(e->low >> 24));
        e->low <<= 8;
        e->high = (e->high << 8) + 255;
    }
}

static void enc_bits(Enc *e, u16 *p, int bit, int rate)
{
    u32 mid = e->low + ((e->high - e->low) >> 11) * (*p);
    if (bit) {
        e->low = mid + 1;
        *p = (u16)(*p - (*p >> rate));
    } else {
        e->high = mid;
        *p = (u16)(*p + ((2048 - *p) >> rate));
    }
    enc_norm(e);
}

static void enc_split(Enc *e, int bit, int total)
{
    u32 split = e->low + ((e->high - e->low) >> 12) * (u32)total;
    if (bit) e->low = split + 1;
    else e->high = split;
    enc_norm(e);
}

static void enc_raw(Enc *e, int bit)
{
    u32 mid = e->low + ((e->high - e->low) >> 1);
    if (bit) e->low = mid + 1;
    else e->high = mid;
    enc_norm(e);
}

/* dec_bits-compatible tree encoder: arg is the initial mask bit. */
static void enc_tree_mask(Enc *e, u16 *tree, int value, int arg, int rate)
{
    int node = 1;
    while (arg > 0) {
        int bit = (value & arg) ? 1 : 0;
        enc_bits(e, &tree[node], bit, rate);
        node = node * 2 + bit;
        arg >>= 1;
    }
}

/* ---------------- mode 1 (M1Model) literal encoder ---------------- */

static void m1_encode(EState *d, int pred, int flag, int a4, int byte, Enc *e)
{
    M1Model *m = d->m1;
    int v4off = flag ? 256 : 0;
    int v5 = flag ? (((pred & 0xFF) + 128) << 9) : ((pred & 0xFF) << 8);
    int v44 = 8 * (pred & 0xFFE0);
    int v50 = (pred & 0xFF) >> 6;
    int v10 = 1, v46 = 1, v53;
    for (v53 = 1; v53 <= 8; v53++) {
        int bit = (byte >> (8 - v53)) & 1;
        u8 *v40 = m->ctxBuf + v44 + v10;
        int v11 = v10 | (int)(((unsigned int)a4 << v53) & 0x100u);
        u8 *v12 = m->bufA + v4off + v11;
        u8 *v41 = m->probsB + v5 + v11;
        int v36 = fenc_word7[*v40];
        int v13 = *v41;
        int v14 = fenc_word7[v13];
        int v15 = (int)m->byteProb[v13];
        int v37, v39, v16, v17, v18, v19, v20, v21, v22, v23, v24, total;
        int q, idx, j, v30, old, bp;
        int src[4];

        v15 = fenc_inv_sig[v15 >> 3];
        v39 = v15;
        v16 = m->weights[0];
        v37 = fenc_word7[*v12];
        v17 = v16 * v36 + v37 * m->weights[1];
        v18 = m->weights[2];
        v19 = fenc_sig_func((((v39 * m->weights[3] + v14 * v18) >> 8) +
                             (v17 >> 8)) >> 8);
        v20 = v50 | (4 * v10);
        m->ctx = (u32)v20;
        v21 = m->probT[v19];
        v22 = v21 & 0xFF;
        idx = v21 >> 5;
        m->midx = (u32)idx;
        v23 = 20 * ((v22 & 0x1F) * ((int)m->P[idx + 1][v20] >> 4) +
                    (32 - (v22 & 0x1F)) * ((int)m->P[idx][v20] >> 4));
        q = (v23 + 384 * v19 + 512) >> 10;
        v24 = q + (q == 0);
        total = (v24 == 4096) - v24 + 4096;
        enc_split(e, bit, total);
        {
            int cur = (int)m->P[idx][v20];
            m->P[idx][v20] = (u16)(cur + (((bit << 16) - cur) >> 6));
            cur = (int)m->P[idx + 1][v20];
            m->P[idx + 1][v20] = (u16)(cur + (((bit << 16) - cur) >> 6));
        }
        src[0] = v36; src[1] = v37; src[2] = v14; src[3] = v39;
        v30 = 8 * ((bit << 12) - v19);
        for (j = 0; j < 4; j++) {
            short t = (short)((v30 * src[j]) >> 15);
            int v31 = (int)m->weights[j] + (((int)t + 1) >> 1);
            if (v31 < -32768) v31 = -32768;
            if (v31 > 32767) v31 = 32767;
            m->weights[j] = (short)v31;
        }
        *v12 = (u8)fdec_byte_table[2 * (int)(*v12) + bit];
        old = *v41;
        bp = (int)m->byteProb[old];
        m->byteProb[old] = (short)(bp + (((bit << 15) - (bp & 0xFFFF)) >> 7));
        *v41 = (u8)fdec_byte_table[2 * old + bit];
        *v40 = (u8)fdec_byte_table[2 * (int)(*v40) + bit];
        v10 = bit | (2 * v46);
        v46 = v10;
    }
}

/* ---------------- mode 0 literal encoders ---------------- */

static void encode_byte_model1(EState *d, int a1, int byte, Enc *e)
{
    u8 *treebase = (u8*)d->t40 + ((u32)(a1 & 0xFF) << 9);
    u8 *t44b = (u8*)d->t44;
    int node = 1, depth = 0, in2 = 0;
    while (node < 256) {
        int bit;
        if (!in2) {
            u16 p = R16(treebase, 2u * (u32)node);
            if (p == 0) {
                in2 = 1;
            } else {
                u16 *pp = (u16*)(treebase + 2u * (u32)node);
                bit = (byte >> (7 - depth)) & 1;
                enc_bits(e, pp, bit, 4);
                node = node * 2 + bit;
                depth++;
                continue;
            }
        }
        bit = (byte >> (7 - depth)) & 1;
        enc_bits(e, &d->t44[node], bit, 4);
        W16(treebase, 2u * (u32)node, d->t44[node]);
        node = node * 2 + bit;
        depth++;
    }
    (void)t44b;
}

static void encode_byte_model2(EState *d, int a1, int a4, int byte, Enc *e)
{
    u8 *treebase = (u8*)d->t48 + ((u32)(a1 & 0xFF) << 10);
    u8 *t52b = (u8*)d->t52;
    int node = 1, depth = 0, in2 = 0;
    u32 v23 = 2u * (u32)a4;
    while (node < 256) {
        int bit;
        if (!in2) {
            u32 slot = v23 & 0x100u;
            u16 p = R16(treebase, 2u * ((u32)node + slot));
            if (p == 0) {
                in2 = 1;
            } else {
                u16 *pp = (u16*)(treebase + 2u * ((u32)node + slot));
                bit = (byte >> (7 - depth)) & 1;
                enc_bits(e, pp, bit, 4);
                node = node * 2 + bit;
                v23 *= 2;
                depth++;
                continue;
            }
        }
        {
            u32 slot = v23 & 0x100u;
            int bit = (byte >> (7 - depth)) & 1;
            u16 *pp = &d->t52[node + (int)slot];
            enc_bits(e, pp, bit, 4);
            W16(treebase, 2u * ((u32)node + slot), *pp);
            node = node * 2 + bit;
            v23 *= 2;
            depth++;
        }
    }
    (void)t52b;
}

/* ---------------- token / typeflags / length encoders ---------------- */

static void encode_token(EState *d, Enc *e, int token, u32 pos)
{
    int ctx = (int)d->state2224;
    int base = 4 * ctx + (int)((pos & 3u) << 6);
    if (token == 0 || token == 4) {
        enc_bits(e, &d->t80[base], 1, 4);
        if ((int)d->f2308 > 0)
            enc_bits(e, &d->t80[3], token == 4, 3);
    } else {
        enc_bits(e, &d->t80[base], 0, 4);
        if (token == 3) {
            enc_bits(e, &d->t80[4 * ctx + 1], 1, 5);
        } else {
            enc_bits(e, &d->t80[4 * ctx + 1], 0, 5);
            if (token == 1) {
                enc_bits(e, &d->t80[4 * ctx + 2], 1, 5);
            } else {
                u32 split;
                enc_bits(e, &d->t80[4 * ctx + 2], 0, 5);
                split = e->low + ((e->high - e->low) >> 11);
                if (token == 2) e->low = split + 1;
                else e->high = split;
                enc_norm(e);
            }
        }
    }
}

static void encode_typeflags_common(Enc *e, u16 *w1, u16 *w2,
                                     u16 *ta, u16 *tb, u16 *tc,
                                     int ctxbit, int value)
{
    if (value >= 4) {
        enc_bits(e, w1, 0, 5);
        if (value - 4 < 16) {
            enc_bits(e, w2, 1, 5);
            enc_tree_mask(e, tb + ctxbit * 16, value - 4, 8, 5);
        } else {
            enc_bits(e, w2, 0, 5);
            enc_tree_mask(e, tc, value - 20, 2048, 5);
        }
    } else {
        enc_bits(e, w1, 1, 5);
        enc_tree_mask(e, ta + ctxbit * 4, value, 2, 5);
    }
}

static void encode_typeflags(EState *d, Enc *e, int value, u32 pos)
{
    encode_typeflags_common(e, &d->w160, &d->w162,
                            d->t56, d->t60, d->t64, (int)(pos & 1u), value);
}

static void encode_typeflags2(EState *d, Enc *e, int value, u32 pos)
{
    encode_typeflags_common(e, &d->w164, &d->w166,
                            d->t68, d->t72, d->t76, (int)(pos & 1u), value);
}

static void encode_len(EState *d, Enc *e, int blk, int value)
{
    u16 *tree = d->t88 + blk * 256;
    int v5, v7, i, extra, bits, k;
    if (value == 1) {
        enc_tree_mask(e, tree, 0, (int)d->f2220, 5);
        return;
    }
    v5 = value - 1;
    v7 = 0;
    for (i = 0; i < (int)d->f2216; i++) {
        u32 start = d->baseval[i];
        u32 width = 1u << d->bitcnt[i];
        if ((u32)v5 >= start && (u32)v5 < start + width) {
            v7 = i;
            break;
        }
        if (i + 1 < (int)d->f2216 && (u32)v5 < d->baseval[i + 1]) {
            v7 = i;
            break;
        }
    }
    enc_tree_mask(e, tree, v7 + 1, (int)d->f2220, 5);
    extra = v5 - (int)d->baseval[v7];
    bits = (int)d->bitcnt[v7];
    if (bits <= 0) return;
    if (v7 < 6) {
        enc_tree_mask(e, d->level[v7], extra, 1 << (bits - 1), 5);
    } else {
        for (k = 0; k < bits; k++)
            enc_raw(e, (extra >> k) & 1);
    }
}

/* ---------------- state setup / teardown ---------------- */

static void state_init(EState *d, int has_hash, int mode, u32 mem)
{
    u32 v5, v6, v20, v21;
    long i;
    memset(d, 0, sizeof(*d));
    d->has_hash = has_hash;
    d->mode = mode;
    d->f2308 = 0;
    d->f2312 = 0;
    d->f2316 = 0;
    d->state2224 = 0;
    memset(d->dist, 0, sizeof(d->dist));

    if (mode) d->m1 = m1_new();
    if (!mode) {
        d->t40 = (u16*)xcalloc(0x20000, 1);
        d->t44 = alloc_probs(256);
        d->t48 = (u16*)xcalloc(0x40000, 1);
        d->t52 = alloc_probs(512);
    }
    d->t56 = alloc_probs(8);
    d->t60 = alloc_probs(32);
    d->t64 = alloc_probs(4096);
    d->w160 = 1024; d->w162 = 1024;
    d->t68 = alloc_probs(8);
    d->t72 = alloc_probs(32);
    d->t76 = alloc_probs(4096);
    d->w164 = 1024; d->w166 = 1024;
    d->t80 = alloc_probs(256);
    d->t84 = alloc_probs(16);
    d->t88 = alloc_probs(1024);
    d->t92 = alloc_probs(32);
    d->tree2300 = alloc_probs(2048);
    d->w2304 = 1024;

    v5 = mem;
    if (has_hash) {
        d->hash_n = mem >> 11;
        if (d->hash_n > 0x40000) d->hash_n = 0x40000;
        v5 = mem - (d->hash_n << 10);
    }
    d->buf_cap = v5 + 0x4000;
    d->buf_cap -= (d->buf_cap & 0xF);
    if (d->buf_cap > 0x38400000u) d->buf_cap = 943718400u;

    v6 = 0; v20 = 1; v21 = 1;
    while (v6 < 255) {
        u32 lim = has_hash ? d->hash_n : d->buf_cap;
        if (v21 >= lim) break;
        d->bitcnt[v6] = v20;
        d->baseval[v6] = v21;
        v21 += (1u << v20);
        if (has_hash) {
            if (v20 >= 11) { v6++; continue; }
            if (v6 >= 128) {
                if ((v6 & 7) != 0) { v6++; continue; }
                ++v20; v6++;
            } else {
                if ((v6 & 0xF) == 0) ++v20;
                v6++;
            }
        } else {
            if ((v6 % 6) == 0 && v20 < 22) ++v20;
            v6++;
        }
    }
    d->baseval[v6] = v21;
    {
        u32 v23 = v6 - 1;
        u32 lim = has_hash ? d->hash_n : d->buf_cap;
        while ((d->baseval[v23] + (1u << d->bitcnt[v23])) < lim)
            d->bitcnt[v23]++;
        while (1) {
            u32 v24 = d->bitcnt[v23];
            if (!v24 || (d->baseval[v23] + (1u << (v24 - 1))) < lim) break;
            d->bitcnt[v23]--;
        }
        d->f2216 = v23 + 2;
        d->f2220 = 1;
        while (1) {
            u32 v26 = 2 * d->f2220;
            if (v26 >= d->f2216) break;
            d->f2220 = v26;
        }
    }
    for (i = 0; i < 6; i++) {
        u32 bits = d->bitcnt[i];
        d->level[i] = bits ? alloc_probs((size_t)(1u << bits)) : NULL;
    }

    if (has_hash) {
        for (i = 0; i < 256; i++) {
            d->hash_pos[i] = (u32*)xcalloc(d->hash_n ? d->hash_n : 1, sizeof(u32));
            d->hash_count[i] = 0;
            d->hash_base[i] = 0;
        }
    } else {
        d->head = (u32*)malloc(FC_HASH_SIZE * sizeof(u32));
        if (!d->head) { fprintf(stderr, "out of memory\n"); exit(1); }
        for (i = 0; i < (long)FC_HASH_SIZE; i++) d->head[i] = FC_NONE;
        d->prev = NULL;
    }
}

static void state_free(EState *d, u32 inlen)
{
    int i;
    m1_free(d->m1);
    free(d->t40); free(d->t44); free(d->t48); free(d->t52);
    free(d->t56); free(d->t60); free(d->t64);
    free(d->t68); free(d->t72); free(d->t76);
    free(d->t80); free(d->t84); free(d->t88); free(d->t92);
    for (i = 0; i < 6; i++) free(d->level[i]);
    free(d->tree2300);
    for (i = 0; i < 256; i++) free(d->hash_pos[i]);
    free(d->head);
    free(d->prev);
    (void)inlen;
}

/* ---------------- context/hash helpers ---------------- */

static int ctx_hash_at(const u8 *in, u32 pos)
{
    int a = (pos >= 2) ? (int)in[pos - 2] : 0;
    int b = (pos >= 1) ? (int)in[pos - 1] : 0;
    return b | (2 * (a & 0x40));
}

static void hash_add(EState *d, int ctx, u32 position)
{
    u32 idx;
    if (!d->hash_n) return;
    idx = d->hash_count[ctx] - d->hash_base[ctx];
    d->hash_pos[ctx][idx] = position;
    d->hash_count[ctx]++;
    if (d->hash_count[ctx] == d->hash_n + d->hash_base[ctx])
        d->hash_base[ctx] += d->hash_n;
}

static u32 hash3(const u8 *p)
{
    u32 v = ((u32)p[0] << 16) | ((u32)p[1] << 8) | (u32)p[2];
    v *= 2654435761u;
    return (v >> (32 - FC_HASH_BITS)) & (FC_HASH_SIZE - 1);
}

static u32 match_len(const u8 *in, u32 n, u32 a, u32 b, u32 maxlen)
{
    u32 l = 0;
    while (l < maxlen && in[a + l] == in[b + l]) l++;
    return l;
}

/* ---------------- main encoder loop ---------------- */

static u32 choose_mem(int has_hash, u32 n)
{
    u32 mem = FC_DEFAULT_MEM;
    if (n == 0) return mem;
    for (;;) {
        u32 hn, v5, cap;
        hn = has_hash ? (mem >> 11) : 0;
        if (hn > 0x40000) hn = 0x40000;
        v5 = mem - (hn << 10);
        cap = v5 + 0x4000;
        cap -= (cap & 0xF);
        if (cap > 0x38400000u) cap = 943718400u;
        if (cap > n + 0x10000u) return mem;
        if (mem >= 0x38000000u) return mem;
        mem <<= 1;
    }
}

unsigned char *fast_compress(int method, const unsigned char *in,
                             unsigned int inlen, unsigned int *outlen)
{
    EState d;
    Enc e;
    const u8 *data = in;
    u32 n = (u32)inlen;
    u32 pos = 0;
    u32 mem;
    u32 hdr;
    int has_hash, mode;
    unsigned char *res;

    if (outlen) *outlen = 0;
    if (!in && inlen) return NULL;
    if (method == 11) { mode = 0; has_hash = 1; }
    else if (method == 12) { mode = 0; has_hash = 0; }
    else if (method == 15) { mode = 1; has_hash = 1; }
    else return NULL;

    mem = choose_mem(has_hash, n);
    state_init(&d, has_hash, mode, mem);
    if (!has_hash && n > 0) {
        d.prev = (u32*)malloc((size_t)n * sizeof(u32));
        if (!d.prev) { fprintf(stderr, "out of memory\n"); exit(1); }
    }
    e.low = 0;
    e.high = 0xFFFFFFFFu;
    e.out = NULL;
    e.len = 0;
    e.cap = 0;

    while (pos < n) {
        u32 maxlen = n - pos;
        u32 best2 = 0, best2idx = 0;
        u32 best3 = 0, best3val = 0, best3src = 0;
        u32 bestlen, bestdist;
        int tok, i;
        int use3 = 0;
        u32 ctx = 0;

        if (maxlen > FC_MAX_MATCH) maxlen = FC_MAX_MATCH;

        for (i = 0; i < 8; i++) {
            u32 dd = d.dist[i];
            u32 l;
            if (dd == 0 || dd > pos || dd >= d.buf_cap) continue;
            l = match_len(data, n, pos - dd, pos, maxlen);
            if (l >= 2 && l > best2) {
                best2 = l;
                best2idx = (u32)i;
            }
        }

        if (has_hash) {
            u32 c, b, maxk, lim, k;
            ctx = (u32)ctx_hash_at(data, pos);
            c = d.hash_count[ctx];
            b = d.hash_base[ctx];
            maxk = (c < d.hash_n) ? c : d.hash_n;
            lim = (n <= 262144u) ? 256u : 96u;
            if (maxk > lim) maxk = lim;
            if (n - pos >= 3) {
                for (k = 1; k <= maxk; k++) {
                    long t = (long)(c - b) - (long)k;
                    u32 idx, src, l;
                    if (t < 0) t += (long)d.hash_n;
                    idx = (u32)t;
                    src = d.hash_pos[ctx][idx];
                    if (src >= pos) continue;
                    if (pos - src >= d.buf_cap) continue;
                    l = match_len(data, n, src, pos, maxlen);
                    if (l > best3) {
                        best3 = l;
                        best3val = k;
                        best3src = src;
                        if (l >= maxlen) break;
                    }
                }
            }
        } else {
            if (n - pos >= 3) {
                u32 h = hash3(data + pos);
                u32 cur = d.head[h];
                u32 cnt = 0;
                u32 maxchain = (n <= 262144u) ? 256u : 96u;
                while (cur != FC_NONE && cnt < maxchain) {
                    u32 dd = pos - cur;
                    u32 l;
                    if (dd >= d.buf_cap) break;
                    l = match_len(data, n, cur, pos, maxlen);
                    if (l > best3) {
                        best3 = l;
                        best3val = dd;
                        best3src = cur;
                        if (l >= maxlen) break;
                    }
                    cur = d.prev[cur];
                    cnt++;
                }
            }
        }
        if (best3 < 3) best3 = 0;
        if (best3 < 3) { best3val = 0; best3src = 0; }

        if (best2 >= 2 && best2 >= best3) {
            tok = 2;
            bestlen = best2;
            bestdist = d.dist[best2idx];
        } else if (best3 >= 3) {
            tok = 3;
            bestlen = best3;
            bestdist = pos - best3src;
            use3 = 1;
        } else if (d.dist[0] != 0 && d.dist[0] <= pos &&
                   data[pos] == data[pos - d.dist[0]]) {
            tok = 1;
            bestlen = 1;
            bestdist = d.dist[0];
        } else {
            tok = 0;
            bestlen = 1;
            bestdist = 0;
        }

        encode_token(&d, &e, tok, pos);

        if (tok == 0) {
            int pred;
            int cond = ((d.state2224 & 3u) != 0 && d.dist[0] != 0);
            if (mode == 0) {
                pred = (pos >= 1) ? (int)data[pos - 1] : 0;
                if (cond && d.dist[0] <= pos) {
                    int prevb = (int)data[pos - d.dist[0]];
                    encode_byte_model2(&d, pred, prevb, (int)data[pos], &e);
                } else {
                    encode_byte_model1(&d, pred, (int)data[pos], &e);
                }
            } else {
                int pred16;
                int b1 = (pos >= 1) ? (int)data[pos - 1] : 0;
                int b2 = (pos >= 2) ? (int)data[pos - 2] : 0;
                pred16 = b1 | (b2 << 8);
                if (cond && d.dist[0] <= pos) {
                    int prevb = (int)data[pos - d.dist[0]];
                    m1_encode(&d, pred16, 1, prevb, (int)data[pos], &e);
                } else {
                    m1_encode(&d, pred16, 0, 0, (int)data[pos], &e);
                }
            }
        } else if (tok == 1) {
            /* single-byte copy: no extra bits */
        } else if (tok == 2) {
            encode_typeflags2(&d, &e, (int)bestlen - 2, pos);
            enc_tree_mask(&e, d.t92 + ((pos & 3u) * 8), (int)best2idx, 4, 5);
            {
                u32 save = d.dist[best2idx];
                u32 j;
                for (j = best2idx; j > 0; j--) d.dist[j] = d.dist[j - 1];
                d.dist[0] = save;
            }
        } else {
            encode_typeflags(&d, &e, (int)bestlen - 2, pos);
            if (bestlen == 2) {
                enc_tree_mask(&e, d.t84, (int)best3val - 1, 8, 5);
            } else {
                int blk = (int)bestlen - 2;
                if (blk > 2) blk = 3;
                encode_len(&d, &e, blk, (int)best3val);
            }
            {
                u32 j;
                for (j = 7; j > 0; j--) d.dist[j] = d.dist[j - 1];
                d.dist[0] = bestdist;
            }
        }

        d.state2224 = ((u32)tok & 3u) |
                      ((4u * (d.state2224 & 0xFFu)) & 0xFu);

        if (has_hash) {
            u32 j;
            hash_add(&d, (int)ctx_hash_at(data, pos), pos);
            for (j = 1; j < bestlen; j++)
                hash_add(&d, ctx_hash_at(data, pos + j), pos + j);
        } else {
            u32 j;
            for (j = 0; j < bestlen; j++) {
                u32 p = pos + j;
                if (p + 3 <= n) {
                    u32 h = hash3(data + p);
                    d.prev[p] = d.head[h];
                    d.head[h] = p;
                }
            }
        }

        pos += bestlen;
        (void)use3;
        (void)best3src;
    }

    /* flush arithmetic coder */
    enc_emit(&e, (u8)(e.low >> 24));
    enc_emit(&e, (u8)(e.low >> 16));
    enc_emit(&e, (u8)(e.low >> 8));
    enc_emit(&e, (u8)e.low);

    hdr = (method == 15) ? 7u : 8u;
    res = (u8*)malloc((size_t)hdr + e.len);
    if (res) {
        res[0] = 1;
        res[1] = 0;
        res[2] = (u8)method;
        res[3] = (u8)(mem & 0xFFu);
        res[4] = (u8)((mem >> 8) & 0xFFu);
        res[5] = (u8)((mem >> 16) & 0xFFu);
        res[6] = (u8)((mem >> 24) & 0xFFu);
        if (method != 15) res[7] = (u8)FC_A5;
        if (e.len) memcpy(res + hdr, e.out, e.len);
        if (outlen) *outlen = hdr + e.len;
    }
    free(e.out);
    state_free(&d, n);
    return res;
}
