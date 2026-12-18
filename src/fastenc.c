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
#define FC_OPT_WIN 256u
#define FC_DIRECT_LEN 512u

static const int fc_ce[16] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6};
static const int fc_cd[16] = {0,1,2,3,4,6,8,12,16,24,32,48,64,96,128,192};

static int fc_cost0[2049];
static int fc_cost1[2049];
static int fc_cs0[4097];
static int fc_cs1[4097];
static int fc_cost_ready = 0;

static void fc_init_cost_tables(void)
{
    int i;
    if (fc_cost_ready) return;
    for (i = 0; i <= 2048; i++) {
        int p = i;
        double v0, v1;
        if (p < 1) p = 1;
        if (p > 2047) p = 2047;
        v0 = -log((double)p / 2048.0) / log(2.0) * 256.0;
        v1 = -log((double)(2048 - p) / 2048.0) / log(2.0) * 256.0;
        if (v0 < 0) v0 = 0;
        if (v1 < 0) v1 = 0;
        if (v0 > 2800) v0 = 2800;
        if (v1 > 2800) v1 = 2800;
        fc_cost0[i] = (int)(v0 + 0.5);
        fc_cost1[i] = (int)(v1 + 0.5);
    }
    for (i = 0; i <= 4096; i++) {
        int p = i;
        double v0, v1;
        if (p < 1) p = 1;
        if (p > 4095) p = 4095;
        v0 = -log((double)p / 4096.0) / log(2.0) * 256.0;
        v1 = -log((double)(4096 - p) / 4096.0) / log(2.0) * 256.0;
        if (v0 < 0) v0 = 0;
        if (v1 < 0) v1 = 0;
        if (v0 > 2800) v0 = 2800;
        if (v1 > 2800) v1 = 2800;
        fc_cs0[i] = (int)(v0 + 0.5);
        fc_cs1[i] = (int)(v1 + 0.5);
    }
    fc_cost_ready = 1;
}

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
    u32 pred1, pred2, pred3;
    u32 f2284, f2288;
    u16 *err1, *err2, *err3;
    u32 *sums, *counts;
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

/* ---------------- predictive model (token 4) ---------------- */

static int eabs32(int x) { return x < 0 ? -x : x; }

static int pred_B(EState *d, const u8 *in, u32 n, u32 pos,
                  u32 relbase, long idx)
{
    long off = idx - (long)relbase;
    long p = (long)pos + off;
    (void)d;
    if (p < 0 || p >= (long)n || p >= (long)pos) return 0;
    return (int)in[p];
}

static int pred1(EState *d, const u8 *in, u32 n, u32 a2)
{
    int v2 = (int)d->f2312;
    u32 v4, v5, v6, v16, v23, v35, v81;
    int v11, v13, v14, v18, v20, v22, v24, v25, v26, v29, v31, v32;
    int v33, v34, v39, v40, v41, v45, v47, v48, v49, v50, v51, v52, v53;
    int v54, v59, v60, v65, v71, v72, v77, v82, v83;
#define PB1(x) pred_B(d, in, n, a2, v4, (long)(x))
    if (!v2) return 128;
    v5 = d->buf_cap;
    v4 = v5 ? (a2 % v5) : a2;
    d->f2284 = 0;
    if (v4 >= v5) v4 -= v5;
    v6 = d->f2308;
    if (a2 < v6) return PB1((long)v4 - v2);
    v11 = PB1((long)v4 - v2);
    v13 = PB1((long)v4 - v2 - (int)v6);
    v14 = eabs32(v11 - v13);
    v16 = 2u * v6;
    v81 = v16;
    v18 = PB1((long)v4 - v16);
    v20 = PB1((long)v4 - v2 - (int)v6) - PB1((long)v4 - v2 - 2 * (int)v6);
    v77 = eabs32(v20) + v14 + eabs32(PB1((long)v4 - (int)v6) - v18);
    v22 = PB1((long)v4 - v2);
    v23 = 2u * (u32)v2;
    v24 = PB1((long)v4 - v23);
    v25 = v22 - v24;
    v26 = eabs32(v25);
    v82 = PB1((long)v4 - (int)v6);
    {
        int v28 = PB1((long)v4 - v2 - (int)v6);
        v29 = v2 - (int)v6;
        v31 = PB1((long)v4 + v29);
        v32 = PB1((long)v4 - (int)v6);
        v33 = v26 + eabs32(v31 - v32) + eabs32(v82 - v28);
    }
    v34 = v33 + v77;
    d->f2288 = 7;
    if (v34 < 5) d->f2288 = 0;
    else if (v34 < 15) d->f2288 = 1;
    else if (v34 < 25) d->f2288 = 2;
    else if (v34 < 42) d->f2288 = 3;
    else if (v34 < 60) d->f2288 = 4;
    else if (v34 < 85) d->f2288 = 5;
    else if (v34 < 140) d->f2288 = 6;
    v35 = (u32)v2;
    v65 = 128; v83 = 128; v72 = 128; v71 = 128;
    if (a2 >= v35) v65 = PB1((long)v4 - v2);
    if (v4 >= v6) v83 = PB1((long)v4 - (int)v6);
    if (v4 >= v6 + v35) v72 = PB1((long)v4 - v2 - (int)v6);
    if (v4 >= v6 - v35) v71 = PB1((long)v4 + v29);
    v39 = v77 - v33;
    if (v77 - v33 <= 70) {
        v41 = v33 - v77;
        if (v41 > 70) v40 = v83;
        else {
            v40 = (v65 + v83) / 2 + (v71 - v72) / 4;
            if (v39 > 32) v40 = (v40 + v65 + 1) / 2;
            else if (v39 <= 8) {
                if (v41 > 32) v40 = (v40 + v83 + 1) / 2;
                else if (v41 <= 8) { }
                else v40 = (v40 + v83 + 2 * v40 + 2) / 4;
            } else v40 = (v40 + v65 + 2 * v40 + 2) / 4;
        }
    } else v40 = v65;
    v45 = ((int)d->f2288 << 8) | (v65 > v40) | (2 * (v83 > v40)) |
          (4 * (v72 > v40)) | (8 * (v71 > v40));
    d->f2284 = (u32)v45;
    v47 = v45 | (16 * (PB1((long)v4 - v23) > v40));
    d->f2284 = (u32)v47;
    v48 = PB1((long)v4 - v16);
    v49 = v47 | (32 * (v48 > v40));
    d->f2284 = (u32)v49;
    v50 = PB1((long)v4 - v2);
    v51 = v49 | (((2 * v50 - PB1((long)v4 - v23)) > v40) ? 64 : 0);
    d->f2284 = (u32)v51;
    v52 = PB1((long)v4 - (int)v6);
    v53 = PB1((long)v4 - v16);
    v54 = 2 * v52 - v53;
    v59 = v51 | ((v54 > v40) ? 128 : 0);
    d->f2284 = (u32)v59;
    v60 = (int)d->counts[v59];
    if (v60 > 0 && v34 > 15 && a2 > v81)
        v40 += (int)(v60 / 2 + (int)d->sums[v59]) / v60;
    if (v40 < 0) return 0;
    if (v40 > 255) return 255;
    return v40;
#undef PB1
}

static int pred2(EState *d, const u8 *in, u32 n, u32 a1)
{
    int v3, v47, v38, v43, v46;
    u32 v5, v6, v10, v24, v26;
    int v8, v9, v12, v15, v16, v17, v18, v19, v21, v23;
    u16 *p1, *p2;
#define PB2(x) pred_B(d, in, n, a1, v5, (long)(x))
    v3 = pred1(d, in, n, a1);
    v47 = v3;
    d->pred1 = (u32)v3;
    v5 = d->buf_cap ? (a1 % d->buf_cap) : a1;
    if (v5 >= d->buf_cap) v5 -= d->buf_cap;
    v6 = d->f2312;
    v8 = PB2((long)v5 - (int)v6);
    v9 = PB2((long)v5 - (int)v6 - 1);
    v10 = d->f2308;
    v38 = v8 - v9;
    v12 = PB2((long)v5 - (int)v10);
    v43 = v12 - PB2((long)v5 - (int)v10 - 1);
    v15 = PB2((long)v5 - (int)v6 - (int)v10);
    v16 = PB2((long)v5 - (int)v6 - (int)v10 - 1) - v15;
    v17 = v43 + v16;
    v18 = v38;
    v19 = v38 + v17;
    d->pred2 = (u32)v19;
    if (v38 >= v43) v18 = v43;
    if (v19 < v18) d->pred2 = (u32)((v38 >= v43) ? v43 : v38);
    v21 = (v38 <= v43) ? v43 : v38;
    if ((int)d->pred2 > v21) d->pred2 = (u32)((v38 > v43) ? v38 : v43);
    v23 = PB2((long)v5 - 1);
    v24 = d->f2316 + a1;
    v26 = (u8)((u8)d->pred2 + (u8)v23);
    d->pred2 = (u32)v26;
    v46 = (int)v26;
    p1 = d->err1; p2 = d->err2;
    {
        u32 i0, i1, i2, i3, i4, i5, i6, i7, total;
        u32 s1, s2;
        i0 = 2u * (u16)(v24 - 2 * v6 - v10);
        i1 = 2u * (u16)(v24 + v6 - v10);
        i2 = 2u * (u16)(v24 - 2 * v6);
        i3 = 2u * (u16)(v24 - v6);
        i4 = 2u * (u16)(v24 - v6 - v10);
        i5 = 2u * (u16)(v24 - v10);
        i6 = 2u * (u16)(v24 - 2 * v10);
        i7 = 2u * (u16)(v24 - 2 * v10 - v6);
        s1 = R16((u8*)p1,i0)+R16((u8*)p1,i1)+R16((u8*)p1,i2)+R16((u8*)p1,i3)+R16((u8*)p1,i4)+R16((u8*)p1,i5)+R16((u8*)p1,i6)+R16((u8*)p1,i7);
        s2 = R16((u8*)p2,i0)+R16((u8*)p2,i1)+R16((u8*)p2,i2)+R16((u8*)p2,i3)+R16((u8*)p2,i4)+R16((u8*)p2,i5)+R16((u8*)p2,i6)+R16((u8*)p2,i7);
        total = s1 + 2 * s2;
        if (total >= 6)
            return (int)((s1 * (u32)v46 + 2 * s2 * (u32)v47 + total / 2) / total);
        return (v46 + v47 + 1) / 2;
    }
#undef PB2
}

static int pred3(EState *d, const u8 *in, u32 n, u32 a2)
{
    int v2, v26, v13, v15, v16, v17, v18, v22, v24, v30, v32, v33;
    int v34, v37, v40, v42, v44, v47, v46, v45, v64, v66, v68, v70, v72;
    int v75, v58;
    u32 v4, v5, v10, v39, v41;
    u16 *p1, *p2, *p3;
#define PB3(x) pred_B(d, in, n, a2, v4, (long)(x))
    v2 = pred1(d, in, n, a2);
    d->pred1 = (u32)v2;
    v4 = d->buf_cap ? (a2 % d->buf_cap) : a2;
    if (v4 >= d->buf_cap) v4 -= d->buf_cap;
    v5 = d->f2312;
    v10 = d->f2308;
    v26 = PB3((long)v4 - (int)v5) - PB3((long)v4 - (int)v5 - 1);
    v13 = PB3((long)v4 - (int)v10) - PB3((long)v4 - (int)v10 - 1);
    v15 = PB3((long)v4 - (int)v5 - (int)v10);
    v16 = PB3((long)v4 - (int)v5 - (int)v10 - 1) - v15;
    v17 = (v26 >= v13) ? v13 : v26;
    v18 = v26 + v13 + v16;
    d->pred2 = (u32)v18;
    if (v18 < v17) d->pred2 = (u32)v17;
    v22 = (v26 <= v13) ? v13 : v26;
    if ((int)d->pred2 > v22) d->pred2 = (u32)v22;
    v24 = PB3((long)v4 - 1);
    d->pred2 = (u32)(u8)((u8)d->pred2 + (u8)v24);
    v26 = PB3((long)v4 - (int)v5) - PB3((long)v4 - (int)v5 - 2);
    v30 = PB3((long)v4 - (int)v10) - PB3((long)v4 - (int)v10 - 2);
    v32 = PB3((long)v4 - (int)v5 - (int)v10 - 2) -
          PB3((long)v4 - (int)v5 - (int)v10);
    v33 = (v26 >= v30) ? v30 : v26;
    v34 = v26 + v30 + v32;
    d->pred3 = (u32)v34;
    if (v34 < v33) d->pred3 = (u32)v33;
    v37 = (v26 <= v30) ? v30 : v26;
    if ((int)d->pred3 > v37) d->pred3 = (u32)v37;
    v40 = (int)d->pred3 + PB3((long)v4 - 2);
    d->pred3 = (u32)(u8)v40;
    v66 = (u32)(u8)v40;
    v39 = d->f2316 + a2;
    v41 = (u32)(u16)d->f2316 + a2;
    v42 = (int)v41 - 2 * (int)v10;
    v44 = (int)(u16)(v39 - 2u * v5);
    v64 = (int)(u16)(v39 - v5);
    v68 = (int)(2u * (u16)(v39 + v5 - v10));
    v72 = (int)(2u * (u16)v42);
    v70 = (int)(2u * (u16)v44);
    v75 = (int)(2u * (u16)(v39 - (u16)d->f2308));
    v45 = (int)(2u * (u16)(v39 - v5 - v10));
    v46 = (int)(2u * (u16)(v44 - (int)v10));
    v47 = (int)(2u * (u16)(v42 - (int)v5));
    p1 = d->err1; p2 = d->err2; p3 = d->err3;
    {
        u32 s1, s2, s3, v53u, v54, v55, v56, v57;
        double v58d;
        s1 = R16((u8*)p1,v47)+R16((u8*)p1,v46)+R16((u8*)p1,v45)+R16((u8*)p1,v68)+R16((u8*)p1,v70)+R16((u8*)p1,v72)+R16((u8*)p1,2*v64)+R16((u8*)p1,v75);
        s2 = R16((u8*)p2,v68)+R16((u8*)p2,v70)+R16((u8*)p2,v72)+R16((u8*)p2,2*v64)+R16((u8*)p2,v75)+R16((u8*)p2,v47)+R16((u8*)p2,v46)+R16((u8*)p2,v45);
        s3 = R16((u8*)p3,v46)+R16((u8*)p3,v45)+R16((u8*)p3,v68)+R16((u8*)p3,v70)+R16((u8*)p3,v72)+R16((u8*)p3,2*v64)+R16((u8*)p3,v75)+R16((u8*)p3,v47);
        while (s1 > 0x4000 || s2 > 0x4000 || s3 > 0x4000) {
            s1 >>= 1; s2 >>= 1; s3 >>= 1;
        }
        v53u = s3;
        v54 = s1 * s3;
        v55 = s2 * v53u;
        v56 = s1 * s2;
        v57 = s1 * s2 + 2u * (v54 + 2u * v55);
        if (v57 >= 6) {
            if (v57 <= 0x100000)
                v58 = (int)((v56 * v66 + 2u * (v54 * d->pred2 + 2u * v55 * (u32)v2) + v57 / 2) / v57);
            else {
                v58d = ((double)(v57 >> 1) + (double)v56 * (double)v66 +
                        (double)v2 * (4.0 * (double)v55) +
                        (double)d->pred2 * (2.0 * (double)v54)) / (double)v57;
                v58 = (int)v58d;
            }
        } else {
            v58 = (v2 + 2 * ((int)v66 + 2 * (int)d->pred2) + 3) / 7;
        }
        if (v58 < 0) return 0;
        if (v58 > 255) return 255;
        return v58;
    }
#undef PB3
}

static void err_set(u16 *p, u32 idx, u16 v)
{
    p[idx & 0xFFFF] = v;
}

static int pred_predict(EState *d, const u8 *in, u32 n, u32 pos)
{
    if ((int)d->f2312 >= 2) {
        if ((int)d->f2312 == 2) return pred2(d, in, n, pos);
        return pred3(d, in, n, pos);
    }
    return pred1(d, in, n, pos);
}

static void pred_finish(EState *d, int outb, u32 pos, int predval)
{
    if ((int)d->f2312 >= 2) {
        int idx = (int)(u16)(pos + d->f2316);
        int d1 = outb - (int)(u16)d->pred1;
        int d2 = outb - (int)(u16)d->pred2;
        err_set(d->err1, (u32)idx, (u16)(d1 * d1));
        err_set(d->err2, (u32)idx, (u16)(d2 * d2));
        if ((int)d->f2312 >= 3) {
            int d3 = outb - (int)(u16)d->pred3;
            err_set(d->err3, (u32)idx, (u16)(d3 * d3));
        }
    }
    {
        u32 key = d->f2284;
        d->sums[key] += (u32)(outb - predval);
        d->counts[key]++;
        if ((int)d->counts[key] > 0x8000) {
            d->counts[key] >>= 1;
            d->sums[key] >>= 1;
        }
    }
}

static void encode_residual(EState *d, Enc *e, int strength, int residual)
{
    int mag = residual < 0 ? -residual : residual;
    int cls = 0, i;
    if (mag > 0) {
        for (i = 1; i < 16; i++) {
            if (mag >= fc_cd[i] && mag < fc_cd[i] + (1 << fc_ce[i])) {
                cls = i;
                break;
            }
        }
    }
    enc_tree_mask(e, d->tree2300 + 16 * strength, cls, 8, 5);
    if (cls > 0 && fc_ce[cls] > 0) {
        int extra = mag - fc_cd[cls];
        int bits = fc_ce[cls];
        for (i = bits - 1; i >= 0; i--)
            enc_raw(e, (extra >> i) & 1);
    }
    if (mag > 0) enc_bits(e, &d->w2304, residual < 0, 5);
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

static void encode_config_token(EState *d, Enc *e, u32 pos,
                                u32 new_f2308, u32 new_f2312)
{
    u32 bits = 8, v7 = 256, m, i;
    encode_token(d, e, 5, pos);
    if (new_f2308 > 32760) {
        new_f2308 >>= 1;
        if (new_f2308 > 32760) new_f2308 = 32760;
    }
    if (new_f2312 == 0) new_f2312 = 4;
    d->f2308 = new_f2308;
    d->f2312 = new_f2312;
    if (new_f2308 >= 256) {
        do {
            bits++;
            v7 <<= 1;
        } while (v7 <= new_f2308);
        if (bits > 16) bits = 16;
    }
    m = bits - 8;
    enc_raw(e, (int)((m >> 2) & 1));
    enc_raw(e, (int)((m >> 1) & 1));
    enc_raw(e, (int)(m & 1));
    for (i = bits; i > 0; i--)
        enc_raw(e, (int)((new_f2308 >> (i - 1)) & 1));
    enc_raw(e, (int)((new_f2312 >> 1) & 1));
    enc_raw(e, (int)(new_f2312 & 1));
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
    fc_init_cost_tables();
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
    for (i = 0; i < 8; i++) d->dist[i] = 0;
    d->pred1 = d->pred2 = d->pred3 = 128;
    d->f2284 = 0;
    d->f2288 = 0;
    d->err1 = (u16*)xcalloc(0x20000, 1);
    d->err2 = (u16*)xcalloc(0x20000, 1);
    d->err3 = (u16*)xcalloc(0x20000, 1);
    d->sums = (u32*)xcalloc(0x2000, 1);
    d->counts = (u32*)xcalloc(0x2000, 1);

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
    free(d->err1); free(d->err2); free(d->err3);
    free(d->sums); free(d->counts);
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

/* ---------------- predictor residual precomputation ---------------- */

#define FC_CFG_BLOCK 131072u
#define FC_SCORE_SAMPLE 1024u

typedef struct {
    u32 pos;
    u32 a, b;
} CfgChange;

static const u32 cfg_avals[] = {
    2, 3, 4, 5, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096,
    16384, 32760
};

static void scratch_alloc(EState *sc, u32 buf_cap)
{
    memset(sc, 0, sizeof(*sc));
    sc->buf_cap = buf_cap;
    sc->err1 = (u16*)xcalloc(0x20000, 1);
    sc->err2 = (u16*)xcalloc(0x20000, 1);
    sc->err3 = (u16*)xcalloc(0x20000, 1);
    sc->sums = (u32*)xcalloc(0x2000, 1);
    sc->counts = (u32*)xcalloc(0x2000, 1);
    sc->tree2300 = alloc_probs(2048);
}

static void scratch_free(EState *sc)
{
    free(sc->err1); free(sc->err2); free(sc->err3);
    free(sc->sums); free(sc->counts); free(sc->tree2300);
}

static void scratch_reset(EState *sc, u32 a, u32 b)
{
    memset(sc->err1, 0, 0x20000);
    memset(sc->err2, 0, 0x20000);
    memset(sc->err3, 0, 0x20000);
    memset(sc->sums, 0, 0x2000);
    memset(sc->counts, 0, 0x2000);
    {
        int i;
        for (i = 0; i < 2048; i++) sc->tree2300[i] = 1024;
    }
    sc->w2304 = 1024;
    sc->pred1 = sc->pred2 = sc->pred3 = 128;
    sc->f2284 = 0;
    sc->f2288 = 0;
    sc->f2316 = 0;
    sc->f2308 = a;
    sc->f2312 = b;
}

static u32 score_config(EState *sc, const u8 *in, u32 n,
                        u32 start, u32 slen, u32 a, u32 b)
{
    Enc e;
    u32 j;
    scratch_reset(sc, a, b);
    e.low = 0; e.high = 0xFFFFFFFFu;
    e.out = NULL; e.len = 0; e.cap = 0;
    for (j = 0; j < slen; j++) {
        u32 p = start + j;
        int pv = pred_predict(sc, in, n, p);
        int res = (int)in[p] - pv;
        encode_residual(sc, &e, (int)sc->f2288, res);
        pred_finish(sc, (int)in[p], p, pv);
    }
    {
        u32 score = e.len * 256u + (e.low >> 24);
        free(e.out);
        return score;
    }
}

static void choose_block_config(EState *sc, const u8 *in, u32 n,
                                u32 start, u32 slen,
                                u32 *out_a, u32 *out_b)
{
    u32 bi, ai, best_score = 0xFFFFFFFFu;
    u32 best_a = 2, best_b = 1;
    for (bi = 1; bi <= 4; bi++) {
        for (ai = 0; ai < sizeof(cfg_avals) / sizeof(cfg_avals[0]); ai++) {
            u32 a = cfg_avals[ai];
            u32 score;
            if (a <= bi) continue;
            score = score_config(sc, in, n, start, slen, a, bi);
            if (score < best_score) {
                best_score = score;
                best_a = a;
                best_b = bi;
            }
        }
    }
    *out_a = best_a;
    *out_b = best_b;
}

static void precompute_predictors(EState *d, const u8 *in, u32 n,
                                  const CfgChange *changes, u32 nchanges,
                                  short *res_arr, u8 *str_arr)
{
    u32 pos, ci = 0;
    memset(d->err1, 0, 0x20000);
    memset(d->err2, 0, 0x20000);
    memset(d->err3, 0, 0x20000);
    memset(d->sums, 0, 0x2000);
    memset(d->counts, 0, 0x2000);
    d->pred1 = d->pred2 = d->pred3 = 128;
    d->f2284 = 0;
    d->f2288 = 0;
    d->f2316 = 0;
    d->f2308 = 0;
    d->f2312 = 0;
    for (pos = 0; pos < n; pos++) {
        int pv;
        if (ci < nchanges && changes[ci].pos == pos) {
            d->f2308 = changes[ci].a;
            d->f2312 = changes[ci].b;
            ci++;
        }
        pv = pred_predict(d, in, n, pos);
        res_arr[pos] = (short)((int)in[pos] - pv);
        str_arr[pos] = (u8)(d->f2288 & 0xFFu);
        pred_finish(d, (int)in[pos], pos, pv);
    }
}

/* ---------------- cost model for optimal parsing ---------------- */

static int cost_prob(int p, int bit)
{
    if (p < 1) p = 1;
    if (p > 2048) p = 2048;
    return bit ? fc_cost1[p] : fc_cost0[p];
}

static int cost_tree_mask(u16 *tree, int value, int arg)
{
    int node = 1, cost = 0;
    while (arg > 0) {
        int bit = (value & arg) ? 1 : 0;
        cost += cost_prob((int)tree[node], bit);
        node = node * 2 + bit;
        arg >>= 1;
    }
    return cost;
}

static int cost_token(EState *d, u32 pos, u32 state, int token)
{
    int ctx = (int)(state & 0xFu);
    int base = 4 * ctx + (int)((pos & 3u) << 6);
    int c = 0;
    if (token == 0 || token == 4) {
        c += cost_prob((int)d->t80[base], 1);
        if ((int)d->f2308 > 0)
            c += cost_prob((int)d->t80[3], token == 4);
    } else {
        c += cost_prob((int)d->t80[base], 0);
        if (token == 3) {
            c += cost_prob((int)d->t80[4 * ctx + 1], 1);
        } else {
            c += cost_prob((int)d->t80[4 * ctx + 1], 0);
            if (token == 1) {
                c += cost_prob((int)d->t80[4 * ctx + 2], 1);
            } else {
                c += cost_prob((int)d->t80[4 * ctx + 2], 0);
                if (token == 2) c += 2816;
            }
        }
    }
    return c;
}

static int cost_typeflags_common(EState *d, int is2, int value, u32 pos)
{
    u16 *w1 = is2 ? &d->w164 : &d->w160;
    u16 *w2 = is2 ? &d->w166 : &d->w162;
    u16 *ta = is2 ? d->t68 : d->t56;
    u16 *tb = is2 ? d->t72 : d->t60;
    u16 *tc = is2 ? d->t76 : d->t64;
    int ctxbit = (int)(pos & 1u);
    int c = 0;
    if (value >= 4) {
        c += cost_prob((int)*w1, 0);
        if (value - 4 < 16) {
            c += cost_prob((int)*w2, 1);
            c += cost_tree_mask(tb + ctxbit * 16, value - 4, 8);
        } else {
            c += cost_prob((int)*w2, 0);
            c += cost_tree_mask(tc, value - 20, 2048);
        }
    } else {
        c += cost_prob((int)*w1, 1);
        c += cost_tree_mask(ta + ctxbit * 4, value, 2);
    }
    return c;
}

static int len_find_bucket(EState *d, int v5)
{
    int i;
    for (i = 0; i < (int)d->f2216; i++) {
        u32 start = d->baseval[i];
        u32 width = 1u << d->bitcnt[i];
        if ((u32)v5 >= start && (u32)v5 < start + width) return i;
        if (i + 1 < (int)d->f2216 && (u32)v5 < d->baseval[i + 1]) return i;
    }
    return (int)d->f2216 - 1;
}

static int cost_len_value(EState *d, int blk, int value)
{
    u16 *tree = d->t88 + blk * 256;
    int c, v5, v7, bits, extra;
    if (value == 1) return cost_tree_mask(tree, 0, (int)d->f2220);
    v5 = value - 1;
    v7 = len_find_bucket(d, v5);
    c = cost_tree_mask(tree, v7 + 1, (int)d->f2220);
    bits = (int)d->bitcnt[v7];
    if (bits <= 0) return c;
    extra = v5 - (int)d->baseval[v7];
    if (v7 < 6)
        c += cost_tree_mask(d->level[v7], extra, 1 << (bits - 1));
    else
        c += bits * 256;
    return c;
}

static int cost_dist3(EState *d, int len, u32 val)
{
    int blk = len - 2;
    if (blk > 2) blk = 3;
    if (len == 2) return cost_tree_mask(d->t84, (int)val - 1, 8);
    return cost_len_value(d, blk, (int)val);
}

static int residual_class(int residual)
{
    int mag = residual < 0 ? -residual : residual;
    int i;
    if (mag > 0) {
        for (i = 1; i < 16; i++)
            if (mag >= fc_cd[i] && mag < fc_cd[i] + (1 << fc_ce[i]))
                return i;
    }
    return 0;
}

static int cost_mode0_model1(EState *d, int pred, int byte)
{
    u8 *treebase = (u8*)d->t40 + ((u32)(pred & 0xFF) << 9);
    int node = 1, depth = 0, in2 = 0, cost = 0, i, ns = 0;
    u16 *sp[24];
    u16 sv[24];
    while (node < 256) {
        int bit;
        if (!in2) {
            u16 p = R16(treebase, 2u * (u32)node);
            if (p == 0) {
                in2 = 1;
            } else {
                u16 *pp = (u16*)(treebase + 2u * (u32)node);
                bit = (byte >> (7 - depth)) & 1;
                cost += cost_prob((int)*pp, bit);
                sp[ns] = pp; sv[ns++] = *pp;
                if (bit) *pp = (u16)(*pp - (*pp >> 4));
                else *pp = (u16)(*pp + ((2048 - *pp) >> 4));
                node = node * 2 + bit;
                depth++;
                continue;
            }
        }
        bit = (byte >> (7 - depth)) & 1;
        {
            u16 *pp = &d->t44[node];
            u16 *tp = (u16*)(treebase + 2u * (u32)node);
            u16 nv;
            cost += cost_prob((int)*pp, bit);
            sp[ns] = pp; sv[ns++] = *pp;
            if (bit) *pp = (u16)(*pp - (*pp >> 4));
            else *pp = (u16)(*pp + ((2048 - *pp) >> 4));
            nv = *pp;
            sp[ns] = tp; sv[ns++] = *tp;
            W16(treebase, 2u * (u32)node, nv);
        }
        node = node * 2 + bit;
        depth++;
    }
    for (i = ns - 1; i >= 0; i--) *sp[i] = sv[i];
    return cost;
}

static int cost_mode0_model2(EState *d, int pred, int a4, int byte)
{
    u8 *treebase = (u8*)d->t48 + ((u32)(pred & 0xFF) << 10);
    int node = 1, depth = 0, in2 = 0, cost = 0, i, ns = 0;
    u16 *sp[32];
    u16 sv[32];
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
                cost += cost_prob((int)*pp, bit);
                sp[ns] = pp; sv[ns++] = *pp;
                if (bit) *pp = (u16)(*pp - (*pp >> 4));
                else *pp = (u16)(*pp + ((2048 - *pp) >> 4));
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
            u16 nv;
            cost += cost_prob((int)*pp, bit);
            sp[ns] = pp; sv[ns++] = *pp;
            if (bit) *pp = (u16)(*pp - (*pp >> 4));
            else *pp = (u16)(*pp + ((2048 - *pp) >> 4));
            nv = *pp;
            sp[ns] = (u16*)(treebase + 2u * ((u32)node + slot));
            sv[ns++] = *(u16*)(treebase + 2u * ((u32)node + slot));
            W16(treebase, 2u * ((u32)node + slot), nv);
            node = node * 2 + bit;
            v23 *= 2;
            depth++;
        }
    }
    for (i = ns - 1; i >= 0; i--) *sp[i] = sv[i];
    return cost;
}

static int cost_m1_byte(EState *d, int pred, int flag, int a4, int byte)
{
    M1Model *m = d->m1;
    int v4off = flag ? 256 : 0;
    int v5 = flag ? (((pred & 0xFF) + 128) << 9) : ((pred & 0xFF) << 8);
    int v44 = 8 * (pred & 0xFFE0);
    int v50 = (pred & 0xFF) >> 6;
    int v10 = 1, v46 = 1, v53, cost = 0;
    short wold[4];
    u16 *psave[20];
    u16 pold[20];
    int nps = 0;
    u8 *bsave[32];
    u8 bold[32];
    int nbs = 0;
    int bpi[12];
    short bpo[12];
    int nbp = 0, wi;
    for (wi = 0; wi < 4; wi++) wold[wi] = m->weights[wi];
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
        u16 *p0, *p1;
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
        if (total < 1) total = 1;
        if (total > 4095) total = 4095;
        cost += bit ? fc_cs1[total] : fc_cs0[total];
        p0 = &m->P[idx][v20];
        p1 = &m->P[idx + 1][v20];
        psave[nps] = p0; pold[nps++] = *p0;
        psave[nps] = p1; pold[nps++] = *p1;
        {
            int cur = (int)*p0;
            *p0 = (u16)(cur + (((bit << 16) - cur) >> 6));
            cur = (int)*p1;
            *p1 = (u16)(cur + (((bit << 16) - cur) >> 6));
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
        bsave[nbs] = v12; bold[nbs++] = *v12;
        *v12 = (u8)fdec_byte_table[2 * (int)(*v12) + bit];
        old = *v41;
        bsave[nbs] = v41; bold[nbs++] = *v41;
        bp = (int)m->byteProb[old];
        bpi[nbp] = old; bpo[nbp++] = m->byteProb[old];
        m->byteProb[old] = (short)(bp + (((bit << 15) - (bp & 0xFFFF)) >> 7));
        *v41 = (u8)fdec_byte_table[2 * old + bit];
        bsave[nbs] = v40; bold[nbs++] = *v40;
        *v40 = (u8)fdec_byte_table[2 * (int)(*v40) + bit];
        v10 = bit | (2 * v46);
        v46 = v10;
    }
    for (wi = 0; wi < 4; wi++) m->weights[wi] = wold[wi];
    for (wi = nbs - 1; wi >= 0; wi--) *bsave[wi] = bold[wi];
    for (wi = nbp - 1; wi >= 0; wi--) m->byteProb[bpi[wi]] = bpo[wi];
    for (wi = nps - 1; wi >= 0; wi--) *psave[wi] = pold[wi];
    return cost;
}

static int literal0_cost(EState *d, const u8 *data, u32 pos,
                         int cond, u32 dist0)
{
    int byte = (int)data[pos];
    if (d->mode == 0) {
        int pred = (pos >= 1) ? (int)data[pos - 1] : 0;
        if (cond && dist0 <= pos)
            return cost_mode0_model2(d, pred, (int)data[pos - dist0], byte);
        return cost_mode0_model1(d, pred, byte);
    } else {
        int b1 = (pos >= 1) ? (int)data[pos - 1] : 0;
        int b2 = (pos >= 2) ? (int)data[pos - 2] : 0;
        int pred16 = b1 | (b2 << 8);
        if (cond && dist0 <= pos)
            return cost_m1_byte(d, pred16, 1, (int)data[pos - dist0], byte);
        return cost_m1_byte(d, pred16, 0, 0, byte);
    }
}

static int residual_cost(EState *d, int strength, int residual)
{
    int cls = residual_class(residual);
    int mag = residual < 0 ? -residual : residual;
    int cost = cost_tree_mask(d->tree2300 + 16 * strength, cls, 8);
    cost += fc_ce[cls] * 256;
    if (mag > 0) cost += cost_prob((int)d->w2304, residual < 0);
    return cost;
}

/* ---------------- match finder helpers ---------------- */

static void mf_insert(EState *d, const u8 *data, u32 n, u32 p)
{
    if (d->has_hash) {
        hash_add(d, ctx_hash_at(data, p), p);
    } else if (p + 3 <= n) {
        u32 h = hash3(data + p);
        d->prev[p] = d->head[h];
        d->head[h] = p;
    }
}

static void mf_query(EState *d, const u8 *data, u32 n, u32 p, u32 maxlen,
                     u32 *outlen, u32 *outval, u32 *outsrc)
{
    u32 blen = 0, bval = 0, bsrc = 0;
    if (maxlen < 3) { *outlen = 0; *outval = 0; *outsrc = 0; return; }
    if (d->has_hash) {
        u32 ctx = (u32)ctx_hash_at(data, p);
        u32 c = d->hash_count[ctx];
        u32 b = d->hash_base[ctx];
        u32 maxk = (c < d->hash_n) ? c : d->hash_n;
        u32 lim = (n <= 262144u) ? 256u : 96u;
        u32 k;
        if (maxk > lim) maxk = lim;
        for (k = 1; k <= maxk; k++) {
            long t = (long)(c - b) - (long)k;
            u32 idx, src, l;
            if (t < 0) t += (long)d->hash_n;
            idx = (u32)t;
            src = d->hash_pos[ctx][idx];
            if (src >= p) continue;
            if (p - src >= d->buf_cap) continue;
            l = match_len(data, n, src, p, maxlen);
            if (l > blen) {
                blen = l; bval = k; bsrc = src;
                if (l >= maxlen) break;
            }
        }
    } else {
        if (p + 3 <= n) {
            u32 h = hash3(data + p);
            u32 cur = d->head[h];
            u32 cnt = 0;
            u32 maxchain = (n <= 262144u) ? 256u : 96u;
            while (cur != FC_NONE && cnt < maxchain) {
                u32 dd = p - cur;
                u32 l;
                if (dd >= d->buf_cap) break;
                l = match_len(data, n, cur, p, maxlen);
                if (l > blen) {
                    blen = l; bval = dd; bsrc = cur;
                    if (l >= maxlen) break;
                }
                cur = d->prev[cur];
                cnt++;
            }
        }
    }
    if (blen < 3) { blen = 0; bval = 0; bsrc = 0; }
    *outlen = blen;
    *outval = bval;
    *outsrc = bsrc;
}

static void best_token2(EState *d, const u8 *data, u32 n, u32 p,
                        u32 maxlen, u32 *outlen, u32 *outidx)
{
    u32 blen = 0, bidx = 0;
    int i;
    for (i = 0; i < 8; i++) {
        u32 dd = d->dist[i];
        u32 l;
        if (dd == 0 || dd > p || dd >= d->buf_cap) continue;
        l = match_len(data, n, p - dd, p, maxlen);
        if (l >= 2 && l > blen) { blen = l; bidx = (u32)i; }
    }
    *outlen = blen;
    *outidx = bidx;
}

/* ---------------- token emission ---------------- */

static void emit_token_full(EState *d, Enc *e, int tok, u32 pos, u32 len,
                            u32 val, u32 distval,
                            const u8 *data, const short *res_arr,
                            const u8 *str_arr)
{
    encode_token(d, e, tok, pos);
    if (tok == 4) {
        encode_residual(d, e, (int)str_arr[pos], (int)res_arr[pos]);
    } else if (tok == 0) {
        int pred;
        int cond = ((d->state2224 & 3u) != 0 && d->dist[0] != 0);
        if (d->mode == 0) {
            pred = (pos >= 1) ? (int)data[pos - 1] : 0;
            if (cond && d->dist[0] <= pos) {
                int prevb = (int)data[pos - d->dist[0]];
                encode_byte_model2(d, pred, prevb, (int)data[pos], e);
            } else {
                encode_byte_model1(d, pred, (int)data[pos], e);
            }
        } else {
            int pred16;
            int b1 = (pos >= 1) ? (int)data[pos - 1] : 0;
            int b2 = (pos >= 2) ? (int)data[pos - 2] : 0;
            pred16 = b1 | (b2 << 8);
            if (cond && d->dist[0] <= pos) {
                int prevb = (int)data[pos - d->dist[0]];
                m1_encode(d, pred16, 1, prevb, (int)data[pos], e);
            } else {
                m1_encode(d, pred16, 0, 0, (int)data[pos], e);
            }
        }
    } else if (tok == 1) {
        /* no extra bits */
    } else if (tok == 2) {
        encode_typeflags2(d, e, (int)len - 2, pos);
        enc_tree_mask(e, d->t92 + ((pos & 3u) * 8), (int)val, 4, 5);
        {
            u32 save = d->dist[val];
            u32 j;
            for (j = val; j > 0; j--) d->dist[j] = d->dist[j - 1];
            d->dist[0] = save;
        }
    } else if (tok == 3) {
        encode_typeflags(d, e, (int)len - 2, pos);
        if (len == 2) {
            enc_tree_mask(e, d->t84, (int)val - 1, 8, 5);
        } else {
            int blk = (int)len - 2;
            if (blk > 2) blk = 3;
            encode_len(d, e, blk, (int)val);
        }
        {
            u32 j;
            for (j = 7; j > 0; j--) d->dist[j] = d->dist[j - 1];
            d->dist[0] = distval;
        }
    }
    d->state2224 = ((u32)tok & 3u) |
                   ((4u * (d->state2224 & 0xFFu)) & 0xFu);
}

/* ---------------- optimal parser node ---------------- */

#define FC_INF 0x3FFFFFFFu

typedef struct {
    u32 cost;
    int prev;
    u32 len, val, distval;
    u32 state;
    u32 d[8];
    u8 tok;
} OptNode;

static void opt_relax(OptNode *nodes, u32 child, u32 cost, int prev,
                      int tok, u32 len, u32 val, u32 distval,
                      u32 state, const u32 *dist)
{
    if (cost < nodes[child].cost) {
        nodes[child].cost = cost;
        nodes[child].prev = prev;
        nodes[child].tok = (u8)tok;
        nodes[child].len = len;
        nodes[child].val = val;
        nodes[child].distval = distval;
        nodes[child].state = state;
        memcpy(nodes[child].d, dist, 8 * sizeof(u32));
    }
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

static unsigned char *fast_compress_impl(int method, const unsigned char *in,
                                         unsigned int inlen,
                                         unsigned int *outlen, int use_pred)
{
    EState d;
    Enc e;
    const u8 *data = in;
    u32 n = (u32)inlen;
    u32 pos = 0;
    u32 direct_len = (n > 262144u) ? 128u : FC_DIRECT_LEN;
    u32 mem;
    u32 hdr;
    u32 nchanges = 0, ci_cfg = 0;
    CfgChange *changes = NULL;
    short *res_arr = NULL;
    u8 *str_arr = NULL;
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

    if (n > 0 && use_pred) {
        EState sc;
        u32 nblocks = (n + FC_CFG_BLOCK - 1u) / FC_CFG_BLOCK;
        u32 start;
        u32 ca, cb;
        changes = (CfgChange*)malloc((size_t)nblocks * sizeof(CfgChange));
        res_arr = (short*)malloc((size_t)n * sizeof(short));
        str_arr = (u8*)malloc((size_t)n);
        if (!changes || !res_arr || !str_arr) {
            free(changes); free(res_arr); free(str_arr);
            state_free(&d, n);
            return NULL;
        }
        scratch_alloc(&sc, d.buf_cap);
        for (start = 0; start < n; start += FC_CFG_BLOCK) {
            u32 rem = n - start;
            u32 slen = rem < FC_SCORE_SAMPLE ? rem : FC_SCORE_SAMPLE;
            choose_block_config(&sc, data, n, start, slen, &ca, &cb);
            changes[nchanges].pos = start;
            changes[nchanges].a = ca;
            changes[nchanges].b = cb;
            nchanges++;
        }
        scratch_free(&sc);
        precompute_predictors(&d, data, n, changes, nchanges,
                              res_arr, str_arr);
        d.f2308 = 0;
        d.f2312 = 0;
        d.f2288 = 0;
    }

    while (pos < n) {
        u32 next_bound, limit, win;
        u32 dlen, dval, dsrc, l2, i2;

        if (ci_cfg < nchanges && changes[ci_cfg].pos == pos) {
            encode_config_token(&d, &e, pos,
                                changes[ci_cfg].a, changes[ci_cfg].b);
            ci_cfg++;
        }
        next_bound = (ci_cfg < nchanges) ? changes[ci_cfg].pos : n;
        limit = n - pos;
        if (limit > FC_MAX_MATCH) limit = FC_MAX_MATCH;
        if (pos + limit > next_bound) limit = next_bound - pos;

        mf_query(&d, data, n, pos, limit, &dlen, &dval, &dsrc);
        best_token2(&d, data, n, pos, limit, &l2, &i2);
        if ((dlen >= direct_len && dlen >= l2) ||
            (l2 >= direct_len && l2 > dlen)) {
            u32 j;
            int dtok;
            u32 dln, dv, ddv;
            if (l2 >= direct_len && l2 >= dlen) {
                dtok = 2; dln = l2; dv = i2; ddv = d.dist[i2];
            } else {
                dtok = 3; dln = dlen; dv = dval; ddv = pos - dsrc;
            }
            for (j = 0; j < dln; j++) mf_insert(&d, data, n, pos + j);
            emit_token_full(&d, &e, dtok, pos, dln, dv, ddv,
                            data, res_arr, str_arr);
            pos += dln;
            continue;
        }

        win = limit;
        if (win > FC_OPT_WIN) win = FC_OPT_WIN;
        if (win == 0) win = 1;

        {
            u32 mw_len[FC_OPT_WIN];
            u32 mw_val[FC_OPT_WIN];
            u32 mw_src[FC_OPT_WIN];
            OptNode nodes[FC_OPT_WIN + 1];
            u32 st_tok[FC_OPT_WIN + 1];
            u32 st_len[FC_OPT_WIN + 1];
            u32 st_val[FC_OPT_WIN + 1];
            u32 st_dv[FC_OPT_WIN + 1];
            int tf3lo[2][20], tf2lo[2][20];
            int tf3hi[FC_OPT_WIN + 3], tf2hi[FC_OPT_WIN + 3];
            u32 kk;
            int pp2, vv2;

            for (pp2 = 0; pp2 < 2; pp2++) {
                for (vv2 = 0; vv2 < 20; vv2++) {
                    tf3lo[pp2][vv2] = cost_typeflags_common(&d, 0, vv2,
                                                             (u32)pp2);
                    tf2lo[pp2][vv2] = cost_typeflags_common(&d, 1, vv2,
                                                             (u32)pp2);
                }
            }
            for (vv2 = 20; vv2 <= (int)win + 2; vv2++) {
                tf3hi[vv2] = cost_typeflags_common(&d, 0, vv2, 0);
                tf2hi[vv2] = cost_typeflags_common(&d, 1, vv2, 0);
            }

            for (kk = 0; kk < win; kk++) {
                u32 p = pos + kk;
                u32 qmax = win - kk;
                mf_query(&d, data, n, p, qmax,
                         &mw_len[kk], &mw_val[kk], &mw_src[kk]);
                mf_insert(&d, data, n, p);
            }
            for (kk = 0; kk <= win; kk++) {
                nodes[kk].cost = FC_INF;
                nodes[kk].prev = -1;
                nodes[kk].tok = 0;
                nodes[kk].len = 0;
                nodes[kk].val = 0;
                nodes[kk].distval = 0;
                nodes[kk].state = 0;
                memset(nodes[kk].d, 0, sizeof(nodes[kk].d));
            }
            nodes[0].cost = 0;
            nodes[0].state = d.state2224;
            memcpy(nodes[0].d, d.dist, sizeof(d.dist));

            for (kk = 0; kk < win; kk++) {
                OptNode *nd = &nodes[kk];
                u32 p = pos + kk;
                u32 rem = win - kk;
                u32 clit;
                int ltok, idx, j;
                u32 newstate;
                if (nd->cost >= FC_INF) continue;

                if (use_pred) {
                    ltok = 4;
                    clit = nd->cost +
                           (u32)cost_token(&d, p, nd->state, 4) +
                           (u32)residual_cost(&d, (int)str_arr[p] & 7,
                                              (int)res_arr[p]);
                } else {
                    int cond = ((nd->state & 3u) != 0 && nd->d[0] != 0);
                    ltok = 0;
                    clit = nd->cost +
                           (u32)cost_token(&d, p, nd->state, 0) +
                           (u32)literal0_cost(&d, data, p, cond, nd->d[0]);
                }
                newstate = ((u32)ltok & 3u) | ((4u * nd->state) & 0xFu);
                opt_relax(nodes, kk + 1, clit, (int)kk, ltok, 1, 0, 0,
                          newstate, nd->d);

                if (nd->d[0] != 0 && nd->d[0] <= p &&
                    data[p] == data[p - nd->d[0]]) {
                    u32 ct1 = nd->cost +
                              (u32)cost_token(&d, p, nd->state, 1);
                    newstate = 1u | ((4u * nd->state) & 0xFu);
                    opt_relax(nodes, kk + 1, ct1, (int)kk, 1, 1, 0, 0,
                              newstate, nd->d);
                }

                for (idx = 0; idx < 8; idx++) {
                    u32 dd = nd->d[idx];
                    u32 L, len;
                    u32 basecost;
                    if (dd == 0 || dd > p || dd >= d.buf_cap) continue;
                    L = match_len(data, n, p - dd, p, rem);
                    if (L < 2) continue;
                    basecost = nd->cost +
                               (u32)cost_token(&d, p, nd->state, 2) +
                               (u32)cost_tree_mask(d.t92 + ((p & 3u) * 8),
                                                   idx, 4);
                    newstate = 2u | ((4u * nd->state) & 0xFu);
                    {
                        u32 cd[8];
                        u32 save;
                        for (j = 0; j < 8; j++) cd[j] = nd->d[j];
                        save = cd[idx];
                        for (j = idx; j > 0; j--) cd[j] = cd[j - 1];
                        cd[0] = save;
                        for (len = 2; len <= L; len++) {
                            u32 cc;
                            int v = (int)len - 2;
                            int tfc = (v < 20) ? tf2lo[(int)(p & 1u)][v]
                                               : tf2hi[v];
                            cc = basecost + (u32)tfc;
                            opt_relax(nodes, kk + len, cc, (int)kk, 2, len,
                                      (u32)idx, save, newstate, cd);
                        }
                    }
                }

                if (mw_len[kk] >= 3) {
                    u32 L = mw_len[kk];
                    u32 val = mw_val[kk];
                    u32 src = mw_src[kk];
                    u32 distval = p - src;
                    u32 len;
                    u32 basecost = nd->cost +
                                   (u32)cost_token(&d, p, nd->state, 3);
                    int dc3 = cost_len_value(&d, 3, (int)val);
                    u32 newd[8];
                    for (j = 7; j > 0; j--) newd[j] = nd->d[j - 1];
                    newd[0] = distval;
                    newstate = 3u | ((4u * nd->state) & 0xFu);
                    for (len = 3; len <= L; len++) {
                        int v = (int)len - 2;
                        int tfc = (v < 20) ? tf3lo[(int)(p & 1u)][v]
                                           : tf3hi[v];
                        int dc = (len >= 5) ? dc3
                                            : cost_dist3(&d, (int)len, val);
                        u32 cc = basecost + (u32)tfc + (u32)dc;
                        opt_relax(nodes, kk + len, cc, (int)kk, 3, len,
                                  val, distval, newstate, newd);
                    }
                }
            }

            kk = win;
            {
                int nj = 0;
                u32 emitpos;
                int m;
                while (kk > 0) {
                    OptNode *nd = &nodes[kk];
                    if (nd->prev < 0) {
                        st_tok[nj] = 0;
                        st_len[nj] = 1;
                        st_val[nj] = 0;
                        st_dv[nj] = 0;
                        kk--;
                    } else {
                        st_tok[nj] = nd->tok;
                        st_len[nj] = nd->len;
                        st_val[nj] = nd->val;
                        st_dv[nj] = nd->distval;
                        kk = (u32)nd->prev;
                    }
                    nj++;
                }
                emitpos = pos;
                for (m = nj - 1; m >= 0; m--) {
                    emit_token_full(&d, &e, st_tok[m], emitpos, st_len[m],
                                    st_val[m], st_dv[m],
                                    data, res_arr, str_arr);
                    emitpos += st_len[m];
                }
                pos = emitpos;
            }
        }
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
    free(changes);
    free(res_arr);
    free(str_arr);
    state_free(&d, n);
    return res;
}

unsigned char *fast_compress(int method, const unsigned char *in,
                             unsigned int inlen, unsigned int *outlen)
{
    unsigned char *c0, *c1;
    unsigned int l0 = 0, l1 = 0;
    if (outlen) *outlen = 0;
    if (inlen == 0 || !in) {
        return fast_compress_impl(method, in, inlen, outlen, 0);
    }
    c0 = fast_compress_impl(method, in, inlen, &l0, 0);
    c1 = fast_compress_impl(method, in, inlen, &l1, 1);
    if (c0 && (!c1 || l0 <= l1)) {
        free(c1);
        if (outlen) *outlen = l0;
        return c0;
    }
    free(c0);
    if (outlen) *outlen = l1;
    return c1;
}
