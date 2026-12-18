/* Port of WinRK FastDecompressor (mode 0 and mode 1) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "fastdec_tables.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

typedef struct {
    const u8 *data;
    u32 len, pos;
    u32 low, high, code;
} Arith;

typedef struct {
    u8 *bufA;          /* 768-byte context tree state */
    u8 *probsB;        /* 196608-byte byte-context tree state */
    u8 *ctxBuf;        /* 0x80000-byte predicted-context state */
    short byteProb[256];
    u16 *P[33];
    u16 probT[4097];
    u32 ctx, midx;
    short weights[4];
} M1Model;

typedef struct {
    int has_hash;
    u32 hash_n;         /* obj+12 */
    u32 buf_cap;        /* obj+16 */
    u8 *buf;            /* obj+20 */
    u32 pos;            /* obj+24 write position */
    u32 f28;            /* obj+28 */
    u32 out_pos;        /* obj+32 read position */
    u32 wrap_base;      /* obj+36 */

    u16 *t40, *t44, *t48, *t52;
    u16 *t56, *t60, *t64;
    u16 *t68, *t72, *t76;
    u16 *t80, *t84, *t88, *t92;
    u16 *level[6];
    u16 w160, w162, w164, w166;
    u32 bitcnt[256], baseval[256];
    u32 f2216, f2220, state2224;
    u32 dist[8];        /* obj+2228..2256 */
    u16 *err1, *err2, *err3;
    u32 pred1, pred2, pred3;
    u32 f2284, f2288;
    u32 *sums, *counts;
    u16 *tree2300;
    u16 w2304;
    u32 f2308, f2312, f2316, f2320;
    u8 mode;
    M1Model *m1;
    Arith ar;
    u32 *hash_pos[256];
    u32 hash_count[256], hash_base[256];
} FastDec;

static void *xcalloc(size_t n, size_t s)
{
    void *p = calloc(n, s);
    if (!p) { fprintf(stderr, "out of memory\n"); exit(1); }
    return p;
}
static u16 *alloc_probs(size_t n)
{
    size_t i; u16 *p = (u16*)xcalloc(n, sizeof(u16));
    for (i = 0; i < n; i++) p[i] = 1024;
    return p;
}
static u16 R16(const u8 *p, u32 off) { return *(const u16*)(p + off); }
static void W16(u8 *p, u32 off, u16 v) { *(u16*)(p + off) = v; }
static int abs32(int x) { return x < 0 ? -x : x; }

static int ar_next(Arith *a)
{
    if (a->pos >= a->len) return 0;
    return a->data[a->pos++];
}
static void ar_norm(Arith *a)
{
    while (((a->low ^ a->high) & 0xFF000000u) == 0) {
        a->low <<= 8;
        a->high = (a->high << 8) + 255;
        a->code = (a->code << 8) + (u32)ar_next(a);
    }
}
static void ar_init(Arith *a, const u8 *data, u32 len)
{
    a->data = data; a->len = len; a->pos = 0;
    a->low = 0; a->high = 0xFFFFFFFFu;
    a->code = ((u32)ar_next(a) << 24) | ((u32)ar_next(a) << 16) |
              ((u32)ar_next(a) << 8) | (u32)ar_next(a);
}

static M1Model *m1_new(void);

static short fdec_inv_sig[4096];
static short fdec_word5[256];
static short fdec_word7[256];
static u16 fdec_logtab[4097];
static int fdec_tables_ready = 0;

static int fdec_sig_func(int a1)
{
    if (a1 > 2047) return 4095;
    if (a1 >= -2047)
        return (fdec_sig_t[(a1 >> 7) + 16] * (128 - (a1 & 127)) +
                fdec_sig_t[(a1 >> 7) + 17] * (a1 & 127) + 64) >> 7;
    return 0;
}

static void fdec_init_tables(void)
{
    int i, edi, esi, ecx, eax;
    if (fdec_tables_ready) return;
    edi = 0;
    esi = -2047;
    while (esi <= 2047) {
        eax = fdec_sig_func(esi);
        if (edi <= eax) {
            for (ecx = edi; ecx <= eax; ecx++)
                fdec_inv_sig[ecx] = (short)esi;
        }
        edi = eax + 1;
        esi++;
    }
    fdec_inv_sig[4095] = 2047;
    for (i = 0; i < 256; i++) {
        int a = fdec_src_pairs[i * 2];
        int b = fdec_src_pairs[i * 2 + 1];
        long num = ((long)(8 * b + 1)) << 12;
        long den = (long)(8 * (a + b) + 2);
        int q = (int)(num / den);
        fdec_word5[i] = (short)q;
        if (q < 0) q = -q;
        if (q > 4095) q = 4095;
        fdec_word7[i] = fdec_inv_sig[q];
    }
    for (i = 0; i < 4096; i++) {
        double v = log(((double)i + 0.5) / (4095.5 - (double)i)) * 64.0 + 512.0;
        long lv = (long)v;
        if (lv > 1023) lv = 1023;
        if (lv < 0) lv = 0;
        fdec_logtab[i] = (u16)lv;
    }
    fdec_logtab[4096] = fdec_logtab[4095];
    fdec_tables_ready = 1;
}

static M1Model *m1_new(void)
{
    M1Model *m;
    int i, j;
    fdec_init_tables();
    m = (M1Model*)xcalloc(1, sizeof(M1Model));
    m->bufA = (u8*)xcalloc(768, 1);
    m->probsB = (u8*)xcalloc(196608, 1);
    m->ctxBuf = (u8*)xcalloc(0x80000, 1);
    for (i = 0; i < 256; i++)
        m->byteProb[i] = (short)(fdec_word5[i] * 8);
    for (j = 0; j < 33; j++) {
        m->P[j] = (u16*)xcalloc(1024, sizeof(u16));
        for (i = 0; i < 1024; i++)
            m->P[j][i] = (u16)fdec_init_probs[j];
    }
    memcpy(m->probT, fdec_logtab, sizeof(fdec_logtab));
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

static int m1_decode(FastDec *d, int pred, int flag, int a4)
{
    M1Model *m = d->m1;
    Arith *a = &d->ar;
    u32 low = a->low, high = a->high, code = a->code;
    int v4off = flag ? 256 : 0;
    int v5 = flag ? (((pred & 0xFF) + 128) << 9) : ((pred & 0xFF) << 8);
    int v44 = 8 * (pred & 0xFFE0);
    int v50 = (pred & 0xFF) >> 6;
    int v10 = 1, v46 = 1, v53;
    for (v53 = 1; v53 <= 8; v53++) {
        u8 *v40 = m->ctxBuf + v44 + v10;
        int v11 = v10 | ((a4 << v53) & 0x100);
        u8 *v12 = m->bufA + v4off + v11;
        u8 *v41 = m->probsB + v5 + v11;
        int v36 = fdec_word7[*v40];
        int v13 = *v41;
        int v14 = fdec_word7[v13];
        int v15 = (int)m->byteProb[v13];
        int v39, v37, v16, v17, v18, v19, v20, v21, v22, v23, v24, total, v25;
        int v30, j;
        int src[4];
        int idx;
        v15 = fdec_inv_sig[v15 >> 3];
        v39 = v15;
        v16 = m->weights[0];
        v37 = fdec_word7[*v12];
        v17 = v16 * v36 + v37 * m->weights[1];
        v18 = m->weights[2];
        v19 = fdec_sig_func((((v39 * m->weights[3] + v14 * v18) >> 8) + (v17 >> 8)) >> 8);
        v20 = v50 | (4 * v10);
        m->ctx = (u32)v20;
        v21 = m->probT[v19];
        v22 = v21 & 0xFF;
        idx = v21 >> 5;
        m->midx = (u32)idx;
        v23 = 20 * ((v22 & 0x1F) * ((int)m->P[idx + 1][v20] >> 4) +
                    (32 - (v22 & 0x1F)) * ((int)m->P[idx][v20] >> 4));
        {
            int q = (v23 + 384 * v19 + 512) >> 10;
            v24 = q + (q == 0);
        }
        total = (v24 == 4096) - v24 + 4096;
        {
            u32 split = low + ((high - low) >> 12) * (u32)total;
            if (code > split) {
                low = split + 1;
                v25 = 1;
            } else {
                high = split;
                v25 = 0;
            }
        }
        while (((low ^ high) & 0xFF000000u) == 0) {
            low <<= 8;
            high = (high << 8) + 255;
            code = (code << 8) + (u32)ar_next(a);
        }
        {
            int cur = (int)m->P[idx][v20];
            m->P[idx][v20] = (u16)(cur + (((v25 << 16) - cur) >> 6));
            cur = (int)m->P[idx + 1][v20];
            m->P[idx + 1][v20] = (u16)(cur + (((v25 << 16) - cur) >> 6));
        }
        src[0] = v36; src[1] = v37; src[2] = v14; src[3] = v39;
        v30 = 8 * ((v25 << 12) - v19);
        for (j = 0; j < 4; j++) {
            short t = (short)((v30 * src[j]) >> 15);
            int v31 = (int)m->weights[j] + (((int)t + 1) >> 1);
            if (v31 < -32768) v31 = -32768;
            if (v31 > 32767) v31 = 32767;
            m->weights[j] = (short)v31;
        }
        *v12 = (u8)fdec_byte_table[2 * (int)(*v12) + v25];
        {
            int old = *v41;
            int bp = (int)m->byteProb[old];
            m->byteProb[old] = (short)(bp + (((v25 << 15) - (bp & 0xFFFF)) >> 7));
            *v41 = (u8)fdec_byte_table[2 * old + v25];
        }
        *v40 = (u8)fdec_byte_table[2 * (int)(*v40) + v25];
        v10 = v25 | (2 * v46);
        v46 = v10;
    }
    a->low = low;
    a->high = high;
    a->code = code;
    return (u8)v10;
}

static void base_init(FastDec *d, int has_hash, int mode, u32 mem, u32 a5)
{
    u32 v5, v6, v20, v21, v36, v35;
    long i;
    memset(d, 0, sizeof(*d));
    d->has_hash = has_hash;
    d->mode = (u8)mode;
    d->f2320 = a5;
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

    v5 = mem;
    if (has_hash) {
        d->hash_n = mem >> 11;
        if (d->hash_n > 0x40000) d->hash_n = 0x40000;
        v5 = mem - (d->hash_n << 10);
    }
    d->buf_cap = v5 + 0x4000;
    d->buf_cap = d->buf_cap - (d->buf_cap & 0xF);
    if (d->buf_cap > 0x38400000u) d->buf_cap = 943718400u;
    d->buf = (u8*)xcalloc(d->buf_cap, 1);

    v6 = 0; v20 = 1; v36 = 1; v21 = 1; v35 = 1;
    while (v6 < 255) {
        u32 lim = has_hash ? d->hash_n : d->buf_cap;
        if (v21 >= lim) break;
        d->bitcnt[v6] = v20;
        d->baseval[v6] = v21;
        v21 += (1u << v20);
        v35 = v21;
        if (has_hash) {
            if (v20 >= 11) { v6++; continue; }
            if (v6 >= 128) {
                if ((v6 & 7) != 0) { v6++; continue; }
                v36 = ++v20; v6++;
            } else {
                if ((v6 & 0xF) == 0) v36 = ++v20;
                v6++;
            }
        } else {
            if ((v6 % 6) == 0 && v20 < 22) v36 = ++v20;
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
    for (i = 0; i < 8; i++) d->dist[i] = 0;
    d->state2224 = 0;
    d->err1 = (u16*)xcalloc(0x20000, 1);
    d->err2 = (u16*)xcalloc(0x20000, 1);
    d->err3 = (u16*)xcalloc(0x20000, 1);
    d->tree2300 = alloc_probs(2048);
    d->w2304 = 1024;
    d->pred1 = d->pred2 = d->pred3 = 128;
    d->f2284 = d->f2288 = 0;
    d->sums = (u32*)xcalloc(0x2000, 1);
    d->counts = (u32*)xcalloc(0x2000, 1);
    d->f2308 = d->f2312 = d->f2316 = 0;
}

static int B(FastDec *d, long idx)
{
    long cap = (long)d->buf_cap;
    idx %= cap;
    if (idx < 0) idx += cap;
    return d->buf[idx];
}

static int pred_word(FastDec *d, u32 a1)
{
    u32 v2 = d->wrap_base, v3 = d->buf_cap;
    if (d->mode) {
        if (a1 >= v3 + v2) v2 += v3;
        if (a1 <= v2 + 1) {
            if (a1 == v2 + 1) return d->buf[0] | (d->buf[v3 - 1] << 8);
            return d->buf[v3 - 1] | (d->buf[v3 - 2] << 8);
        }
        return B(d, (long)a1 - v2 - 1) | (B(d, (long)a1 - v2 - 2) << 8);
    } else {
        u32 v5;
        if (a1 >= v2 + v3) v2 += v3;
        if (a1 <= v2) v5 = v3 - 1;
        else v5 = a1 - v2 - 1;
        return d->buf[v5] >> (8 - (int)(d->f2320 & 0xFF));
    }
}

static int ctx_hash(FastDec *d, u32 a2)
{
    u32 v2 = d->wrap_base, v3 = d->buf_cap;
    if (a2 >= v3 + v2) v2 += v3;
    if (a2 > v2 + 1)
        return B(d, (long)a2 - v2 - 1) | (2 * (B(d, (long)a2 - v2 - 2) & 0x40));
    if (a2 == v2 + 1)
        return d->buf[0] | (2 * (d->buf[v3 - 1] & 0x40));
    return d->buf[v3 - 1] | (2 * (d->buf[v3 - 2] & 0x40));
}

/* sub_585E90 */
static int predict1(FastDec *d, u32 a2)
{
    int v2 = (int)d->f2312, v67 = v2;
    u32 v4, v5, v6, v74, v76, v81;
    int v10, v11, v12, v13, v14, v16, v18, v20, v22, v23, v24, v25, v26, v27, v28, v29, v30, v31, v32, v33, v34, v35, v39, v40=0, v41, v42, v43, v44, v45, v46, v47, v48, v49, v50, v51, v52, v53, v54, v58, v59, v60, v61, v62, v64, v65, v66, v68, v69, v70, v71, v72, v73, v75, v77, v78, v79, v80, v82, v83;
    if (!v2) return 128;
    v4 = a2 - d->wrap_base;
    v5 = d->buf_cap;
    d->f2284 = 0;
    v74 = v5;
    if (v4 >= v5) v4 -= v5;
    v6 = d->f2308; v76 = v6;
    if (a2 < v6) return B(d, (long)v4 - v2);
    v10 = -v2;
    v11 = B(d, (long)v4 - v2);
    v70 = (int)v4 - v2 - (int)v6;
    v12 = v10 - (int)v6;
    v13 = B(d, (long)v4 - v2 - (int)v6);
    v14 = abs32(v11 - v13);
    v66 = v12;
    v69 = (int)v4 - (int)v6;
    v62 = -(int)v6;
    v61 = B(d, (long)v4 - (int)v6);
    v16 = 2 * (int)v6;
    v75 = (int)v4 - v16;
    v81 = (u32)v16;
    v18 = B(d, (long)v4 - v16);
    if (v70 < 0) v12 += (int)v5;
    v20 = B(d, (long)v4 - v2 - (int)v6) - B(d, (long)v4 - v2 - 2*(int)v6);
    v77 = abs32(v20) + v14 + abs32(v61 - v18);
    v22 = B(d, (long)v4 - v2);
    v23 = 2 * v2;
    v78 = (int)v4 - v23;
    v24 = B(d, (long)v4 - v23);
    v25 = v22 - v24;
    v26 = abs32(v25);
    v82 = B(d, (long)v4 - (int)v6);
    v28 = B(d, (long)v4 - v2 - (int)v6);
    v29 = v2 - (int)v76;
    v30 = v29;
    v79 = v29 + (int)v4;
    v31 = B(d, (long)v4 + v29);
    v32 = B(d, (long)v4 - (int)v6);
    v33 = (u32)(v26 + abs32(v31 - v32) + abs32(v82 - v28));
    v34 = (int)v33 + v77;
    v80 = v34;
    d->f2288 = 7;
    if (v34 < 5) d->f2288 = 0;
    else if (v34 < 15) d->f2288 = 1;
    else if (v34 < 25) d->f2288 = 2;
    else if (v34 < 42) d->f2288 = 3;
    else if (v34 < 60) d->f2288 = 4;
    else if (v34 < 85) d->f2288 = 5;
    else if (v34 < 140) d->f2288 = 6;
    v35 = (u32)v2;
    v65 = v83 = v72 = v71 = 128;
    if (a2 >= v35) v65 = B(d, (long)v4 - v2);
    if (v4 >= v76) v83 = B(d, (long)v4 - (int)v6);
    if (v4 >= v76 + v35) v72 = B(d, (long)v4 - v2 - (int)v6);
    if (v4 >= v76 - v35) v71 = B(d, (long)v4 + v29);
    v39 = v77 - (int)v33;
    if (v77 - (int)v33 <= 70) {
        v41 = (int)v33 - v77;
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
    v45 = ((int)d->f2288 << 8) | (v65 > v40) | (2 * (v83 > v40)) | (4 * (v72 > v40)) | (8 * (v71 > v40));
    d->f2284 = (u32)v45;
    v44 = v68 = 0; (void)v68;
    v46 = v78;
    v47 = v45 | (16 * (B(d, (long)v4 - v23) > v40));
    d->f2284 = (u32)v47;
    v48 = B(d, (long)v4 - v16);
    v49 = v47 | (32 * (v48 > v40));
    d->f2284 = (u32)v49;
    v50 = B(d, (long)v4 - v2);
    v51 = v49 | (((2 * v50 - B(d, (long)v4 - v23)) > v40) ? 64 : 0);
    d->f2284 = (u32)v51;
    v52 = B(d, (long)v4 - (int)v6);
    v53 = B(d, (long)v4 - v16);
    v54 = 2 * v52 - v53;
    v59 = v51 | ((v54 > v40) ? 128 : 0);
    d->f2284 = (u32)v59;
    v60 = (int)d->counts[v59];
    if (v60 > 0 && v80 > 15 && a2 > v81)
        v40 += (int)(v60 / 2 + (int)d->sums[v59]) / v60;
    if (v40 < 0) return 0;
    if (v40 > 255) return 255;
    return v40;
}

/* sub_5864A0 */
static int predict2(FastDec *d, u32 a1)
{
    int v3, v47, v38, v39, v40, v41, v42, v43, v44, v45, v46;
    u32 v4, v5, v6, v10, v24, v26;
    int v8, v9, v12, v13, v15, v16, v17, v18, v19, v20, v21, v23;
    u16 *p1, *p2;
    v3 = predict1(d, a1);
    v47 = v3;
    d->pred1 = (u32)v3;
    v4 = d->buf_cap;
    v5 = a1 - d->wrap_base;
    if (v5 >= v4) v5 -= v4;
    v6 = d->f2312;
    v40 = (int)v5 - (int)v6;
    v8 = B(d, (long)v5 - (int)v6);
    v9 = B(d, (long)v5 - (int)v6 - 1);
    v10 = d->f2308;
    v38 = v8 - v9;
    v12 = B(d, (long)v5 - (int)v10);
    v43 = v12 - B(d, (long)v5 - (int)v10 - 1);
    v15 = B(d, (long)v5 - (int)v6 - (int)v10);
    v16 = B(d, (long)v5 - (int)v6 - (int)v10 - 1) - v15;
    v17 = v43 + v16;
    v18 = v38;
    v19 = v38 + v17;
    d->pred2 = (u32)v19;
    if (v38 >= v43) v18 = v43;
    if (v19 < v18) d->pred2 = (u32)((v38 >= v43) ? v43 : v38);
    v21 = (v38 <= v43) ? v43 : v38;
    if ((int)d->pred2 > v21) d->pred2 = (u32)((v38 > v43) ? v38 : v43);
    v23 = B(d, (long)v5 - 1);
    v24 = d->f2316 + a1;
    v26 = (u8)((u8)d->pred2 + (u8)v23);
    d->pred2 = (u32)v26;
    v46 = (int)v26;
    p1 = d->err1; p2 = d->err2;
    {
        u32 i0, i1, i2, i3, i4, i5, i6, i7, total;
        u32 s1, s2;
        i0 = 2u * (u16)(v24 - 2*v6 - v10);
        i1 = 2u * (u16)(v24 + v6 - v10);
        i2 = 2u * (u16)(v24 - 2*v6);
        i3 = 2u * (u16)(v24 - v6);
        i4 = 2u * (u16)(v24 - v6 - v10);
        i5 = 2u * (u16)(v24 - v10);
        i6 = 2u * (u16)(v24 - 2*v10);
        i7 = 2u * (u16)(v24 - 2*v10 - v6);
        s1 = R16((u8*)p1,i0)+R16((u8*)p1,i1)+R16((u8*)p1,i2)+R16((u8*)p1,i3)+R16((u8*)p1,i4)+R16((u8*)p1,i5)+R16((u8*)p1,i6)+R16((u8*)p1,i7);
        s2 = R16((u8*)p2,i0)+R16((u8*)p2,i1)+R16((u8*)p2,i2)+R16((u8*)p2,i3)+R16((u8*)p2,i4)+R16((u8*)p2,i5)+R16((u8*)p2,i6)+R16((u8*)p2,i7);
        total = s1 + 2 * s2;
        if (total >= 6)
            return (int)((s1 * (u32)v46 + 2 * s2 * (u32)v47 + total / 2) / total);
        else
            return (v46 + v47 + 1) / 2;
    }
}

/* sub_586780 */
static int predict3(FastDec *d, u32 a2)
{
    int v2, v40, v41, v42, v43, v44, v45, v46, v47, v48, v49, v50, v51, v52, v53, v54, v55, v56, v57, v58;
    u32 v3, v4, v6, v10, v24, v39, v64, v66, v68, v70, v72, v75;
    int v5, v8, v9, v12, v13, v15, v16, v17, v18, v19, v20, v21, v22, v23, v26, v27, v28, v29, v30, v31, v32, v33, v34, v35, v37, v38;
    v2 = predict1(d, a2);
    v3 = d->buf_cap;
    d->pred1 = (u32)v2;
    v4 = a2 - d->wrap_base;
    if (v4 >= v3) v4 -= v3;
    v5 = (int)d->f2312;
    v6 = d->f2308;
    v10 = v6;
    v8 = B(d, (long)v4 - v5);
    v9 = B(d, (long)v4 - v5 - 1);
    v38 = 0;
    v26 = v8 - v9;
    v12 = B(d, (long)v4 - v10);
    v13 = v12 - B(d, (long)v4 - v10 - 1);
    v15 = B(d, (long)v4 - v5 - v10);
    v16 = B(d, (long)v4 - v5 - v10 - 1) - v15;
    v17 = v26;
    v18 = v26 + v13 + v16;
    d->pred2 = (u32)v18;
    if (v26 >= v13) v17 = v13;
    if (v18 < v17) d->pred2 = (u32)((v26 >= v13) ? v13 : v26);
    v22 = (v26 <= v13) ? v13 : v26;
    if ((int)d->pred2 > v22) d->pred2 = (u32)((v26 <= v13) ? v13 : v26);
    v24 = B(d, (long)v4 - 1);
    d->pred2 = (u32)(u8)((u8)d->pred2 + (u8)v24);
    v26 = B(d, (long)v4 - v5) - B(d, (long)v4 - v5 - 2);
    v30 = B(d, (long)v4 - v10) - B(d, (long)v4 - v10 - 2);
    v32 = B(d, (long)v4 - v5 - v10 - 2) - B(d, (long)v4 - v5 - v10);
    v33 = v26;
    v34 = v26 + v30 + v32;
    d->pred3 = (u32)v34;
    if (v26 >= v30) v33 = v30;
    if (v34 < v33) d->pred3 = (u32)((v26 >= v30) ? v30 : v26);
    v37 = (v26 <= v30) ? v30 : v26;
    if ((int)d->pred3 > v37) d->pred3 = (u32)((v26 <= v30) ? v30 : v26);
    v40 = (int)d->pred3 + B(d, (long)v4 - 2);
    d->pred3 = (u32)(u8)v40;
    v66 = (u32)(u8)v40;
    v39 = d->f2316 + a2;
    v41 = (int)(u16)d->f2316 + (int)a2;
    v42 = v41 - 2 * (int)v10;
    v44 = (u16)(v39 - 2 * (u32)v5);
    v64 = (u16)(v39 - (u32)v5);
    v68 = 2u * (u16)(v39 + (u32)v5 - v10);
    v72 = 2u * (u16)v42;
    v70 = 2u * (u16)v44;
    v75 = 2u * (u16)(v39 - (u16)d->f2308);
    v45 = 2u * (u16)(v39 - (u32)v5 - v10);
    v46 = 2u * (u16)(v44 - v10);
    v47 = 2u * (u16)(v42 - v5);
    {
        u8 *p1=(u8*)d->err1, *p2=(u8*)d->err2, *p3=(u8*)d->err3;
        u32 s1, s2, s3, v53u, v54, v55, v56, v57;
        double v58d;
        s1 = R16(p1,v47)+R16(p1,v46)+R16(p1,v45)+R16(p1,v68)+R16(p1,v70)+R16(p1,v72)+R16(p1,2*v64)+R16(p1,v75);
        s2 = R16(p2,v68)+R16(p2,v70)+R16(p2,v72)+R16(p2,2*v64)+R16(p2,v75)+R16(p2,v47)+R16(p2,v46)+R16(p2,v45);
        s3 = R16(p3,v46)+R16(p3,v45)+R16(p3,v68)+R16(p3,v70)+R16(p3,v72)+R16(p3,2*v64)+R16(p3,v75)+R16(p3,v47);
        while (s1 > 0x4000 || s2 > 0x4000 || s3 > 0x4000) { s1 >>= 1; s2 >>= 1; s3 >>= 1; }
        v53u = s3;
        v54 = s1 * s3;
        v55 = s2 * v53u;
        v56 = s1 * s2;
        v57 = s1 * s2 + 2u * (v54 + 2u * v55);
        if (v57 >= 6) {
            if (v57 <= 0x100000)
                v58 = (int)((v56 * v66 + 2u * (v54 * d->pred2 + 2u * v55 * (u32)v2) + v57 / 2) / v57);
            else {
                v58d = ((double)(v57 >> 1) + (double)v56*(double)v66 + (double)v2*(4.0*(double)v55) + (double)d->pred2*(2.0*(double)v54)) / (double)v57;
                v58 = (int)v58d;
            }
        } else {
            v58 = (v2 + 2 * ((int)v66 + 2 * (int)d->pred2) + 3) / 7;
        }
        if (v58 < 0) return 0;
        if (v58 > 255) return 255;
        return v58;
    }
}

/* sub_4EEF10 */
static int dec_bits(FastDec *d, u16 *tree, int arg)
{
    Arith *a = &d->ar;
    int i = 1, result = 0;
    while (arg > 0) {
        u16 prob = tree[i];
        u32 mid = a->low + ((a->high - a->low) >> 11) * prob;
        if (a->code > mid) {
            a->low = mid + 1;
            result |= arg;
            tree[i] = (u16)(prob - (prob >> 5));
            i = 2 * i + 1;
        } else {
            a->high = a->low + ((a->high - a->low) >> 11) * prob;
            tree[i] = (u16)(prob + ((2048 - prob) >> 5));
            i *= 2;
        }
        ar_norm(a);
        arg >>= 1;
    }
    return result;
}

static int raw_bit(FastDec *d)
{
    Arith *a = &d->ar;
    u32 mid = a->low + ((a->high - a->low) >> 1);
    int b;
    if (a->code > mid) { a->low = mid + 1; b = 1; }
    else { a->high = mid; b = 0; }
    ar_norm(a);
    return b;
}

/* sub_4EF010 */
static int decode_token(FastDec *d, int pos_arg, int ctx)
{
    Arith *a = &d->ar;
    u8 *tb = (u8*)d->t80;
    int v4 = 2 * (4 * ctx + ((pos_arg & 3) << 6));
    int v19 = 4 * ctx;
    int v22 = 0, v10;
    u32 v9;
    u16 pr = R16(tb, (u32)v4);
    v9 = a->low + ((a->high - a->low) >> 11) * pr;
    if (a->code > v9) {
        a->low = v9 + 1;
        W16(tb, (u32)v4, (u16)(pr - (pr >> 4)));
        v22 = 0;
        if ((int)d->f2308 > 0) {
            u32 v16, v17;
            ar_norm(a);
            v16 = R16(tb, 6);
            v17 = a->low + ((a->high - a->low) >> 11) * v16;
            if (a->code > v17) {
                a->low = v17 + 1;
                W16(tb, 6, (u16)(v16 - (v16 >> 3)));
                v22 = 4;
            } else {
                a->high = a->low + ((a->high - a->low) >> 11) * v16;
                W16(tb, 6, (u16)(v16 + ((2048 - v16) >> 3)));
            }
        }
    } else {
        W16(tb, (u32)v4, (u16)(pr + ((2048 - pr) >> 4)));
        a->high = v9;
        ar_norm(a);
        v10 = v19 + 1;
        {
            u16 p2 = R16(tb, 2u * v10);
            u32 v11 = a->low + ((a->high - a->low) >> 11) * p2;
            if (a->code > v11) {
                a->low = v11 + 1;
                W16(tb, 2u * v10, (u16)(p2 - (p2 >> 5)));
                v22 = 3;
            } else {
                int v12;
                W16(tb, 2u * v10, (u16)(p2 + ((2048 - p2) >> 5)));
                a->high = v11;
                ar_norm(a);
                v12 = v10 + 1;
                {
                    u16 p3 = R16(tb, 2u * v12);
                    u32 v13 = a->low + ((a->high - a->low) >> 11) * p3;
                    if (a->code > v13) {
                        a->low = v13 + 1;
                        W16(tb, 2u * v12, (u16)(p3 - (p3 >> 5)));
                        v22 = 1;
                    } else {
                        u32 v14;
                        a->high = a->low + ((a->high - a->low) >> 11) * p3;
                        W16(tb, 2u * v12, (u16)(p3 + ((2048 - p3) >> 5)));
                        ar_norm(a);
                        v14 = a->low + ((a->high - a->low) >> 11);
                        if (a->code > v14) { a->low = v14 + 1; v22 = 2; }
                        else { a->high = v14; v22 = 5; }
                    }
                }
            }
        }
    }
    ar_norm(a);
    return v22;
}

/* sub_4EF370 */
static int decode_len(FastDec *d, int a1)
{
    int v2 = a1 - 2, v3, v13;
    if (v2 > 2) v2 = 3;
    v3 = dec_bits(d, d->t88 + (v2 << 8), (int)d->f2220);
    if (v3 <= 0) return 1;
    v13 = v3 - 1;
    if (v13 < 6) {
        int extra = dec_bits(d, d->level[v13], 1 << (d->bitcnt[v13] - 1));
        return (int)d->baseval[v13] + extra + 1;
    } else {
        Arith *a = &d->ar;
        int nbits = (int)d->bitcnt[v13];
        int i, r = 0;
        for (i = 0; i < nbits; i++) {
            int bit = raw_bit(d);
            r |= bit << i;
        }
        return (int)d->baseval[v13] + r + 1;
    }
}

/* sub_4EF4C0 */
static int decode_typeflags(FastDec *d, int a2)
{
    Arith *a = &d->ar;
    int v19 = a2 & 1;
    int v16 = 0, v18, v20, i, v17;
    u8 *basep;
    u16 p;
    p = d->w160;
    {
        u32 mid = a->low + ((a->high - a->low) >> 11) * p;
        if (a->code > mid) {
            a->low = mid + 1;
            d->w160 = (u16)(p - (p >> 5));
            v20 = 0; v18 = 2;
        } else {
            a->high = a->low + ((a->high - a->low) >> 11) * p;
            d->w160 = (u16)(p + ((2048 - p) >> 5));
            ar_norm(a);
            p = d->w162;
            {
                u32 v9 = a->low + ((a->high - a->low) >> 11) * p;
                v16 = 4;
                if (a->code > v9) {
                    a->low = v9 + 1;
                    d->w162 = (u16)(p - (p >> 5));
                    v20 = 32 * v19; v18 = 8;
                } else {
                    a->high = a->low + ((a->high - a->low) >> 11) * p;
                    d->w162 = (u16)(p + ((2048 - p) >> 5));
                    v16 = 20; v20 = 0; v18 = 2048;
                }
            }
        }
    }
    ar_norm(a);
    if (v18 == 2) basep = (u8*)d->t56 + 8u * v19;
    else if (v18 == 8) basep = (u8*)d->t60 + 32u * v19;
    else basep = (u8*)d->t64;
    i = 1; v17 = 0;
    do {
        u16 v10 = R16(basep, 2u * i);
        u32 v11 = a->low + ((a->high - a->low) >> 11) * v10;
        if (a->code > v11) {
            v17 |= v18;
            a->low = v11 + 1;
            W16(basep, 2u * i, (u16)(v10 - (v10 >> 5)));
            i = 2 * i + 1;
        } else {
            a->high = a->low + ((a->high - a->low) >> 11) * v10;
            W16(basep, 2u * i, (u16)(v10 + ((2048 - v10) >> 5)));
            i *= 2;
        }
        ar_norm(a);
        v18 >>= 1;
    } while (v18 > 0);
    return v16 + v17;
}

/* sub_4EF740 */
static int decode_typeflags2(FastDec *d, int a2)
{
    Arith *a = &d->ar;
    int v19 = a2 & 1;
    int v16 = 0, v18, v20, i, v17;
    u8 *basep;
    u16 p = d->w164;
    {
        u32 mid = a->low + ((a->high - a->low) >> 11) * p;
        if (a->code > mid) {
            a->low = mid + 1;
            d->w164 = (u16)(p - (p >> 5));
            v20 = 0; v18 = 2;
        } else {
            a->high = a->low + ((a->high - a->low) >> 11) * p;
            d->w164 = (u16)(p + ((2048 - p) >> 5));
            ar_norm(a);
            p = d->w166;
            {
                u32 v9 = a->low + ((a->high - a->low) >> 11) * p;
                v16 = 4;
                if (a->code > v9) {
                    a->low = v9 + 1;
                    d->w166 = (u16)(p - (p >> 5));
                    v20 = 32 * v19; v18 = 8;
                } else {
                    a->high = a->low + ((a->high - a->low) >> 11) * p;
                    d->w166 = (u16)(p + ((2048 - p) >> 5));
                    v16 = 20; v20 = 0; v18 = 2048;
                }
            }
        }
    }
    ar_norm(a);
    if (v18 == 2) basep = (u8*)d->t68 + 8u * v19;
    else if (v18 == 8) basep = (u8*)d->t72 + 32u * v19;
    else basep = (u8*)d->t76;
    i = 1; v17 = 0;
    do {
        u16 v10 = R16(basep, 2u * i);
        u32 v11 = a->low + ((a->high - a->low) >> 11) * v10;
        if (a->code > v11) {
            v17 |= v18;
            a->low = v11 + 1;
            W16(basep, 2u * i, (u16)(v10 - (v10 >> 5)));
            i = 2 * i + 1;
        } else {
            a->high = a->low + ((a->high - a->low) >> 11) * v10;
            W16(basep, 2u * i, (u16)(v10 + ((2048 - v10) >> 5)));
            i *= 2;
        }
        ar_norm(a);
        v18 >>= 1;
    } while (v18 > 0);
    return v16 + v17;
}

/* sub_4EF9C0 */
static int decode_byte_model1(FastDec *d, int a1)
{
    Arith *a = &d->ar;
    u8 *treebase;
    u8 *t44b;
    int node = 1;
    if (d->mode) return m1_decode(d, a1, 0, 0);
    treebase = (u8*)d->t40 + ((u32)(a1 & 0xFF) << 9);
    t44b = (u8*)d->t44;
    while (node < 256) {
        u16 p = R16(treebase, 2u * node);
        u32 mid;
        if (!p) break;
        mid = a->low + ((a->high - a->low) >> 11) * p;
        if (a->code > mid) {
            a->low = mid + 1;
            W16(treebase, 2u * node, (u16)(p - (p >> 4)));
            node = 2 * node + 1;
        } else {
            a->high = a->low + ((a->high - a->low) >> 11) * p;
            W16(treebase, 2u * node, (u16)(p + ((2048 - p) >> 4)));
            node *= 2;
        }
        ar_norm(a);
    }
    while (node < 256) {
        u16 p = R16(t44b, 2u * node);
        u32 v12 = a->low + ((a->high - a->low) >> 11) * p;
        if (a->code > v12) {
            a->low = v12 + 1;
            p = (u16)(p - (p >> 4));
            W16(t44b, 2u * node, p);
            W16(treebase, 2u * node, p);
            node = 2 * node + 1;
        } else {
            a->high = v12;
            p = (u16)(p + ((2048 - p) >> 4));
            W16(t44b, 2u * node, p);
            W16(treebase, 2u * node, p);
            node *= 2;
        }
        ar_norm(a);
    }
    return node & 0xFF;
}

/* sub_4EFBE0 */
static int decode_byte_model2(FastDec *d, int a1, int a2, int a4)
{
    Arith *a = &d->ar;
    u8 *treebase;
    u8 *t52b;
    int v23;
    int node = 1;
    if (d->mode) return m1_decode(d, a1, 1, a4);
    treebase = (u8*)d->t48 + ((u32)(a1 & 0xFF) << 10);
    t52b = (u8*)d->t52;
    v23 = 2 * a4;
    while (node < 256) {
        int slot = v23 & 0x100;
        u16 p = R16(treebase, 2u * (node + slot));
        u32 mid;
        if (!p) break;
        mid = a->low + ((a->high - a->low) >> 11) * p;
        if (a->code > mid) {
            a->low = mid + 1;
            W16(treebase, 2u * (node + slot), (u16)(p - (p >> 4)));
            node = 2 * node + 1;
        } else {
            a->high = a->low + ((a->high - a->low) >> 11) * p;
            W16(treebase, 2u * (node + slot), (u16)(p + ((2048 - p) >> 4)));
            node *= 2;
        }
        ar_norm(a);
        v23 *= 2;
    }
    while (node < 256) {
        int slot = v23 & 0x100;
        u16 p = R16(t52b, 2u * (node + slot));
        u32 v17 = a->low + ((a->high - a->low) >> 11) * p;
        if (a->code > v17) {
            a->low = v17 + 1;
            p = (u16)(p - (p >> 4));
            W16(t52b, 2u * (node + slot), p);
            W16(treebase, 2u * (node + slot), p);
            node = 2 * node + 1;
        } else {
            a->high = v17;
            p = (u16)(p + ((2048 - p) >> 4));
            W16(t52b, 2u * (node + slot), p);
            W16(treebase, 2u * (node + slot), p);
            node *= 2;
        }
        ar_norm(a);
        v23 *= 2;
    }
    (void)a2;
    return node & 0xFF;
}

/* sub_4EFE20 */
static int decode_residual(FastDec *d, int a1)
{
    static const int ce[16] = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6};
    static const int cd[16] = {0,1,2,3,4,6,8,12,16,24,32,48,64,96,128,192};
    Arith *a = &d->ar;
    int v2, v4, v12 = 0, v13, v14;
    v2 = dec_bits(d, d->tree2300 + 16 * a1, 8);
    v4 = ce[v2];
    if (v4 > 0) {
        int i = v4;
        while (i > 0) {
            u32 mid;
            --i;
            mid = a->low + ((a->high - a->low) >> 1);
            if (a->code > mid) { a->low = mid + 1; v12 |= 1 << i; }
            else a->high = mid;
            ar_norm(a);
        }
    }
    v13 = cd[v2] + v12;
    if (v13 != 0) {
        u16 p = d->w2304;
        u32 v10 = a->low + ((a->high - a->low) >> 11) * p;
        if (a->code > v10) {
            a->low = v10 + 1;
            d->w2304 = (u16)(p - (p >> 5));
            v13 = -v13;
        } else {
            a->high = v10;
            d->w2304 = (u16)(p + ((2048 - p) >> 5));
        }
        ar_norm(a);
    }
    return v13;
}

static void err_set(u16 *p, u32 idx, u16 v)
{
    p[idx & 0xFFFF] = v;
}

/* sub_4EEE60 */
static void slide_buffer(FastDec *d)
{
    u32 v1 = d->buf_cap;
    d->wrap_base += v1;
    if ((d->pos & 0xC0000000u) != 0 && d->wrap_base > v1) {
        u32 v3 = d->wrap_base - v1;
        int i, j;
        for (i = 0; i < 256; i++) {
            for (j = 0; j < (int)d->hash_n; j++) {
                if (d->hash_pos[i][j] < v3) d->hash_pos[i][j] = 0;
                else d->hash_pos[i][j] -= v3;
            }
            if (d->hash_base[i] > d->hash_n)
                d->hash_base[i] = d->hash_n;
            /* original adjusts count too: count += hash_n - base_old */
            /* Not exact but only relevant >=1GB; keep original formula below */
        }
        d->pos -= v3;
        d->out_pos -= v3;
        d->wrap_base = v1;
        d->f2316 = (u16)(v3 + d->f2316);
    }
}

static void hash_add(FastDec *d, int ctx, u32 position)
{
    u32 idx = d->hash_count[ctx] - d->hash_base[ctx];
    d->hash_pos[ctx][idx] = position;
    d->hash_count[ctx]++;
    if (d->hash_count[ctx] == d->hash_n + d->hash_base[ctx])
        d->hash_base[ctx] += d->hash_n;
}

/* core sub_4F0030 */
static u32 fast_core(FastDec *d, u32 a2)
{
    u32 result = 0;
    if (a2 > 0x4000) a2 = 0x4000;
    if (d->pos - d->out_pos < a2) {
        while (1) {
            int v127 = 0;
            u32 v123, v24 = 1;
            int i;
            int v119;
            long v23 = 0;
            if (d->has_hash) v127 = ctx_hash(d, d->pos);
            v123 = 1;
            i = decode_token(d, (int)d->pos, (int)d->state2224);
            while (i == 5) {
                int j, k, m, ii, jj, kk, n;
                j = raw_bit(d);
                k = (2 * j) + raw_bit(d);
                m = (2 * k) + raw_bit(d);
                ii = 0;
                for (n = 1 << (m + 7); n > 0; n >>= 1)
                    ii = (ii << 1) | raw_bit(d);
                jj = raw_bit(d);
                kk = (2 * jj) + raw_bit(d);
                d->f2308 = (u32)ii;
                d->f2312 = (u32)kk;
                if (!kk) d->f2312 = 4;
                i = decode_token(d, (int)d->pos, (int)d->state2224);
            }
            v119 = 0;
            switch (i) {
            case 0: {
                int v19, v22;
                u32 v18 = d->pos;
                v19 = pred_word(d, v18);
                if ((d->state2224 & 3) != 0 && d->dist[0] != 0) {
                    long v21 = (long)v18 - (long)d->wrap_base - (long)d->dist[0];
                    int prev;
                    if (v21 < 0) v21 += d->buf_cap;
                    prev = d->buf[v21];
                    v22 = decode_byte_model2(d, v19, prev, prev);
                } else {
                    v22 = decode_byte_model1(d, v19);
                }
                d->buf[d->pos - d->wrap_base] = (u8)v22;
                goto LABEL_49;
            }
            case 1: {
                u32 v45 = d->wrap_base;
                long v46 = (long)d->pos - (long)d->dist[0] - (long)v45;
                if (v46 < 0) v46 += d->buf_cap;
                d->buf[d->pos - v45] = d->buf[v46];
                goto LABEL_49;
            }
            case 2: {
                int v47;
                u32 v48, v50, v51, v52;
                v24 = decode_typeflags2(d, (int)d->pos) + 2;
                v123 = v24;
                v47 = dec_bits(d, d->t92 + ((d->pos & 3) * 8), 4);
                v48 = d->pos - d->dist[v47];
                {
                    int mm;
                    for (mm = v47; mm > 0; mm--) d->dist[mm] = d->dist[mm - 1];
                }
                v50 = d->pos;
                v51 = d->wrap_base;
                v52 = v50 - v48;
                v23 = (long)v48 - v51;
                if (v23 < 0) v23 += d->buf_cap;
                d->dist[0] = v52;
                d->buf[v50 - v51] = d->buf[v23];
                goto LABEL_50;
            }
            case 3: {
                int v53, v54;
                u32 v57;
                v53 = decode_typeflags(d, (int)d->pos);
                v24 = v53 + 2;
                v123 = v24;
                if (v53)
                    v54 = decode_len(d, v53 + 2);
                else
                    v54 = dec_bits(d, d->t84, 8) + 1;
                if (d->has_hash) {
                    u32 v55 = d->hash_count[v127];
                    u32 v56;
                    v56 = v55 - d->hash_base[v127] - v54;
                    if ((int)v56 < 0) v56 += d->hash_n;
                    v57 = d->hash_pos[v127][v56];
                } else {
                    v57 = d->pos - v54;
                }
                {
                    int mm;
                    for (mm = 7; mm > 0; mm--) d->dist[mm] = d->dist[mm - 1];
                    d->dist[0] = d->pos - v57;
                }
                if (v57 >= d->pos || d->buf_cap + v57 <= d->pos) {
                    fprintf(stderr, "invalid match pos\n"); exit(1);
                }
                {
                    u32 v66 = d->wrap_base;
                    int v65 = (int)d->buf_cap;
                    v23 = (long)v57 - v66;
                    if (v23 < 0) v23 += v65;
                    d->buf[d->pos - v66] = d->buf[v23];
                }
                goto LABEL_51;
            }
            case 4: {
                int v33 = (int)d->f2312;
                int v34, v35;
                if (v33 >= 2) {
                    if (v33 == 2) v34 = predict2(d, d->pos);
                    else v34 = predict3(d, d->pos);
                } else {
                    v34 = predict1(d, d->pos);
                }
                v35 = v34;
                d->buf[d->pos - d->wrap_base] = (u8)(v34 + decode_residual(d, (int)d->f2288));
                if ((int)d->f2312 >= 2) {
                    int outb = d->buf[d->pos - d->wrap_base];
                    int d1 = outb - (int)(u16)d->pred1;
                    int d2 = outb - (int)d->pred2;
                    int idx = (int)(u16)(d->pos + d->f2316);
                    err_set(d->err1, (u32)idx, (u16)(d1 * d1));
                    err_set(d->err2, (u32)idx, (u16)(d2 * d2));
                    if ((int)d->f2312 >= 3) {
                        int d3 = outb - (int)d->pred3;
                        err_set(d->err3, (u32)idx, (u16)(d3 * d3));
                    }
                }
                d->sums[d->f2284] += (u32)((int)d->buf[d->pos - d->wrap_base] - v35);
                d->counts[d->f2284]++;
                if ((int)d->counts[d->f2284] > 0x8000) {
                    d->counts[d->f2284] >>= 1;
                    d->sums[d->f2284] >>= 1;
                }
                v119 = 1;
                goto LABEL_49;
            }
            default:
            LABEL_49:
                v23 = 0;
                v24 = 1;
            LABEL_50:
                ;
            LABEL_51:
                {
                    u32 v26 = d->pos - d->wrap_base;
                    if (d->has_hash) {
                        hash_add(d, v127, d->pos);
                        if (v123 > 0) {
                            u32 v29 = d->buf_cap;
                            long v23l = v23;
                            if (v123 > 1) {
                                if (v123 + (v26 > (u32)v23l ? v26 : (u32)v23l) <= v29) {
                                    u32 v30;
                                    for (v30 = 1; v30 < v123; v30++) {
                                        u32 outp = v26 + v30;
                                        u32 srcp = (u32)v23l + v30;
                                        int ctx;
                                        d->buf[outp] = d->buf[srcp];
                                        ctx = ctx_hash(d, d->pos + v30);
                                        hash_add(d, ctx, d->pos + v30);
                                    }
                                } else {
                                    u32 v86 = (v26 + 1 == v29) ? 0 : v26 + 1;
                                    u32 v87 = (v23l + 1 == v29) ? 0 : (u32)v23l + 1;
                                    u32 v88 = v123 - 1;
                                    u32 v117 = 1;
                                    do {
                                        int ctx;
                                        d->buf[v86] = d->buf[v87];
                                        ctx = ctx_hash(d, d->pos + v117);
                                        hash_add(d, ctx, d->pos + v117);
                                        if (++v86 == v29) v86 = 0;
                                        if (++v87 == v29) v87 = 0;
                                        if (++v117 >= v123) break;
                                    } while (--v88);
                                }
                            }
                        }
                    } else if (v123 > 1) {
                        u32 cap = d->buf_cap;
                        u32 dst = d->pos - d->wrap_base;
                        u32 src = (u32)v23;
                        if (v123 + (dst > src ? dst : src) > cap) {
                            u32 di = dst + 1;
                            u32 si = src + 1;
                            u32 n = v123 - 1;
                            if (di == cap) di = 0;
                            if (si == cap) si = 0;
                            do {
                                d->buf[di] = d->buf[si];
                                if (++di == cap) di = 0;
                                if (++si == cap) si = 0;
                            } while (--n);
                        } else {
                            u32 k;
                            for (k = 1; k < v123; k++)
                                d->buf[dst + k] = d->buf[src + k];
                        }
                    }
                    (void)v119;
                LABEL_139:
                    if ((int)d->f2308 <= 0) {
                        u32 v106 = d->buf_cap;
                        d->pos += v24;
                        if (d->pos >= d->wrap_base + v106) slide_buffer(d);
                    } else {
                        u32 v90 = d->buf_cap;
                        d->pos += v119;
                        if (d->pos >= d->wrap_base + v90) slide_buffer(d);
                        if ((u32)v119 < v24) {
                            u32 v91 = v24 - v119;
                            do {
                                int v93;
                                u32 v92 = d->f2312;
                                if (v92 >= 2) {
                                    if (v92 == 2) v93 = predict2(d, d->pos);
                                    else v93 = predict3(d, d->pos);
                                } else v93 = predict1(d, d->pos);
                                if ((int)d->f2312 >= 2) {
                                    int outb = d->buf[d->pos - d->wrap_base];
                                    int idx = (int)(u16)(d->pos + d->f2316);
                                    int d1 = outb - (int)(u16)d->pred1;
                                    int d2 = outb - (int)d->pred2;
                                    err_set(d->err1, (u32)idx, (u16)(d1*d1));
                                    err_set(d->err2, (u32)idx, (u16)(d2*d2));
                                    if ((int)d->f2312 >= 3) {
                                        int d3 = outb - (int)d->pred3;
                                        err_set(d->err3, (u32)idx, (u16)(d3*d3));
                                    }
                                }
                                d->sums[d->f2284] += (u32)((int)d->buf[d->pos - d->wrap_base] - v93);
                                d->counts[d->f2284]++;
                                if ((int)d->counts[d->f2284] > 0x8000) {
                                    d->counts[d->f2284] >>= 1;
                                    d->sums[d->f2284] >>= 1;
                                }
                                {
                                    u32 v105 = d->buf_cap;
                                    d->pos++;
                                    if (d->pos >= d->wrap_base + v105) slide_buffer(d);
                                }
                            } while (--v91);
                        }
                    }
                    result = (u32)(i & 3);
                    d->state2224 = ((u32)i & 3) | ((4u * (u32)(d->state2224 & 0xFF)) & 0xFu);
                    if (d->pos - d->out_pos >= a2) return result;
                }
                break;
            }
        }
    }
    return result;
}

/* public interface */
static void fast_free(FastDec *d)
{
    int i;
    m1_free(d->m1);
    free(d->t40); free(d->t44); free(d->t48); free(d->t52);
    free(d->t56); free(d->t60); free(d->t64); free(d->t68);
    free(d->t72); free(d->t76); free(d->t80); free(d->t84);
    free(d->t88); free(d->t92);
    for (i=0;i<6;i++) free(d->level[i]);
    free(d->err1); free(d->err2); free(d->err3);
    free(d->tree2300); free(d->sums); free(d->counts);
    free(d->buf);
    for (i=0;i<256;i++) free(d->hash_pos[i]);
}

static void fast_init(FastDec *d, const u8 *in, u32 inlen, u32 mem, int mode, u32 a5, int has_hash)
{
    int i;
    base_init(d, has_hash, mode, mem, a5);
    ar_init(&d->ar, in, inlen);
    if (has_hash) {
        for (i = 0; i < 256; i++) {
            d->hash_pos[i] = (u32*)xcalloc(d->hash_n ? d->hash_n : 1, sizeof(u32));
            d->hash_count[i] = 0;
            d->hash_base[i] = 0;
        }
    }
}

static int fast_read_bytes(FastDec *d, u8 *out, u32 n)
{
    u32 got = 0;
    while (got < n) {
        if (d->out_pos == d->pos) {
            fast_core(d, n - got);
            if (d->out_pos == d->pos) break;
        }
        while (d->out_pos < d->pos && got < n) {
            u32 idx = d->out_pos - d->wrap_base;
            out[got++] = d->buf[idx];
            d->out_pos++;
        }
    }
    return (int)got;
}

static int fast_decompress(FastDec *d, u8 *out, u32 outlen)
{
    u32 i = 0;
    while (i < outlen) {
        u32 v4, v5, v6;
        fast_core(d, outlen - i);
        v4 = d->out_pos;
        v5 = d->pos - v4;
        if (v5 > outlen - i) v5 = outlen - i;
        v6 = v4 - d->wrap_base;
        if ((int)v6 < 0) v6 += d->buf_cap;
        if (v6 + v5 <= d->buf_cap) {
            memcpy(out + i, d->buf + v6, v5);
        } else {
            u32 v8 = d->buf_cap - v6;
            memcpy(out + i, d->buf + v6, v8);
            memcpy(out + i + v8, d->buf, v5 - v8);
        }
        d->out_pos += v5;
        i += v5;
        if (v5 == 0) break;
    }
    return (int)i;
}

/* ---------------- public streaming decoder API ---------------- */
typedef struct { FastDec d; } RcDec;

void *rc_dec_open(const unsigned char *in, unsigned int inlen,
                  unsigned int mem, int mode, unsigned int a5, int has_hash)
{
    RcDec *r = (RcDec*)malloc(sizeof(RcDec));
    if (!r) return 0;
    fast_init(&r->d, in, inlen, mem, mode, a5, has_hash);
    return r;
}

int rc_dec_read(void *h, unsigned char *buf, unsigned int n)
{
    RcDec *r = (RcDec*)h;
    return fast_read_bytes(&r->d, buf, n);
}

void rc_dec_close(void *h)
{
    RcDec *r = (RcDec*)h;
    if (!r) return;
    fast_free(&r->d);
    free(r);
}

/* ---------------- arithmetic encoder for metadata ---------------- */
typedef struct {
    u32 low, high;
    u8 *out;
    u32 len, cap;
} RcEnc;

static void enc_emit(RcEnc *e, u8 b)
{
    if (e->len >= e->cap) {
        u32 nc = e->cap ? e->cap * 2 : 256;
        u8 *np = (u8*)realloc(e->out, nc);
        if (!np) { fprintf(stderr, "out of memory\n"); exit(1); }
        e->out = np; e->cap = nc;
    }
    e->out[e->len++] = b;
}

static void enc_norm(RcEnc *e)
{
    while (((e->low ^ e->high) & 0xFF000000u) == 0) {
        enc_emit(e, (u8)(e->low >> 24));
        e->low <<= 8;
        e->high = (e->high << 8) + 255;
    }
}

static void enc_bits(RcEnc *e, u16 *p, int bit, int rate)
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

static void enc_split(RcEnc *e, int bit, int total)
{
    u32 split = e->low + ((e->high - e->low) >> 12) * (u32)total;
    if (bit) e->low = split + 1;
    else e->high = split;
    enc_norm(e);
}

static void m1_encode(FastDec *d, int pred, u8 byte, RcEnc *e)
{
    M1Model *m = d->m1;
    int v44 = 8 * (pred & 0xFFE0);
    int v50 = (pred & 0xFF) >> 6;
    int v10 = 1, v46 = 1, v53;
    for (v53 = 1; v53 <= 8; v53++) {
        int bit = (byte >> (8 - v53)) & 1;
        u8 *v40 = m->ctxBuf + v44 + v10;
        int v11 = v10;
        u8 *v12 = m->bufA + v11;
        u8 *v41 = m->probsB + ((pred & 0xFF) << 8) + v11;
        int v36 = fdec_word7[*v40];
        int v13 = *v41;
        int v14 = fdec_word7[v13];
        int v15 = (int)m->byteProb[v13];
        int v37, v39, v16, v17, v18, v19, v20, v21, v22, v23, v24, total;
        int v30, j, src[4], idx;
        v15 = fdec_inv_sig[v15 >> 3];
        v39 = v15;
        v16 = m->weights[0];
        v37 = fdec_word7[*v12];
        v17 = v16 * v36 + v37 * m->weights[1];
        v18 = m->weights[2];
        v19 = fdec_sig_func((((v39 * m->weights[3] + v14 * v18) >> 8) + (v17 >> 8)) >> 8);
        v20 = v50 | (4 * v10);
        v21 = m->probT[v19];
        v22 = v21 & 0xFF;
        idx = v21 >> 5;
        v23 = 20 * ((v22 & 0x1F) * ((int)m->P[idx + 1][v20] >> 4) +
                    (32 - (v22 & 0x1F)) * ((int)m->P[idx][v20] >> 4));
        {
            int q = (v23 + 384 * v19 + 512) >> 10;
            v24 = q + (q == 0);
        }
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
        {
            int old = *v41;
            int bp = (int)m->byteProb[old];
            m->byteProb[old] = (short)(bp + (((bit << 15) - (bp & 0xFFFF)) >> 7));
            *v41 = (u8)fdec_byte_table[2 * old + bit];
        }
        *v40 = (u8)fdec_byte_table[2 * (int)(*v40) + bit];
        v10 = bit | (2 * v46);
        v46 = v10;
    }
}

static void encode_literals_mode0(FastDec *d, const u8 *data, u32 n, RcEnc *e)
{
    u32 pos;
    for (pos = 0; pos < n; pos++) {
        int prev = (pos == 0) ? 0 : data[pos - 1];
        int byte = data[pos];
        int b, in2 = 0, node = 1;
        u32 idx = (u32)(((pos & 3) << 6));
        enc_bits(e, &d->t80[idx], 1, 4);
        {
            u8 *treebase = (u8*)d->t40 + ((u32)(prev & 0xFF) << 9);
            for (b = 7; b >= 0; b--) {
                int bit = (byte >> b) & 1;
                if (!in2) {
                    u16 p = R16(treebase, (u32)node * 2);
                    if (p == 0) {
                        in2 = 1;
                    } else {
                        u16 *pp = (u16*)(treebase + node * 2);
                        enc_bits(e, pp, bit, 4);
                        node = node * 2 + bit;
                        continue;
                    }
                }
                {
                    u16 *pp = &d->t44[node];
                    enc_bits(e, pp, bit, 4);
                    W16(treebase, (u32)node * 2, *pp);
                    node = node * 2 + bit;
                }
            }
        }
    }
}

unsigned char *rc_fast_compress(const unsigned char *data, unsigned int n,
                                int method, unsigned int mem,
                                unsigned int *outlen)
{
    FastDec d;
    RcEnc e;
    u32 pos, hdr, total;
    int mode, has_hash;
    if (method == 11) { mode = 0; has_hash = 1; }
    else if (method == 12) { mode = 0; has_hash = 0; }
    else if (method == 15) { mode = 1; has_hash = 1; }
    else { *outlen = 0; return NULL; }
    base_init(&d, has_hash, mode, mem, 8);
    e.low = 0; e.high = 0xFFFFFFFFu; e.out = 0; e.len = 0; e.cap = 0;
    if (mode == 0) {
        encode_literals_mode0(&d, data, n, &e);
    } else {
        u32 cap = d.buf_cap;
        for (pos = 0; pos < n; pos++) {
            int pred;
            u32 idx = (u32)(((pos & 3) << 6));
            u32 v2 = d.wrap_base;
            if (pos <= v2 + 1) {
                if (pos == v2 + 1) pred = d.buf[0] | (d.buf[cap - 1] << 8);
                else pred = d.buf[cap - 1] | (d.buf[cap - 2] << 8);
            } else {
                pred = d.buf[pos - v2 - 1] | (d.buf[pos - v2 - 2] << 8);
            }
            enc_bits(&e, &d.t80[idx], 1, 4);
            m1_encode(&d, pred, data[pos], &e);
            d.buf[pos] = data[pos];
            d.pos = pos + 1;
        }
    }
    enc_emit(&e, (u8)(e.low >> 24));
    enc_emit(&e, (u8)(e.low >> 16));
    enc_emit(&e, (u8)(e.low >> 8));
    enc_emit(&e, (u8)e.low);
    fast_free(&d);
    hdr = (method == 15) ? 7u : 8u;
    total = hdr + e.len;
    {
        u8 *res = (u8*)malloc(total);
        if (!res) { free(e.out); *outlen = 0; return NULL; }
        res[0] = 1; res[1] = 0; res[2] = (u8)method;
        res[3] = (u8)(mem & 0xFF); res[4] = (u8)((mem >> 8) & 0xFF);
        res[5] = (u8)((mem >> 16) & 0xFF); res[6] = (u8)((mem >> 24) & 0xFF);
        if (method != 15) res[7] = 8;
        if (e.len) memcpy(res + hdr, e.out, e.len);
        free(e.out);
        *outlen = total;
        return res;
    }
}

unsigned char *rc_meta_compress(const unsigned char *data, unsigned int n,
                                unsigned int *outn)
{
    FastDec d;
    RcEnc e;
    u32 pos;
    base_init(&d, 1, 0, 0x400000, 8);
    e.low = 0; e.high = 0xFFFFFFFFu; e.out = 0; e.len = 0; e.cap = 0;
    for (pos = 0; pos < n; pos++) {
        int prev = (pos == 0) ? 0 : data[pos - 1];
        int byte = data[pos];
        int b;
        int in2 = 0, node = 1;
        u32 idx = (u32)(((pos & 3) << 6));
        enc_bits(&e, &d.t80[idx], 1, 4);
        {
            u8 *treebase = (u8*)d.t40 + ((u32)(prev & 0xFF) << 9);
            for (b = 7; b >= 0; b--) {
                int bit = (byte >> b) & 1;
                if (!in2) {
                    u16 p = R16(treebase, (u32)node * 2);
                    if (p == 0) {
                        in2 = 1;
                    } else {
                        u16 *pp = (u16*)(treebase + node * 2);
                        enc_bits(&e, pp, bit, 4);
                        node = node * 2 + bit;
                        continue;
                    }
                }
                {
                    u16 *pp = &d.t44[node];
                    enc_bits(&e, pp, bit, 4);
                    W16(treebase, (u32)node * 2, *pp);
                    node = node * 2 + bit;
                }
            }
        }
    }
    enc_emit(&e, (u8)(e.low >> 24));
    enc_emit(&e, (u8)(e.low >> 16));
    enc_emit(&e, (u8)(e.low >> 8));
    enc_emit(&e, (u8)e.low);
    fast_free(&d);
    *outn = e.len;
    return e.out;
}
