/* PWCM (WinRK method 5) decompressor - native C89 port */
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "pwcmdec_tables.h"
#if defined(_MSC_VER)
#define PWCM_INLINE static __forceinline
#elif defined(__GNUC__)
#define PWCM_INLINE static __inline__ __attribute__((always_inline))
#else
#define PWCM_INLINE static
#endif
#if defined(__SSE2__) || (defined(_MSC_VER) && defined(_M_IX86))
#include <emmintrin.h>
#define PWCM_SSE2 1
#endif

#if defined(_MSC_VER)
#pragma warning(disable: 4018)
#endif

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef signed int i32;
#define BYTE1(x) (((x) >> 8) & 0xFF)
#define BYTE2(x) (((x) >> 16) & 0xFF)

/* ------------------------------------------------------------------ */
/* Global runtime-initialized tables                                  */
/* ------------------------------------------------------------------ */
static short g_inv_sig[4096];
static short g_state_probs[256];
static u8    g_state_trans[512];
static int   g_state_dword[256];
static short g_word5[256];
static short g_word7[256];
static short g_word5_inv[256];
static int   g_word9[256];
static u8    g_byte_edb0[65536];
static int   g_tables_ready = 0;
static u8    g_trans2[512];
static u8    g_mask_next[4096];

static int pwcm_squash(int a1)
{
    int idx, frac;
    if (a1 > 2047) return 4095;
    if (a1 < -2047) return 0;
    idx = (a1 >> 7) + 16;
    frac = a1 & 127;
    return (pwcm_squash_t[idx] * (128 - frac) +
            pwcm_squash_t[idx + 1] * frac + 64) >> 7;
}

static void pwcm_init_state_table(short *probs, u8 *trans, int *dwordtab)
{
    int v1;
    for (v1 = 0; v1 < 256; v1++) {
        int v3 = 1;
        int v12 = 1;
        int v5, v6;
        if (v1 >> 1) {
            int v4 = v1 >> 1;
            if (v1 & 1) v3 = 1025; else v12 = 1025;
            v5 = 128;
            v6 = v4;
        } else {
            v5 = 1024;
            v6 = v1;
        }
        while ((v6 >> 1) > 0) {
            if (v6 & 1) v3 += v5; else v12 += v5;
            v5 = (v5 + 1) >> 1;
            v6 = v6 >> 1;
        }
        if ((v1 & 0x80) == 0) {
            trans[2 * v1] = (u8)(2 * v1);
            trans[2 * v1 + 1] = (u8)((2 * v1) | 1);
        } else {
            trans[2 * v1] = (u8)(2 * (v1 | 0xC0));
            trans[2 * v1 + 1] = (u8)((2 * v1) | 0x81);
        }
        dwordtab[v1] = v1 + ((v3 + v12) << 6);
        probs[v1] = (short)(((v3 + 1) << 12) / (v3 + v12 + 2));
    }
    trans[0] = 2;
    trans[1] = 3;
}

static void pwcm_init_tables(void)
{
    int i, edi, esi, eax, ecx;
    if (g_tables_ready) return;

    /* 41222B: inverse squash table */
    edi = 0;
    esi = -2047;
    while (esi <= 2047) {
        eax = pwcm_squash(esi);
        if (edi <= eax) {
            for (ecx = edi; ecx <= eax; ecx++)
                g_inv_sig[ecx] = (short)esi;
        }
        edi = eax + 1;
        esi++;
    }
    g_inv_sig[4095] = 2047;

    /* 412576: word5 / word7 / word9 */
    for (i = 0; i < 256; i++) {
        int a = pwcm_src_pairs[i * 2];
        int b = pwcm_src_pairs[i * 2 + 1];
        int ecx2 = (a + b) * 8;
        int q = ((b * 8 + 1) << 12) / (ecx2 + 2);
        g_word5[i] = (short)q;
        g_word7[i] = g_inv_sig[q];
        g_word5_inv[i] = g_inv_sig[q];
        g_word9[i] = (ecx2 << 8) + i;
    }

    /* 4125FB: state model tables at 44EDB0 */
    pwcm_init_state_table(g_state_probs, g_state_trans, g_state_dword);
    for (i = 0; i < 512; i++)
        g_trans2[i] = pwcm_byte970[2 * pwcm_byte970[i] + (i & 1)];
    for (i = 0; i < 4096; i++) {
        int tgt = (i >> 8) & 0xF;
        int old = i & 0xFF;
        int nv;
        if ((tgt ^ old) & 0xF) nv = tgt;
        else if (old < 0xF0) nv = old + 16;
        else nv = old;
        g_mask_next[i] = (u8)nv;
    }

    /* 417898: hash-noise table byte_43EDB0 */
    ecx = 2;
    esi = 3;
    edi = 0xD80000;
    while (esi < 0x1FFFF) {
        int q = (int)((u32)0x2E2A8ECA / (u32)esi);
        edi += q;
        g_byte_edb0[ecx] = (u8)((u32)edi >> 24);
        ecx++;
        esi += 2;
    }
    g_tables_ready = 1;
}


/* ------------------------------------------------------------------ */
/* Object layouts (emulated; pointer fields use native pointers)      */
/* ------------------------------------------------------------------ */
typedef struct HashTable HashTable;
typedef struct ContextMap ContextMap;
typedef struct Coder2 Coder2;
typedef struct MemModel MemModel;
typedef struct Predictor Predictor;

typedef struct {
    int f0;             /* +0  */
    int f4;             /* +4  */
    const u8 *trans;    /* current state transition table */
    u8 *rec;            /* +12 record pointer */
    short probs[256];   /* +16 */
    u8 cmflag;          /* ContextMap safety-flag */
} CtxBase;

struct HashTable {
    u8 flag;            /* +0 low byte of requested size */
    int n;              /* +8 number of buckets */
    int mask;           /* +12 */
    int stride;         /* 20 if flag else 80 */
    u8 *buf;            /* +16 */
    void *model;        /* +4 model raw pointer */
};

struct ContextMap {
    CtxBase b;
    int off;            /* +532 */
    int key1;           /* +536 */
    int key2;           /* +540 */
    HashTable *ht;      /* +544 */
};

struct Coder2 {
    CtxBase b;
    int table[256];     /* +1040 */
    int off;            /* +2064 */
    int key1;           /* +2068 */
    int key2;           /* +2072 */
    HashTable *ht;      /* +2076 */
};

struct MemModel {
    u8 *data;           /* +4 history buffer */
    int size;           /* +8 history size */
    u8 f12;             /* +12 */
    u8 f13;             /* +13 entry count */
    u8 f14;             /* +14 */
    u8 f15;             /* +15 */
    u8 *entries;        /* +16 6-byte entries */
};

struct Predictor {
    int idx[4];         /* +4,+8,+12,+16 */
    int nout;           /* +20 */
    int stride;         /* +24 */
    int nctx;           /* +28 */
    int count;          /* +32 */
    short *inputs;      /* +36 */
    short *weights;     /* +40 */
    int out[4];         /* +44..+56 */
    Predictor *child;   /* +60 */
};

#define PWCM_MODEL_SIZE 54372
#define PWCM_MPTRS      (PWCM_MODEL_SIZE / 4)

typedef struct Pwcm {
    u8 raw[PWCM_MODEL_SIZE];
    void *mpool[PWCM_MPTRS];
    void **allocs;
    u32 nalloc;
    u32 capalloc;
    int oom;
    const u8 *in;
    u32 inlen;
    u32 inpos;
    u32 rc_low, rc_high, rc_code;
    int rc_eof;
} Pwcm;

#define M8(p, off)   (*(u8 *)((p)->raw + (off)))
#define M16(p, off)  (*(short *)((p)->raw + (off)))
#define MU16(p, off) (*(u16 *)((p)->raw + (off)))
#define M32(p, off)  (*(int *)((p)->raw + (off)))
#define MU32(p, off) (*(u32 *)((p)->raw + (off)))
#define MPTR(p, off) ((p)->mpool[(off) >> 2])
#define MSPTR(p, off, v) ((p)->mpool[(off) >> 2] = (void *)(v))

static void *pw_alloc0(Pwcm *p, u32 n)
{
    void *q;
    if (n == 0) n = 1;
    q = calloc(n, 1);
    if (!q) { p->oom = 1; return NULL; }
    if (p->nalloc >= p->capalloc) {
        u32 nc = p->capalloc ? p->capalloc * 2 : 64;
        void **na = (void **)realloc(p->allocs, nc * sizeof(void *));
        if (!na) { free(q); p->oom = 1; return NULL; }
        p->allocs = na;
        p->capalloc = nc;
    }
    p->allocs[p->nalloc++] = q;
    return q;
}

static void pw_free_all(Pwcm *p)
{
    u32 i;
    for (i = 0; i < p->nalloc; i++) free(p->allocs[i]);
    free(p->allocs);
    p->allocs = NULL;
    p->nalloc = 0;
    p->capalloc = 0;
}

/* ------------------------------------------------------------------ */
/* Small helpers                                                      */
/* ------------------------------------------------------------------ */
PWCM_INLINE int g40A8F8(int a1, const void *mp, int a3, int a4)
{
    const u8 *m = (const u8 *)mp;
    a3 &= 0xFF; a4 &= 0xFF;
    return *(const int *)(m + 4 * (a3 + ((a1 & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a4 + (((a1 + 1) & 0x1F) << 8)) + 4);
}
PWCM_INLINE int g40A922(int a1, const void *mp, int a3, int a4, int a5)
{
    const u8 *m = (const u8 *)mp;
    a3 &= 0xFF; a4 &= 0xFF; a5 &= 0xFF;
    return *(const int *)(m + 4 * (a3 + ((a1 & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a5 + (((a1 + 2) & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a4 + (((a1 + 1) & 0x1F) << 8)) + 4);
}
PWCM_INLINE int g40A962(int a1, const void *mp, int a3, int a4, int a5, int a6)
{
    const u8 *m = (const u8 *)mp;
    a3 &= 0xFF; a4 &= 0xFF; a5 &= 0xFF; a6 &= 0xFF;
    return *(const int *)(m + 4 * (a3 + ((a1 & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a6 + (((a1 + 3) & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a5 + (((a1 + 2) & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a4 + (((a1 + 1) & 0x1F) << 8)) + 4);
}
PWCM_INLINE int g40A9B7(int a1, const void *mp, int a3, int a4, int a5, int a6, int a7)
{
    const u8 *m = (const u8 *)mp;
    a3 &= 0xFF; a4 &= 0xFF; a5 &= 0xFF; a6 &= 0xFF; a7 &= 0xFF;
    return *(const int *)(m + 4 * (a3 + ((a1 & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a7 + (((a1 + 4) & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a6 + (((a1 + 3) & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a5 + (((a1 + 2) & 0x1F) << 8)) + 4) +
           *(const int *)(m + 4 * (a4 + (((a1 + 1) & 0x1F) << 8)) + 4);
}

static int abs32(int x) { return x < 0 ? -x : x; }

PWCM_INLINE void g412104(u8 *p, int a2)
{
    *p = (u8)(*p + (u8)a2);
    p[1]++;
    if (p[1] == 0xFF) {
        *p >>= 1;
        p[1] = 127;
    }
}

PWCM_INLINE int g4121AD(const u8 *p)
{
    int i, r = 0;
    for (i = 0; i < 15; i++)
        r += g_word9[p[i + 1]];
    return r;
}
PWCM_INLINE int g4121CA(const u8 *p)
{
    int i, r = 0;
    for (i = 0; i < 15; i++)
        r += g_state_dword[p[i + 1]];
    return r;
}

PWCM_INLINE int g4121E7(int a1)
{
    if (a1 > 2047) return 4095;
    if (a1 < -2047) return 0;
    return (pwcm_squash_t[(a1 >> 7) + 16] * (128 - (a1 & 127)) +
            pwcm_squash_t[(a1 >> 7) + 17] * (a1 & 127) + 64) >> 7;
}

PWCM_INLINE int g41237C(const short *a, const short *b, int n)
{
    int v3 = 0, v6 = 0;
#if defined(PWCM_SSE2)
    __m128i acc = _mm_setzero_si128();
    for (v3 = 0; v3 + 8 <= n; v3 += 8) {
        __m128i va = _mm_loadu_si128((const __m128i *)(const void *)(a + v3));
        __m128i vb = _mm_loadu_si128((const __m128i *)(const void *)(b + v3));
        __m128i p = _mm_madd_epi16(va, vb);
        acc = _mm_add_epi32(acc, _mm_srai_epi32(p, 8));
    }
    {
        int tmp[4];
        _mm_storeu_si128((__m128i *)(void *)tmp, acc);
        v6 = tmp[0] + tmp[1] + tmp[2] + tmp[3];
    }
#endif
    for (; v3 < n; v3 += 2) {
        v6 += ((int)a[v3 + 1] * (int)b[v3 + 1] +
               (int)a[v3] * (int)b[v3]) >> 8;
    }
    return v6;
}

PWCM_INLINE void pred_append(Predictor *pr, int val)
{
    pr->inputs[pr->count++] = (short)val;
}

PWCM_INLINE void pred_append2(Predictor *pr, int v0, int v1)
{
    short *p = pr->inputs + pr->count;
    p[0] = (short)v0;
    p[1] = (short)v1;
    pr->count += 2;
}

PWCM_INLINE void pred_append3(Predictor *pr, int v0, int v1, int v2)
{
    short *p = pr->inputs + pr->count;
    p[0] = (short)v0;
    p[1] = (short)v1;
    p[2] = (short)v2;
    pr->count += 3;
}

PWCM_INLINE void g41237C4(const short *a,
                          const short *w0, const short *w1,
                          const short *w2, const short *w3,
                          int n, int *out)
{
    int v3 = 0;
    int s0 = 0, s1 = 0, s2 = 0, s3 = 0;
#if defined(PWCM_SSE2)
    __m128i a0 = _mm_setzero_si128();
    __m128i a1 = _mm_setzero_si128();
    __m128i a2 = _mm_setzero_si128();
    __m128i a3 = _mm_setzero_si128();
    for (; v3 + 8 <= n; v3 += 8) {
        __m128i va = _mm_loadu_si128((const __m128i *)(const void *)(a + v3));
        __m128i p0 = _mm_madd_epi16(va, _mm_loadu_si128((const __m128i *)(const void *)(w0 + v3)));
        __m128i p1 = _mm_madd_epi16(va, _mm_loadu_si128((const __m128i *)(const void *)(w1 + v3)));
        __m128i p2 = _mm_madd_epi16(va, _mm_loadu_si128((const __m128i *)(const void *)(w2 + v3)));
        __m128i p3 = _mm_madd_epi16(va, _mm_loadu_si128((const __m128i *)(const void *)(w3 + v3)));
        a0 = _mm_add_epi32(a0, _mm_srai_epi32(p0, 8));
        a1 = _mm_add_epi32(a1, _mm_srai_epi32(p1, 8));
        a2 = _mm_add_epi32(a2, _mm_srai_epi32(p2, 8));
        a3 = _mm_add_epi32(a3, _mm_srai_epi32(p3, 8));
    }
    {
        int tmp[4];
        _mm_storeu_si128((__m128i *)(void *)tmp, a0); s0 = tmp[0] + tmp[1] + tmp[2] + tmp[3];
        _mm_storeu_si128((__m128i *)(void *)tmp, a1); s1 = tmp[0] + tmp[1] + tmp[2] + tmp[3];
        _mm_storeu_si128((__m128i *)(void *)tmp, a2); s2 = tmp[0] + tmp[1] + tmp[2] + tmp[3];
        _mm_storeu_si128((__m128i *)(void *)tmp, a3); s3 = tmp[0] + tmp[1] + tmp[2] + tmp[3];
    }
#endif
    for (; v3 < n; v3 += 2) {
        int a0v = a[v3], a1v = a[v3 + 1];
        s0 += ((int)w0[v3 + 1] * a1v + (int)w0[v3] * a0v) >> 8;
        s1 += ((int)w1[v3 + 1] * a1v + (int)w1[v3] * a0v) >> 8;
        s2 += ((int)w2[v3 + 1] * a1v + (int)w2[v3] * a0v) >> 8;
        s3 += ((int)w3[v3 + 1] * a1v + (int)w3[v3] * a0v) >> 8;
    }
    out[0] = s0; out[1] = s1; out[2] = s2; out[3] = s3;
}

PWCM_INLINE int g4123C7(Predictor *i)
{
    while (i->nout > 1) {
        int k;
        if (i->nout == 4) {
            int outs[4];
            int stride = i->stride;
            const short *w = i->weights;
            g41237C4(i->inputs,
                      w + stride * i->idx[0], w + stride * i->idx[1],
                      w + stride * i->idx[2], w + stride * i->idx[3],
                      i->count, outs);
            for (k = 0; k < 4; k++) {
                int v5 = g4121E7(outs[k] >> 8);
                i->out[k] = v5;
                pred_append(i->child, g_inv_sig[v5]);
            }
        } else {
            for (k = 0; k < i->nout; k++) {
                int v4 = g41237C(i->inputs,
                                 i->weights + i->stride * i->idx[k],
                                 i->count);
                int v5 = g4121E7(v4 >> 8);
                i->out[k] = v5;
                pred_append(i->child, g_inv_sig[v5]);
            }
        }
        i = i->child;
    }
    {
        int v6 = g41237C(i->inputs,
                         i->weights + i->stride * i->idx[0],
                         i->count);
        int r = g4121E7(v6 >> 8);
        i->out[0] = r;
        return r;
    }
}

PWCM_INLINE void g412450(int count, const short *inputs, short *weights, int delta)
{
    int n = (count + 7) & ~7;
    int k = 0;
#if defined(PWCM_SSE2)
    {
        __m128i vd = _mm_set1_epi16((short)delta);
        __m128i one = _mm_set1_epi16(1);
        for (; k + 8 <= n; k += 8) {
            __m128i in = _mm_loadu_si128((const __m128i *)(const void *)(inputs + k));
            __m128i w = _mm_loadu_si128((const __m128i *)(const void *)(weights + k));
            __m128i lo = _mm_mullo_epi16(vd, in);
            __m128i hi = _mm_mulhi_epi16(vd, in);
            __m128i sh = _mm_or_si128(_mm_slli_epi16(hi, 1), _mm_srli_epi16(lo, 15));
            __m128i adj = _mm_srai_epi16(_mm_add_epi16(sh, one), 1);
            w = _mm_adds_epi16(w, adj);
            _mm_storeu_si128((__m128i *)(void *)(weights + k), w);
        }
    }
#endif
    for (; k < n; k++) {
        int v = (int)weights[k] +
                ((((int)(short)((delta * (int)inputs[k]) >> 15)) + 1) >> 1);
        if (v < -32768) v = -32768;
        if (v > 32767) v = 32767;
        weights[k] = (short)v;
    }
}

PWCM_INLINE void g412508(int a1, Predictor *a2)
{
    int v2 = 8 * ((a1 << 12) - a2->out[0]);
    int v3, i = v2 - (v2 == 0x8000);
    for (v3 = 0; v3 < a2->count; v3++) {
        int v = (int)a2->weights[v3] +
                ((((int)(short)((i * (int)a2->inputs[v3]) >> 15)) + 3) >> 2);
        if (v < -32768) v = -32768;
        if (v > 32767) v = 32767;
        a2->weights[v3] = (short)v;
    }
    a2->count = 0;
}

PWCM_INLINE void g41249F(Predictor *a1, int a2)
{
    int k;
    for (k = 0; k < a1->nout; k++) {
        int d = 8 * ((a2 << 12) - a1->out[k]);
        d = d - (d == 0x8000);
        g412450(a1->count, a1->inputs,
                a1->weights + a1->stride * a1->idx[k], d);
    }
    if (a1->child) g412508(a2, a1->child);
    a1->count = 0;
}

static Predictor *pred_new(Pwcm *p, int a3, int a4, int a5)
{
    Predictor *v = (Predictor *)pw_alloc0(p, (u32)sizeof(Predictor));
    int i;
    if (!v) return NULL;
    v->nout = a5;
    v->stride = (a3 + 7) & ~7;
    v->nctx = a4;
    v->inputs = (short *)pw_alloc0(p, (u32)(2 * v->stride));
    v->weights = (short *)pw_alloc0(p, (u32)(2 * v->nout * v->stride * v->nctx));
    if (!v->inputs || !v->weights) return NULL;
    if (v->nout > 1)
        v->child = pred_new(p, v->nout, 1, 1);
    else
        v->child = NULL;
    for (i = 0; i < 4; i++) {
        v->idx[i] = 0;
        v->out[i] = 2048;
    }
    v->count = 0;
    return v;
}

static void g4125D8(short *dest)
{
    int i;
    for (i = 0; i < 256; i++)
        dest[i] = (short)(8 * g_word5[i]);
}

static void g4126C6(u8 *m)
{
    u32 seed = 1234;
    int i;
    *(u32 *)m = seed;
    for (i = 0; i < 32 * 256; i++) {
        seed = 1664525u * seed + 1013904223u;
        *(u32 *)(m + 4 + 4 * i) = seed;
    }
    *(u32 *)m = seed;
}

static void g41275E(CtxBase *o, u8 *modelraw)
{
    (void)modelraw;
    g4125D8(o->probs);
    o->rec = NULL;
    o->f0 = -1;
    o->f4 = 1;
    o->trans = pwcm_byte970;
    o->cmflag = 0;
}

static void g412D5D(Coder2 *o, u8 *modelraw)
{
    (void)modelraw;
    pwcm_init_state_table(o->b.probs, g_state_trans, o->table);
    o->b.rec = NULL;
    o->b.f0 = -1;
    o->b.f4 = 1;
    o->b.trans = pwcm_byte970;
    o->b.cmflag = 0;
}


static u8 *mem188(MemModel *o, int a1)
{
    int v2 = (a1 & 0xFFFF) - (int)o->f15;
    int idx = (int)(u16)(v2 + (v2 < 0 ? (int)o->f13 : 0));
    return o->entries + 6 * idx;
}

static int mem143(MemModel *o, int a2)
{
    int v2 = (int)o->f14;
    int t, v3, idx;
    if (a2 >= v2) return 0;
    t = (int)(u16)((u16)v2 - (u16)a2 - 1);
    v3 = t - (int)o->f15;
    idx = (int)(u16)(v3 + (v3 < 0 ? (int)o->f13 : 0));
    return *(int *)(o->entries + 6 * idx);
}

static int g413364(int a1, int a2, int *a3, MemModel *o, int a5, int a6)
{
    int v6 = a1 - a5;
    u32 v7, v8, v9;
    int result = a6;
    *a3 = a6;
    v7 = (u32)v6;
    if (v6 < 0) v7 = (u32)o->size + (u32)v6;
    v8 = (u32)(a2 - a5);
    if ((int)(a2 - a5) < 0) v8 = (u32)((int)v8 + o->size);
    v9 = v7;
    if (v7 >= v8) v9 = v8;
    if (v9 > 0xFF) {
        if (a6 < 255) {
            do {
                result = (int)o->data[v7 - (u32)*a3 - 1] -
                         (int)o->data[v8 - (u32)*a3 - 1];
                if (result) break;
                (*a3)++;
            } while (*a3 < 255);
            return result;
        }
        return a6;
    }
    if (!v7) v7 = (u32)o->size;
    if (!v8) v8 = (u32)o->size;
    if (a6 >= 255) return a6;
    do {
        result = (int)o->data[v7 - 1] - (int)o->data[v8 - 1];
        if (result) break;
        v7--; if (!v7) v7 = (u32)o->size;
        v8--; if (!v8) v8 = (u32)o->size;
        (*a3)++;
    } while (*a3 < 255);
    return result;
}

static void mem_set32(int *dst, int val, int n)
{
    int i;
    for (i = 0; i < n; i++) dst[i] = val;
}

static int g413113(MemModel *o, int a2, u32 a3, int *out)
{
    int v6, v7, v25, v26, v27, v28;
    int v29 = 0, v30 = 0, v32 = 0, v33 = 0, v35 = 0;
    u8 *v15, *v16, *v31, v36;
    if (o->f14 == 0xFF) {
        u8 v4 = o->f15;
        u8 v5 = (u8)(o->f12 - v4);
        u8 lim = (u8)(-1 - (int)v4);
        o->f14 = lim;
        if (v5 < lim) o->f12 = v5; else o->f12 = 0xFF;
        v6 = 0;
        if (o->f13) {
            v7 = 0;
            do {
                u8 *p8 = o->entries + v7 + 4;
                u8 v9 = (u8)(*p8 - o->f15);
                if (v9 < o->f14) *p8 = v9; else *p8 = 0xFF;
                {
                    u8 *p10 = o->entries + v7 + 5;
                    u8 v11 = (u8)(*p10 - o->f15);
                    if (v11 < o->f14) *p10 = v11; else *p10 = 0xFF;
                }
                v6++; v7 += 6;
            } while (v6 < (int)o->f13);
        }
        o->f15 = 0;
    }
    {
        u8 v12 = o->f12;
        u8 v13;
        u16 v14;
        v36 = v12;
        v13 = o->f14;
        o->f12 = v13;
        *(int *)mem188(o, v13) = (int)a3;
        v14 = o->f14;
        v15 = mem188(o, v14) + 4;
        v31 = v15;
        v16 = mem188(o, v14) + 5;
        v29 = 0; v30 = 0; v32 = 0;
        for (;;) {
            int *ep;
            if (v36 == 0xFF) {
                *v15 = 0xFF; *v16 = 0xFF;
                goto LABEL_34;
            }
            v25 = v36;
            v27 = o->f14;
            if ((int)v36 + (int)o->f13 <= v27) {
                *v15 = 0xFF; *v16 = 0xFF;
                goto LABEL_34;
            }
            v14 = (u16)v36;
            ep = (int *)mem188(o, (int)v14);
            if ((u32)(o->size + *ep - 255) <= a3) {
                *v15 = 0xFF; *v16 = 0xFF;
                goto LABEL_34;
            }
            v26 = g413364(*ep, (int)a3, &v33, o, a2, v32);
            if (v33 > v35) {
                if (out) {
                    int v19 = v35 + 1;
                    v28 = v27 - v25 - 1;
                    v35 = v19;
                    if (v19 < v33) {
                        v35 += v33 - v19;
                        mem_set32(out + v19, v28, v33 - v19);
                        v19 = v35;
                    }
                    out[v19] = v28;
                }
            }
            if (!v26) break;
            if (v26 < 0) {
                int v20;
                *v31 = v36;
                v31 = mem188(o, (int)v14) + 5;
                v36 = *(mem188(o, (int)v14) + 5);
                v20 = v33;
                if (v33 <= v29) goto LABEL_31;
                v29 = v33;
                if (v33 >= v30) { v32 = v30; goto LABEL_31; }
                v32 = v20;
            } else {
                int v20;
                *v16 = v36;
                v16 = mem188(o, (int)v14) + 4;
                v36 = *(mem188(o, (int)v14) + 4);
                v20 = v33;
                if (v33 > v30) {
                    v30 = v33;
                    v32 = v29;
                    if (v29 >= v33) { v32 = v20; goto LABEL_31; }
                }
            }
LABEL_31:
            v15 = v31;
        }
        {
            u16 v24 = v36;
            *v31 = *(mem188(o, (int)v36) + 4);
            *v16 = *(mem188(o, (int)v24) + 5);
        }
    }
LABEL_34:
    o->f14 = (u8)(o->f14 + 1);
    {
        u8 v21 = o->f15;
        u8 v22 = o->f13;
        if ((int)o->f14 - (int)v21 == (int)v22)
            o->f15 = (u8)(v21 + v22);
    }
    return v35;
}

static MemModel *mem_new(Pwcm *p, u8 *data, int size, int count)
{
    MemModel *o = (MemModel *)pw_alloc0(p, (u32)sizeof(MemModel));
    if (!o) return NULL;
    o->data = data;
    o->size = size;
    o->f13 = (u8)count;
    o->f12 = 0xFF;
    o->f14 = 0;
    o->f15 = 0;
    o->entries = (u8 *)pw_alloc0(p, (u32)(6 * count));
    if (!o->entries) return NULL;
    memset(o->entries, 0xFF, (size_t)(6 * count));
    return o;
}

static HashTable *ht_new(Pwcm *p, u32 size, int flag)
{
    HashTable *h = (HashTable *)pw_alloc0(p, (u32)sizeof(HashTable));
    u32 bytes;
    if (!h) return NULL;
    h->flag = (u8)flag;
    h->model = p->raw;
    if (flag) {
        h->stride = 20;
        h->n = (int)(size / 20);
        bytes = (u32)(20 * h->n);
    } else {
        h->stride = 80;
        h->n = (int)(size / 80);
        bytes = (u32)(80 * h->n);
    }
    h->buf = (u8 *)pw_alloc0(p, bytes);
    if (!h->buf) return NULL;
    h->mask = 1;
    if (h->n > 1) {
        do { h->mask *= 2; } while (h->mask < h->n);
    }
    h->mask--;
    return h;
}

static ContextMap *cm_new_pair(Pwcm *p, HashTable *h)
{
    ContextMap *o = (ContextMap *)pw_alloc0(p, (u32)sizeof(ContextMap));
    if (!o) return NULL;
    g41275E(&o->b, p->raw);
    o->key2 = 0;
    o->key1 = 0;
    o->ht = h;
    return o;
}

static ContextMap *cm_new_simple(Pwcm *p)
{
    ContextMap *o = (ContextMap *)pw_alloc0(p, (u32)sizeof(ContextMap));
    if (!o) return NULL;
    g41275E(&o->b, p->raw);
    return o;
}

static Coder2 *coder2_new(Pwcm *p, HashTable *h)
{
    Coder2 *o = (Coder2 *)pw_alloc0(p, (u32)sizeof(Coder2));
    if (!o) return NULL;
    g412D5D(o, p->raw);
    o->key2 = 0;
    o->key1 = 0;
    o->ht = h;
    return o;
}

static void g40FA59(int *a2)
{
    int i;
    a2[0] = 512;
    for (i = 1; i <= 512; i++) a2[i] = 1;
}

static int g40FA6D(int a1, int *a2)
{
    int result = (((short)a1) - 256) & 0x1FF;
    int *v3 = &a2[result];
    int i;
    v3[1] += 10;
    if ((unsigned int)(result - 1) <= 0xFEu)
        *v3 += 2;
    *a2 += 12;
    if (*a2 > 100000) {
        *a2 = 0;
        for (i = 1; i <= 512; i++) {
            a2[i] = (a2[i] + 1) >> 1;
            *a2 += a2[i];
        }
    }
    return result;
}

PWCM_INLINE int g40FAC8(int a1, int a2, int *a3)
{
    int v3 = a1 + 256;
    int v4 = a2 + 256;
    int r = 0;
    for (; v3 < v4; ++v3)
        r += a3[(v3 & 0x1FF) + 1];
    return r;
}

PWCM_INLINE void g412787(ContextMap *o, int a2, Predictor *pr, int a4)
{
    u8 *v4 = o->b.rec;
    if (!v4) { pred_append(pr, 0); return; }
    {
        int v5 = g_word7[(u8)v4[a2]];
        int v6 = (*v4 & 0xF) + 16;
        int v14 = a4 & 3;
        {
            int hit_ = ((v6 >> (4 - v14)) == a2);
            v5 += hit_ * ((((u8)*v4 >> 4) + 1) *
                  (16 * (((2 * v6) >> (3 - v14)) & 2) - 16));
        }
        pred_append(pr, (short)v5);
    }
}

PWCM_INLINE void g4127FF(ContextMap *o, Predictor *pr, int a3, int a4)
{
    u8 *v5 = o->b.rec;
    if (v5) {
        int v6, v7, v8, v14, v10, v11;
        u8 sb = v5[a3];
        v6 = g_word5[sb];
        v7 = g_word5_inv[sb];
        v8 = (*v5 & 0xF) + 16;
        v14 = a4 & 3;
        {
            int hit_ = ((v8 >> (4 - v14)) == a3);
            v7 += hit_ * ((((u8)*v5 >> 4) + 1) *
                  (16 * (((2 * v8) >> (3 - v14)) & 2) - 16));
        }
        v10 = o->b.f0;
        v11 = (v6 - 2048) >> 2;
        if (v10 > 0) v11 >>= v10;
        pred_append2(pr, v7, v11);
    } else {
        pred_append2(pr, 0, 0);
    }
}

PWCM_INLINE void g4128A1(ContextMap *o, Predictor *pr, int a3, int a4)
{
    u8 *v4 = o->b.rec;
    if (v4) {
        int v5 = (int)*v4;
        u8 sb = v4[a3];
        int v6 = (int)o->b.probs[sb] >> 3;
        int v14 = g_inv_sig[v6];
        int v15 = a4 & 3;
        int v8;
        {
            int hit_ = ((((v5 & 0xF) + 16) >> (4 - v15)) == a3);
            v14 += hit_ * (((v5 >> 4) + 1) *
                   (16 * (((2 * ((v5 & 0xF) + 16)) >> (3 - v15)) & 2) - 16));
        }
        v8 = (v6 - 2048) >> 2;
        if (o->b.f0 > 0) v8 >>= o->b.f0;
        pred_append3(pr, v14, v8, g_word7[sb]);
        o->b.cmflag = 1;
    } else {
        pred_append3(pr, 0, 0, 0);
    }
}

PWCM_INLINE void g41296E(ContextMap *o, Predictor *pr, int a3, int a4)
{
    u8 *v4 = o->b.rec;
    if (v4) {
        int v5 = (int)*v4;
        u8 sb = v4[a3];
        int v10 = g_inv_sig[(int)o->b.probs[sb] >> 3];
        int v11 = a4 & 3;
        {
            int hit_ = ((((v5 & 0xF) + 16) >> (4 - v11)) == a3);
            v10 += hit_ * (((v5 >> 4) + 1) *
                   (16 * (((2 * ((v5 & 0xF) + 16)) >> (3 - v11)) & 2) - 16));
        }
        pred_append2(pr, v10, g_word7[sb]);
        o->b.cmflag = 1;
    } else {
        pred_append2(pr, 0, 0);
    }
}

PWCM_INLINE void g412D80(Predictor *pr, int a2, Coder2 *o)
{
    u8 *v3 = o->b.rec;
    if (v3) {
        u8 sb = v3[a2];
        int v5 = g_inv_sig[g_state_probs[sb]];
        if (o->b.f0 > 1) v5 >>= 1;
        pred_append2(pr, v5, g_inv_sig[o->b.probs[sb]]);
    } else {
        pred_append2(pr, 0, 0);
    }
}

PWCM_INLINE void g412A19(CtxBase *o, int a2, int a3)
{
    int v4 = a3;
    u8 *v3 = o->rec;
    if (v3) {
        u8 st;
        if (o->cmflag) {
            short *v5 = &o->probs[(u8)v3[a2]];
            int old = (u16)*v5;
            int d = (a3 << 15) - old;
            *v5 = (short)(old + (d >> 7));
            o->cmflag = 0;
        }
        st = v3[a2];
        v3[a2] = o->trans[2 * (int)st + v4];
        if (a2 & 8) {
            int v8 = v4 | (2 * a2);
            o->f4 = v8;
            v3[0] = g_mask_next[((v8 & 0xF) << 8) | v3[0]];
        }
    } else if (a2 & 8) {
        o->f4 = a3 | (2 * a2);
    }
}

PWCM_INLINE void g412DD6(Coder2 *o, int a2, int a3)
{
    u8 *v3 = o->b.rec;
    if (v3) {
        u8 *v4 = v3 + a3;
        short *v5 = &o->b.probs[*v4];
        int nv = (int)*v5 + (((a2 << 12) - (int)*v5) >> 7);
        *v5 = (short)nv;
        *v4 = g_state_trans[2 * (int)(*v4) + a2];
    }
    {
        int result = a2 | (2 * a3);
        if (result > 15) o->b.f4 = result;
    }
}

PWCM_INLINE void ctx_lookup(CtxBase *b, HashTable *ht, int *p_off,
                       int *p_key1, int *p_key2, int a2, int a3)
{
    int v4, v5, v6;
    int stride = ht->stride;
    u8 *B;
    *p_key1 = a2;
    *p_key2 = a3;
    v4 = a2 & ht->mask;
    v5 = ht->n;
    if (v4 >= v5) v4 -= v5;
    v6 = stride * v4;
    *p_off = v6;
    B = ht->buf + v6;
    if (!ht->flag) {
        b->rec = B + 16;
        if (*(int *)B == a3) { b->f0 = 0; b->trans = pwcm_byte970; return; }
        if (*(int *)(B + 4) == a3) {
            b->f0 = 1; b->trans = pwcm_byte970; b->rec = B + 32;
        } else if (*(int *)(B + 8) == a3) {
            b->f0 = 2; b->trans = g_trans2; b->rec = B + 48;
        } else if (*(int *)(B + 12) == a3) {
            b->f0 = 3; b->trans = g_trans2; b->rec = B + 64;
        } else {
            b->rec = NULL;
        }
        return;
    }
    b->rec = NULL;
    b->trans = (b->f0 > 1) ? g_trans2 : pwcm_byte970;
    if (*(int *)B == a3) b->rec = B + 4;
}

PWCM_INLINE void cm_lookup(ContextMap *o, int a2, int a3)
{
    ctx_lookup(&o->b, o->ht, &o->off, &o->key1, &o->key2, a2, a3);
}

PWCM_INLINE void coder_lookup(Coder2 *o, int a2, int a3)
{
    ctx_lookup(&o->b, o->ht, &o->off, &o->key1, &o->key2, a2, a3);
}

PWCM_INLINE void ctx_rotate(CtxBase *b, HashTable *ht, int off, int key2)
{
    u8 *B = ht->buf + off;
    u32 *P = (u32 *)(void *)B;
    int f0 = b->f0;
    if (f0 == 0) {
        return;
    }
    if (f0 == 1) {
        u32 a0 = P[4], a1 = P[5], a2 = P[6], a3 = P[7];
        P[4] = P[8]; P[5] = P[9]; P[6] = P[10]; P[7] = P[11];
        P[8] = a0; P[9] = a1; P[10] = a2; P[11] = a3;
        P[1] = P[0];
        P[0] = (u32)key2;
        return;
    }
    if (f0 == 2) {
        u32 a0 = P[8], a1 = P[9], a2 = P[10], a3 = P[11];
        P[8] = P[4]; P[9] = P[5]; P[10] = P[6]; P[11] = P[7];
        P[4] = P[12]; P[5] = P[13]; P[6] = P[14]; P[7] = P[15];
        P[12] = a0; P[13] = a1; P[14] = a2; P[15] = a3;
        P[2] = P[1]; P[1] = P[0];
        P[0] = (u32)key2;
        return;
    }
    if (f0 == 3) {
        u32 a0 = P[12], a1 = P[13], a2 = P[14], a3 = P[15];
        P[12] = P[8]; P[13] = P[9]; P[14] = P[10]; P[15] = P[11];
        P[8] = P[4]; P[9] = P[5]; P[10] = P[6]; P[11] = P[7];
        P[4] = P[16]; P[5] = P[17]; P[6] = P[18]; P[7] = P[19];
        P[16] = a0; P[17] = a1; P[18] = a2; P[19] = a3;
        P[3] = P[2]; P[2] = P[1]; P[1] = P[0];
        P[0] = (u32)key2;
    }
}

PWCM_INLINE void g412AC2(ContextMap *o, int a1, int a3, int a4)
{
    int result = a4 & 3;
    g412A19(&o->b, a1, a3);
    if (result != 3) goto LABEL_23;
    {
        HashTable *v5 = o->ht;
        u8 *B = v5->buf + o->off;
        if (o->b.rec) {
            o->b.rec = B + 16;
            ctx_rotate(&o->b, v5, o->off, o->key2);
        } else {
            if (v5->flag) {
                o->b.rec = B + 4;
            } else {
                int v7, v8, v38;
                o->b.rec = B + 16;
                v7 = g4121AD(B + 64);
                v38 = 3;
                v8 = g4121AD(B + 48);
                if (v8 + 98304 < v7) { v38 = 2; v7 = v8; }
                if (g4121AD(B + 32) + 458752 < v7) v38 = 1;
                for (; v38 > 0; v38--) {
                    memcpy(B + 16 + 16 * v38, B + 16 + 16 * (v38 - 1), 16);
                    *(int *)(B + 4 * v38) = *(int *)(B + 4 * (v38 - 1));
                }
                o->b.f0 = 1;
                o->b.trans = pwcm_byte970;
            }
            memset(o->b.rec, 0, 16);
            *(int *)B = o->key2;
            {
                int v15 = 1;
                int i;
                for (i = 3; i >= 0; i--) {
                    u8 *p = o->b.rec + v15;
                    int v17 = (o->b.f4 >> i) & 1;
                    u8 v18 = pwcm_byte970[2 * (int)(*p) + v17];
                    *p = v18;
                    v15 = v17 | (2 * v15);
                    *p = pwcm_byte970[2 * (int)v18 + v17];
                }
            }
        }
    }
LABEL_23:
    if (a4 == 3) {
        const u8 *m = (const u8 *)o->ht->model;
        int v31 = o->key2 ^ g40A8F8(1, m, (u8)o->b.f4, (u8)o->key2);
        int v32 = g40A8F8(0, m, (u8)o->b.f4, (u8)o->key1);
        cm_lookup(o, o->key1 ^ v32, v31);
    }
}

PWCM_INLINE void g412E29(Coder2 *o, int a2, int a3, int a4)
{
    int result = a4 & 3;
    g412DD6(o, a2, a3);
    if (result != 3) goto LABEL_23;
    {
        HashTable *v5 = o->ht;
        u8 *B = v5->buf + o->off;
        if (o->b.rec) {
            o->b.rec = B + 16;
            ctx_rotate(&o->b, v5, o->off, o->key2);
        } else {
            if (v5->flag) {
                o->b.rec = B + 4;
            } else {
                int v7, v8, v36;
                o->b.rec = B + 16;
                v7 = g4121CA(B + 64);
                v36 = 3;
                v8 = g4121CA(B + 48);
                if (v8 + 98304 < v7) { v36 = 2; v7 = v8; }
                if (g4121CA(B + 32) + 458752 < v7) v36 = 1;
                for (; v36 > 0; v36--) {
                    memcpy(B + 16 + 16 * v36, B + 16 + 16 * (v36 - 1), 16);
                    *(int *)(B + 4 * v36) = *(int *)(B + 4 * (v36 - 1));
                }
                o->b.f0 = 1;
                o->b.trans = pwcm_byte970;
            }
            memset(o->b.rec, 0, 16);
            *(int *)B = o->key2;
            {
                int v15 = 1;
                int i;
                for (i = 3; i >= 0; i--) {
                    int bit = (o->b.f4 >> i) & 1;
                    o->b.rec[v15] = (u8)(bit + 2);
                    v15 = bit | (2 * v15);
                }
            }
        }
    }
LABEL_23:
    if (a4 == 3) {
        const u8 *m = (const u8 *)o->ht->model;
        int v29 = o->key2 ^ g40A8F8(1, m, (u8)o->b.f4, (u8)o->key2);
        int v30 = g40A8F8(0, m, (u8)o->b.f4, (u8)o->key1);
        coder_lookup(o, o->key1 ^ v30, v29);
    }
}


typedef struct { u32 lo, hi; } Pw64;
static void pw64_add_u32(Pw64 *a, u32 x)
{
    u32 lo = a->lo + x;
    a->hi += (lo < a->lo);
    a->lo = lo;
}
static void pw64_addmul_u32(Pw64 *a, u32 x, u32 y)
{
    u32 x0 = x & 0xFFFFu, x1 = x >> 16;
    u32 y0 = y & 0xFFFFu, y1 = y >> 16;
    u32 p00 = x0 * y0;
    u32 p01 = x0 * y1 + x1 * y0;
    u32 p11 = x1 * y1;
    u32 mid = p01 + (p00 >> 16);
    u32 lo = (p00 & 0xFFFFu) | (mid << 16);
    u32 hi = p11 + (mid >> 16);
    u32 nlo = a->lo + lo;
    a->hi += hi + (nlo < a->lo);
    a->lo = nlo;
}
static u32 pw64_div_u32(Pw64 n, u32 d)
{
    u32 q = 0, rem = 0;
    int i;
    for (i = 63; i >= 0; i--) {
        u32 bit = (i >= 32) ? ((n.hi >> (i - 32)) & 1u) : ((n.lo >> i) & 1u);
        rem = (rem << 1) | bit;
        if (rem >= d) {
            rem -= d;
            if (i < 32) q |= (1u << i);
        }
    }
    return q;
}


static int g4147BD(Pwcm *p, unsigned int a2)
{
  int *a1 = (int *)p->raw;
  size_t hist = (size_t)MPTR(p, 51616);
  u32 *cntarr = (u32 *)MPTR(p, 53308);
  u32 *sumarr = (u32 *)MPTR(p, 53304);
  unsigned int v2; 
  int v3; 
  unsigned int v5; 
  unsigned int v6; 
  unsigned int v7; 
  unsigned int v8; 
  size_t v9; 
  u8 v10; 
  unsigned int v11; 
  u8 v12; 
  unsigned int v13; 
  u8 v14; 
  int v15; 
  unsigned int v16; 
  u8 v17; 
  unsigned int v18; 
  u8 v19; 
  unsigned int v20; 
  u8 v21; 
  unsigned int v22; 
  u8 v23; 
  int v24; 
  unsigned int v25; 
  u8 v26; 
  unsigned int v27; 
  u8 v28; 
  unsigned int v29; 
  u8 v30; 
  int v31; 
  unsigned int v32; 
  u8 v33; 
  unsigned int v34; 
  u8 v35; 
  int v36; 
  unsigned int v37; 
  unsigned int v38; 
  u8 v39; 
  unsigned int v40; 
  u8 v41; 
  unsigned int v42; 
  u8 v43; 
  unsigned int v44; 
  u8 v45; 
  int v46; 
  int v47; 
  int v48; 
  int v49; 
  int v50; 
  int v51; 
  unsigned int v52; 
  u8 v53; 
  int v54; 
  unsigned int v55; 
  u8 v56; 
  unsigned int v57; 
  u8 v58; 
  unsigned int v59; 
  u8 v60; 
  int v61; 
  unsigned int v62; 
  u8 v63; 
  unsigned int v64; 
  u8 v65; 
  int v66; 
  int v67; 
  int v68; 
  int v69; 
  int v70; 
  int v71; 
  int v72; 
  int v73; 
  int v74; 
  unsigned int v75; 
  unsigned int v76; 
  unsigned int v77; 
  unsigned int v78; 
  int v79; 
  int v80; 
  int v81; 
  unsigned int v82; 
  int v83; 
  int v84; 
  int v85; 
  unsigned int v86; 
  unsigned int v87; 
  u8 v88; 
  u8 v89; 
  u8 v90; 
  u8 v91; 

  v2 = a1[13224];
  v3 = a1[13229];
  v86 = v2;
  if ( !v3 )
    return 128;
  v5 = a2 - a1[12906];
  a1[13324] = 0;
  v6 = a1[12903];
  v87 = v6;
  if ( v5 >= v6 )
    v5 -= v6;
  if ( a2 < v2 )
  {
    if ( (int)(v5 - v3) >= 0 )
      return *(u8 *)(hist + v5 - v3);
    if ( v5 - v3 < v6 )
      v7 = v5 + v6 - v3;
    else
      v7 = 0;
    return *(u8 *)(hist + v7);
  }
  v84 = v5 - v3;
  if ( (int)(v5 - v3) >= 0 )
  {
    v9 = hist;
    v10 = *(u8 *)(v9 - v3 + v5);
  }
  else
  {
    if ( v84 < v6 )
      v8 = v5 + v6 - v3;
    else
      v8 = 0;
    v9 = hist;
    v10 = *(u8 *)(v9 + v8);
  }
  v81 = v84 - v2;
  if ( (int)(v84 - v2) >= 0 )
  {
    v12 = *(u8 *)(v9 - v3 - v2 + v5);
  }
  else
  {
    if ( v84 - v2 < v87 )
      v11 = v5 + v87 - v3 - v2;
    else
      v11 = 0;
    v12 = *(u8 *)(v9 + v11);
  }
  v85 = v5 - v2;
  v77 = abs32(v10 - v12);
  if ( (int)(v5 - v2) >= 0 )
  {
    v14 = *(u8 *)(v9 - v2 + v5);
  }
  else
  {
    if ( v85 < v87 )
      v13 = v5 + v87 - v2;
    else
      v13 = 0;
    v14 = *(u8 *)(v9 + v13);
  }
  v88 = v14;
  v15 = 2 * v2;
  v82 = 2 * v2;
  v73 = v5 - 2 * v2;
  if ( v73 >= 0 )
  {
    v17 = *(u8 *)(v9 - v15 + v5);
  }
  else
  {
    if ( v5 - 2 * v2 < v87 )
      v16 = v5 + v87 - v15;
    else
      v16 = 0;
    v17 = *(u8 *)(v9 + v16);
  }
  v90 = v17;
  if ( v81 >= 0 )
  {
    v19 = *(u8 *)(v9 - v3 - v2 + v5);
  }
  else
  {
    if ( v81 < v87 )
      v18 = v5 + v87 - v3 - v2;
    else
      v18 = 0;
    v19 = *(u8 *)(v9 + v18);
  }
  if ( (int)(v5 - 2 * v2 - v3) >= 0 )
  {
    v21 = *(u8 *)(v9 - v82 - v3 + v5);
  }
  else
  {
    if ( v5 - 2 * v2 - v3 < v87 )
      v20 = v5 + v87 - v82 - v3;
    else
      v20 = 0;
    v21 = *(u8 *)(v9 + v20);
  }
  v78 = abs32(v19 - v21) + v77 + abs32(v88 - v90);
  if ( v84 >= 0 )
  {
    v23 = *(u8 *)(v9 - v3 + v5);
  }
  else
  {
    if ( v84 < v87 )
      v22 = v5 + v87 - v3;
    else
      v22 = 0;
    v23 = *(u8 *)(v9 + v22);
  }
  v24 = 2 * v3;
  v83 = v5 - v24;
  v74 = v24;
  if ( (int)(v5 - v24) >= 0 )
  {
    v26 = *(u8 *)(v9 - v24 + v5);
  }
  else
  {
    if ( v83 < v87 )
      v25 = v5 + v87 - v24;
    else
      v25 = 0;
    v26 = *(u8 *)(v9 + v25);
  }
  v75 = abs32(v23 - v26);
  if ( v85 >= 0 )
  {
    v28 = *(u8 *)(v9 - v2 + v5);
  }
  else
  {
    if ( v85 < v87 )
      v27 = v5 + v87 - v2;
    else
      v27 = 0;
    v28 = *(u8 *)(v27 + v9);
  }
  v91 = v28;
  v29 = 0;
  if ( v81 >= 0 )
  {
    v30 = *(u8 *)(v9 - a1[13229] - v2 + v5);
  }
  else
  {
    if ( v81 < v87 )
      v29 = v5 + v87 - a1[13229] - v2;
    v30 = *(u8 *)(v29 + v9);
  }
  v31 = a1[13229];
  v89 = v30;
  v69 = v5 + v31 - v2;
  if ( v69 >= 0 )
  {
    v33 = *(u8 *)(v31 + v9 - v2 + v5);
  }
  else
  {
    if ( v5 + v31 - v2 < v87 )
      v32 = v5 + v31 + v87 - v2;
    else
      v32 = 0;
    v33 = *(u8 *)(v32 + v9);
  }
  if ( v85 >= 0 )
  {
    v35 = *(u8 *)(v9 - v2 + v5);
  }
  else
  {
    if ( v85 < v87 )
      v34 = v5 + v87 - v2;
    else
      v34 = 0;
    v35 = *(u8 *)(v34 + v9);
  }
  v76 = abs32(v33 - v35) + v75 + abs32(v91 - v89);
  v36 = v78 + v76;
  a1[13325] = 7;
  if ( (int)(v78 + v76) >= 5 )
  {
    if ( v36 >= 15 )
    {
      if ( v36 >= 25 )
      {
        if ( v36 >= 42 )
        {
          if ( v36 >= 60 )
          {
            if ( v36 >= 85 )
            {
              if ( v36 < 140 )
                a1[13325] = 6;
            }
            else
            {
              a1[13325] = 5;
            }
          }
          else
          {
            a1[13325] = 4;
          }
        }
        else
        {
          a1[13325] = 3;
        }
      }
      else
      {
        a1[13325] = 2;
      }
    }
    else
    {
      a1[13325] = 1;
    }
  }
  else
  {
    a1[13325] = 0;
  }
  v37 = a1[13229];
  v79 = 128;
  v80 = 128;
  v71 = 128;
  v72 = 128;
  if ( a2 >= v37 )
  {
    if ( v84 >= 0 )
    {
      v39 = *(u8 *)(v9 - v37 + v5);
    }
    else
    {
      if ( v84 < v87 )
        v38 = v5 + v87 - v37;
      else
        v38 = 0;
      v39 = *(u8 *)(v38 + v9);
    }
    v79 = v39;
  }
  if ( v5 >= v2 )
  {
    if ( v85 >= 0 )
    {
      v41 = *(u8 *)(v9 - v2 + v5);
    }
    else
    {
      if ( v85 < v87 )
        v40 = v5 + v87 - v2;
      else
        v40 = 0;
      v41 = *(u8 *)(v40 + v9);
    }
    v80 = v41;
  }
  if ( v5 >= v37 + v2 )
  {
    if ( v81 >= 0 )
    {
      v43 = *(u8 *)(v9 - v37 - v2 + v5);
    }
    else
    {
      if ( v81 < v87 )
        v42 = v5 + v87 - v37 - v2;
      else
        v42 = 0;
      v43 = *(u8 *)(v42 + v9);
    }
    v71 = v43;
  }
  if ( v5 >= v2 - v37 )
  {
    if ( v69 >= 0 )
    {
      v45 = *(u8 *)(v37 + v9 - v2 + v5);
    }
    else
    {
      if ( v69 < v87 )
        v44 = v5 + v37 + v87 - v2;
      else
        v44 = 0;
      v45 = *(u8 *)(v44 + v9);
    }
    v72 = v45;
  }
  v46 = v78 - v76;
  if ( (int)(v78 - v76) <= 70 )
  {
    v70 = v76 - v78;
    if ( (int)(v76 - v78) > 70 )
    {
      v47 = v80;
      goto LABEL_145;
    }
    v47 = (v79 + v80) / 2 + (v72 - v71) / 4;
    if ( v46 > 32 )
    {
      v48 = v79;
LABEL_136:
      v49 = (v47 + v48 + 1) / 2;
LABEL_144:
      v47 = v49;
      goto LABEL_145;
    }
    if ( v46 <= 8 )
    {
      if ( v70 > 32 )
      {
        v48 = v80;
        goto LABEL_136;
      }
      if ( v70 <= 8 )
        goto LABEL_145;
      v50 = v80;
    }
    else
    {
      v50 = v79;
    }
    v49 = (3 * v47 + v50 + 2) / 4;
    goto LABEL_144;
  }
  v47 = v79;
LABEL_145:
  v51 = (a1[13325] << 8) | (v79 > v47) | (2 * (v80 > v47)) | (4 * (v71 > v47)) | (8 * (v72 > v47));
  a1[13324] = v51;
  if ( v83 >= 0 )
  {
    v53 = *(u8 *)(v9 - v74 + v5);
  }
  else
  {
    if ( v83 < v87 )
      v52 = v5 + v87 - v74;
    else
      v52 = 0;
    v53 = *(u8 *)(v52 + v9);
  }
  v54 = v51 | (16 * (v53 > v47));
  a1[13324] = v54;
  if ( v73 >= 0 )
  {
    v56 = *(u8 *)(v9 - v82 + v5);
  }
  else
  {
    if ( v73 < v87 )
      v55 = v5 + v87 - v82;
    else
      v55 = 0;
    v56 = *(u8 *)(v55 + v9);
  }
  v68 = v54 | (32 * (v56 > v47));
  a1[13324] = v68;
  if ( v84 >= 0 )
  {
    v58 = *(u8 *)(v9 - a1[13229] + v5);
  }
  else
  {
    if ( v84 < v87 )
      v57 = v5 + v87 - a1[13229];
    else
      v57 = 0;
    v58 = *(u8 *)(v57 + v9);
  }
  if ( v83 >= 0 )
  {
    v60 = *(u8 *)(v9 - v74 + v5);
  }
  else
  {
    if ( v83 < v87 )
      v59 = v5 + v87 - v74;
    else
      v59 = 0;
    v60 = *(u8 *)(v59 + v9);
  }
  v61 = v68 | ((2 * v58 - v60 > v47) << 6);
  a1[13324] = v61;
  if ( v85 >= 0 )
  {
    v63 = *(u8 *)(v9 - v86 + v5);
  }
  else
  {
    if ( v85 < v87 )
      v62 = v5 + v87 - v86;
    else
      v62 = 0;
    v63 = *(u8 *)(v62 + v9);
  }
  if ( v73 >= 0 )
  {
    v65 = *(u8 *)(v9 - v82 + v5);
  }
  else
  {
    if ( v73 < v87 )
      v64 = v5 + v87 - v82;
    else
      v64 = 0;
    v65 = *(u8 *)(v64 + v9);
  }
  v66 = v61 | ((2 * v63 - v65 > v47) << 7);
  a1[13324] = v66;
  v67 = (int)cntarr[v66];
  if ( v67 > 0 && (int)(v78 + v76) > 15 && a2 > v82 )
    v47 += (v67 / 2 + (int)sumarr[v66]) / v67;
  if ( v47 < 0 )
    v47 = 0;
  if ( v47 > 255 )
    return 255;
  return v47;
}




static int g414E98(Pwcm *p, unsigned int a2)
{
  int *a1 = (int *)p->raw;
  size_t hist = (size_t)MPTR(p, 51616);
  int v2; 
  unsigned int v3; 
  unsigned int v4; 
  int v5; 
  unsigned int v6; 
  unsigned int v7; 
  size_t v8; 
  u8 v9; 
  unsigned int v10; 
  int v11; 
  u8 v12; 
  int v13; 
  unsigned int v14; 
  unsigned int v15; 
  unsigned int v16; 
  u8 v17; 
  unsigned int v18; 
  unsigned int v19; 
  int v20; 
  u8 v21; 
  int v22; 
  unsigned int v23; 
  unsigned int v24; 
  unsigned int v25; 
  u8 v26; 
  int v27; 
  u8 v28; 
  int v29; 
  int v30; 
  int v31; 
  int v32; 
  int v33; 
  unsigned int v34; 
  int v35; 
  char v36; 
  unsigned int v37; 
  unsigned int v38; 
  u8 v39; 
  unsigned int v40; 
  int v41; 
  u8 v42; 
  unsigned int v43; 
  unsigned int v44; 
  u8 v45; 
  unsigned int v46; 
  int v47; 
  u8 v48; 
  int v49; 
  unsigned int v50; 
  u8 v51; 
  int v52; 
  u8 v53; 
  int v54; 
  int v55; 
  int v56; 
  int v57; 
  int v58; 
  unsigned int v59; 
  int v60; 
  char v61; 
  unsigned int v62; 
  int v63; 
  unsigned int v64; 
  short v65; 
  int v66; 
  u16 v67; 
  short v68; 
  size_t v69; 
  int v70; 
  unsigned int v71; 
  size_t v72; 
  int v73; 
  size_t v74; 
  unsigned int v75; 
  unsigned int v76; 
  unsigned int v77; 
  int v78; 
  int v79; 
  int v80; 
  int v81; 
  int v82; 
  int result; 
  int v84; 
  int v85; 
  int v86; 
  int v87; 
  int v88; 
  int v89; 
  int v90; 
  int v91; 
  int v92; 
  int v93; 
  int v94; 
  int v95; 
  int v96; 
  int v97; 
  short v98; 
  int v99; 

  v97 = a1[13224];
  v2 = g4147BD(p, a2);
  v3 = a1[12903];
  v86 = v2;
  a1[13263] = v2;
  v4 = a2 - a1[12906];
  if ( v4 >= v3 )
    v4 -= v3;
  v5 = a1[13229];
  v6 = v4 - v5;
  v90 = v4 - v5;
  if ( (int)(v4 - v5) >= 0 )
  {
    v8 = hist;
    v9 = *(u8 *)(v8 - v5 + v4);
  }
  else
  {
    if ( v6 < v3 )
      v7 = v4 + v3 - v5;
    else
      v7 = 0;
    v8 = hist;
    v9 = *(u8 *)(v8 + v7);
  }
  if ( (int)(v6 - 1) >= 0 )
  {
    v12 = *(u8 *)(v8 - v5 + v4 - 1);
  }
  else
  {
    v10 = a1[12903];
    if ( v90 - 1 < v10 )
      v11 = v10 - a1[13229] + v4 - 1;
    else
      v11 = 0;
    v12 = *(u8 *)(v8 + v11);
  }
  v13 = v9 - v12;
  v14 = v4 - v97;
  v94 = v13;
  v84 = v4 - v97;
  if ( (int)(v4 - v97) >= 0 )
  {
    v17 = *(u8 *)(v8 - v97 + v4);
  }
  else
  {
    v15 = a1[12903];
    if ( v14 < v15 )
      v16 = v4 + v15 - v97;
    else
      v16 = 0;
    v17 = *(u8 *)(v8 + v16);
  }
  if ( (int)(v14 - 1) >= 0 )
  {
    v21 = *(u8 *)(v8 - v97 + v4 - 1);
  }
  else
  {
    v18 = v14 - 1;
    v19 = a1[12903];
    if ( v18 < v19 )
      v20 = v19 - v97 + v4 - 1;
    else
      v20 = 0;
    v21 = *(u8 *)(v8 + v20);
  }
  v22 = v17 - v21;
  v23 = v90 - v97;
  v92 = v90 - v97;
  if ( v90 - v97 >= 0 )
  {
    v23 = v90 - v97;
    v26 = *(u8 *)(v8 - a1[13229] - v97 + v4);
  }
  else
  {
    v24 = a1[12903];
    if ( v23 < v24 )
    {
      v23 = v90 - v97;
      v25 = v4 + v24 - a1[13229] - v97;
    }
    else
    {
      v25 = 0;
    }
    v26 = *(u8 *)(v8 + v25);
  }
  if ( (int)(v23 - 1) >= 0 )
  {
    v28 = *(u8 *)(v8 - a1[13229] - v97 + v4 - 1);
  }
  else
  {
    if ( v23 - 1 < a1[12903] )
      v27 = a1[12903] - a1[13229] - v97 + v4 - 1;
    else
      v27 = 0;
    v28 = *(u8 *)(v8 + v27);
  }
  v29 = v28 - v26;
  v30 = v94;
  v31 = v94 + v22 + v29;
  a1[13264] = v31;
  if ( v94 >= v22 )
    v30 = v22;
  if ( v31 < v30 )
  {
    v32 = v94;
    if ( v94 >= v22 )
      v32 = v22;
    a1[13264] = v32;
  }
  v33 = v94;
  if ( v94 <= v22 )
    v33 = v22;
  if ( a1[13264] > v33 )
  {
    if ( v94 > v22 )
      v22 = v94;
    a1[13264] = v22;
  }
  if ( (int)(v4 - 1) >= 0 )
  {
    v36 = *(u8 *)(v8 + v4 - 1);
  }
  else
  {
    v34 = a1[12903];
    if ( v4 - 1 < v34 )
      v35 = v34 + v4 - 1;
    else
      v35 = 0;
    v36 = *(u8 *)(v8 + v35);
  }
  a1[13264] = (u8)(*((u8 *)a1 + 53056) + v36);
  if ( v90 >= 0 )
  {
    v39 = *(u8 *)(v8 - a1[13229] + v4);
  }
  else
  {
    v37 = a1[12903];
    if ( v90 < v37 )
      v38 = v4 + v37 - a1[13229];
    else
      v38 = 0;
    v39 = *(u8 *)(v8 + v38);
  }
  if ( v90 - 2 >= 0 )
  {
    v42 = *(u8 *)(v8 - a1[13229] + v4 - 2);
  }
  else
  {
    v40 = a1[12903];
    if ( v90 - 2 < v40 )
      v41 = v40 - a1[13229] + v4 - 2;
    else
      v41 = 0;
    v42 = *(u8 *)(v8 + v41);
  }
  v95 = v39 - v42;
  if ( v84 >= 0 )
  {
    v45 = *(u8 *)(v8 - v97 + v4);
  }
  else
  {
    v43 = a1[12903];
    if ( v84 < v43 )
      v44 = v4 + v43 - v97;
    else
      v44 = 0;
    v45 = *(u8 *)(v8 + v44);
  }
  if ( v84 - 2 >= 0 )
  {
    v48 = *(u8 *)(v8 - v97 + v4 - 2);
  }
  else
  {
    v46 = a1[12903];
    if ( v84 - 2 < v46 )
      v47 = v46 - v97 + v4 - 2;
    else
      v47 = 0;
    v48 = *(u8 *)(v8 + v47);
  }
  v49 = v45 - v48;
  if ( v92 >= 0 )
  {
    v51 = *(u8 *)(v8 - a1[13229] - v97 + v4);
  }
  else
  {
    if ( (unsigned int)v92 < a1[12903] )
      v50 = v4 + a1[12903] - a1[13229] - v97;
    else
      v50 = 0;
    v51 = *(u8 *)(v8 + v50);
  }
  if ( v92 - 2 >= 0 )
  {
    v53 = *(u8 *)(v8 - a1[13229] - v97 + v4 - 2);
  }
  else
  {
    if ( (unsigned int)(v92 - 2) < a1[12903] )
      v52 = a1[12903] - a1[13229] - v97 + v4 - 2;
    else
      v52 = 0;
    v53 = *(u8 *)(v8 + v52);
  }
  v54 = v53 - v51;
  v55 = v95;
  v56 = v95 + v49 + v54;
  a1[13265] = v56;
  if ( v95 >= v49 )
    v55 = v49;
  if ( v56 < v55 )
  {
    v57 = v95;
    if ( v95 >= v49 )
      v57 = v49;
    a1[13265] = v57;
  }
  v58 = v95;
  if ( v95 <= v49 )
    v58 = v49;
  if ( a1[13265] > v58 )
  {
    if ( v95 > v49 )
      v49 = v95;
    a1[13265] = v49;
  }
  if ( (int)(v4 - 2) >= 0 )
  {
    v61 = *(u8 *)(v8 + v4 - 2);
  }
  else
  {
    v59 = a1[12903];
    if ( v4 - 2 < v59 )
      v60 = v59 + v4 - 2;
    else
      v60 = 0;
    v61 = *(u8 *)(v8 + v60);
  }
  v62 = a1[13268] + a2;
  v63 = (u8)(*((u8 *)a1 + 53060) + v61);
  a1[13265] = v63;
  v87 = v63;
  v64 = v62 - 2 * a1[13229];
  v98 = v62;
  v65 = v62 - 2 * v97;
  v66 = a1[13229];
  v67 = v65 - v66;
  v93 = 4 * (u16)v64;
  v89 = 4 * (u16)(v98 + v66 - v97);
  v66 = (v66 & ~0xFFFF) | (u16)(v98 - v66);
  v88 = 4 * v67;
  v91 = 4 * (u16)(v98 - *((u16 *)a1 + 26458));
  v96 = 4 * (u16)(v66 - v97);
  v68 = v98;
  v99 = 4 * (u16)(v98 - v97);
  v85 = 4 * (u16)(v64 - v97);
  v69 = (size_t)MPTR(p, 53284);
  v70 = 4 * (u16)(v68 - 2 * v97);
  v71 = 3 * a1[13318]
      + *(u32 *)(v69 + v85)
      + *(u32 *)(v88 + v69)
      + *(u32 *)(v89 + v69)
      + *(u32 *)(v96 + v69)
      + *(u32 *)(v93 + v69)
      + *(u32 *)(4 * (u16)v66 + v69)
      + *(u32 *)(v70 + v69)
      + *(u32 *)(v99 + v69);
  v72 = (size_t)MPTR(p, 53288);
  v73 = *(u32 *)(v72 + v89)
      + *(u32 *)(v72 + v96)
      + *(u32 *)(v72 + v93)
      + *(u32 *)(v72 + 4 * (u16)v66)
      + *(u32 *)(v72 + v70)
      + *(u32 *)(v72 + v99)
      + *(u32 *)(v72 + v85)
      + *(u32 *)(v72 + v88);
  v74 = (size_t)MPTR(p, 53292);
  v75 = 3 * a1[13319] + v73;
  v76 = 3 * a1[13320]
      + *(u32 *)(v74 + v85)
      + *(u32 *)(v74 + v88)
      + *(u32 *)(v74 + v89)
      + *(u32 *)(v74 + v96)
      + *(u32 *)(v74 + v93)
      + *(u32 *)(v74 + v91)
      + *(u32 *)(v74 + v70)
      + *(u32 *)(v74 + v99);
  a1[13318] = v71 >> 2;
  a1[13319] = v75 >> 2;
  a1[13320] = v76 >> 2;
  while ( v71 > 0x4000 || v75 > 0x4000 || v76 > 0x4000 )
  {
    v71 >>= 1;
    v75 >>= 1;
    v76 >>= 1;
  }
  v77 = v76;
  v78 = v71 * v76;
  v79 = v75 * v77;
  v80 = v71 * v75;
  v81 = v71 * v75 + v78 + v79;
  if ( v81 >= 6 )
  {
    if ( v81 > 0x100000 )
    {
      {
        Pw64 acc;
        acc.lo = 0; acc.hi = 0;
        pw64_add_u32(&acc, (u32)(v81 >> 1));
        pw64_addmul_u32(&acc, (u32)a1[13264], (u32)v78);
        pw64_addmul_u32(&acc, (u32)v79, (u32)v86);
        pw64_addmul_u32(&acc, (u32)v80, (u32)v87);
        result = (int)pw64_div_u32(acc, (u32)v81);
      }
      goto LABEL_122;
    }
    v82 = v81 / 2 + v78 * a1[13264] + v79 * v86 + v80 * v87;
  }
  else
  {
    v82 = v86 + v87 + a1[13264] + 1;
    v81 = 3;
  }
  result = v82 / v81;
LABEL_122:
  if ( result < 0 )
    result = 0;
  if ( result > 255 )
    return 255;
  return result;
}




static int g4154BB(Pwcm *p, int a2)
{
  u8 *a1 = p->raw;
  u8 *hist = (u8 *)MPTR(p, 51616);
  MemModel **objs = (MemModel **)MPTR(p, 51632);
  u8 *v2; 
  int v3; 
  int v4; 
  int v5; 
  u32 *v6; 
  unsigned int v7; 
  unsigned int v8; 
  int v9; 
  unsigned int v10; 
  int v11; 
  unsigned int v12; 
  int v13; 
  int v14; 
  int v15; 
  unsigned int v16; 
  char v17; 
  int v18; 
  unsigned int v19; 
  int v20; 
  int *v21; 
  int v22; 
  unsigned int v23; 
  int v24; 
  int v25; 
  unsigned int v26; 
  int v27; 
  int *v28; 
  int v29; 
  int v30; 
  u32 *v31; 
  int v32; 
  unsigned int v33; 
  int v34; 
  int v35; 
  unsigned int v36; 
  int v37; 
  int *v38; 
  int v39; 
  u8 *v40; 
  int v41; 
  int v42; 
  unsigned int v43; 
  unsigned int v44; 
  unsigned int v45; 
  unsigned int v46; 
  int v47; 
  unsigned int i; 
 
 
 
  unsigned int *v52; 
  unsigned int *v53; 
  int v54; 
  int v55; 
  int v56; 
 
  int v58; 
  int v59; 
  int v60; 
  unsigned int v61; 
  int v62; 
  unsigned int v63; 
  int result; 
  int v65; 
  unsigned int v66; 
  u8 v67; 
  u8 v68; 
  int v69; 
  int v71; 

  v2 = (u8 *)(a1 + 34228);
  v3 = 16;
  do
  {
    --v3;
    *v2 = *(v2 - 1);
    --v2;
  }
  while ( v3 );
  v4 = a2;
  *(u8 *)(a1 + 34212) = a2;
  v5 = 7;
  v6 = (u32 *)(a1 + 4 * a2 + 41412);
  do
  {
    *v6 = *(v6 - 256);
    --v5;
    v6 -= 256;
  }
  while ( v5 > 0 );
  *(u32 *)(a1 + 4 * a2 + 34244) = *(u32 *)(a1 + 51620);
  *(u32 *)(a1 + 51608) = (((a2 >= 128) << 12) + 255 * *(u32 *)(a1 + 51608) + 128) >> 8;
  v7 = *(u32 *)(a1 + 34244);
  v8 = *(u32 *)(a1 + 37444);
  v9 = v7 < v8 && *(u32 *)(a1 + 35264) < v8;
  *(u8 *)(a1 + 34201) = v9;
  v11 = 1;
  if ( !v9 )
  {
    v10 = *(u32 *)(a1 + 37356);
    if ( v7 >= v10 || *(u32 *)(a1 + 35264) >= v10 )
      v11 = 0;
  }
  *(u8 *)(a1 + 34201) = v11;
  v13 = 1;
  if ( !v11 )
  {
    v12 = *(u32 *)(a1 + 37368);
    if ( v7 >= v12 || *(u32 *)(a1 + 35264) >= v12 )
      v13 = 0;
  }
  *(u8 *)(a1 + 34201) = v13;
  if ( a2 <= 32 )
  {
    v15 = *(u32 *)(a1 + 34208);
    if ( v15 <= 0 )
      goto LABEL_26;
    v16 = *(u32 *)(a1 + 34088);
    v17 = 2 * v15;
    v18 = v16 ^ g40A8F8(2 * v15, a1, v16, v16 >> 10);
    v19 = *(u32 *)(a1 + 34112);
    *(u32 *)(a1 + 34088) = v18;
    *(u32 *)(a1 + 34112) = v19 ^ g40A8F8(v17 + 1, a1, v19, v19 >> 10);
    v20 = 5;
    v21 = (int *)(a1 + 34156);
    do
    {
      v22 = *v21;
      *(v21 - 12) = *v21 ^ *(v21 - 13);
      *(v21 - 6) = v22 ^ *(v21 - 7);
      --v20;
      --v21;
    }
    while ( v20 > 0 );
    *(u32 *)(a1 + 34208) = 0;
    *(u32 *)(a1 + 34088) = 1727708290;
    *(u32 *)(a1 + 34112) = -1165225929;
  }
  else
  {
    v14 = *(u32 *)(a1 + 34208);
    *(u32 *)(a1 + 34088) ^= g40A8F8(2 * v14, a1, a2, *(u8 *)(a1 + 34088));
    *(u32 *)(a1 + 34112) ^= g40A8F8(2 * v14 + 1, a1, a2, *(u8 *)(a1 + 34112));
    *(u32 *)(a1 + 34208) = v14 + 1;
  }
  v4 = a2;
LABEL_26:
  if ( (u8)pwcm_byteB70[v4] <= 1u )
  {
    if ( *(u8 *)(a1 + 34200) )
    {
      v68 = v4;
      if ( v4 != 46 && v4 != 44 )
        v68 = 32;
      v33 = *(u32 *)(a1 + 33992);
      v34 = 2 * *(u32 *)(a1 + 34204);
      v35 = v33 ^ g40A922(2 * *(u8 *)(a1 + 34204), a1, v68, v33, v33 >> 10);
      v36 = *(u32 *)(a1 + 34016);
      *(u32 *)(a1 + 33992) = v35;
      *(u32 *)(a1 + 34016) = v36 ^ g40A922(v34 + 1, a1, v68, v36, v36 >> 10);
      v37 = 5;
      v38 = (int *)(a1 + 34156);
      do
      {
        v39 = *v38;
        *(v38 - 36) = *v38 ^ *(v38 - 37);
        *(v38 - 30) = v39 ^ *(v38 - 31);
        --v37;
        --v38;
      }
      while ( v37 > 0 );
      *(u32 *)(a1 + 34204) = 0;
      *(u32 *)(a1 + 33992) = 1058553888;
      *(u32 *)(a1 + 34016) = 683133097;
      *(u8 *)(a1 + 34200) = 0;
    }
    v30 = *(u32 *)(a1 + 34204);
    *(u32 *)(a1 + 34040) ^= g40A8F8(2 * v30, a1, a2, *(u8 *)(a1 + 34040));
    v31 = (u32 *)(a1 + 34064);
    v32 = g40A8F8(2 * v30 + 1, a1, a2, *(u8 *)(a1 + 34064));
  }
  else
  {
    if ( !*(u8 *)(a1 + 34200) )
    {
      v23 = *(u32 *)(a1 + 34040);
      v24 = 2 * *(u32 *)(a1 + 34204);
      v25 = v23 ^ g40A8F8(2 * *(u8 *)(a1 + 34204), a1, v23, v23 >> 10);
      v26 = *(u32 *)(a1 + 34064);
      *(u32 *)(a1 + 34040) = v25;
      *(u32 *)(a1 + 34064) = v26 ^ g40A8F8(v24 + 1, a1, v26, v26 >> 10);
      v27 = 5;
      v28 = (int *)(a1 + 34156);
      do
      {
        v29 = *v28;
        *(v28 - 24) = *v28 ^ *(v28 - 25);
        *(v28 - 18) = v29 ^ *(v28 - 19);
        --v27;
        --v28;
      }
      while ( v27 > 0 );
      *(u32 *)(a1 + 34204) = 0;
      v4 = a2;
      *(u32 *)(a1 + 34040) = 260149763;
      *(u32 *)(a1 + 34064) = 210897492;
      *(u8 *)(a1 + 34200) = 1;
    }
    v67 = v4;
    if ( (unsigned int)(v4 - 65) <= 0x19 )
      v67 = v4 + 32;
    v30 = *(u32 *)(a1 + 34204);
    *(u32 *)(a1 + 33992) ^= g40A8F8(2 * v30, a1, v67, *(u8 *)(a1 + 33992));
    v31 = (u32 *)(a1 + 34016);
    v32 = g40A8F8(2 * v30 + 1, a1, v67, *(u8 *)(a1 + 34016));
  }
  *v31 ^= v32;
  *(u32 *)(a1 + 34204) = v30 + 1;
  v69 = 56;
  v40 = a1 + 33588;
  do
  {
    *(u32 *)(v40 + 4) = *(u32 *)v40 ^ g40A8F8(v69, a1, a2, *(u8 *)v40);
    v41 = g40A8F8(v69 + 1, a1, a2, *(u8 *)(v40 + 256));
    v69 -= 2;
    *(u32 *)(v40 + 260) = *(u32 *)(v40 + 256) ^ v41;
    v40 -= 4;
  }
  while ( v69 > 2 );
  *(u32 *)(a1 + 33484) = *(u32 *)(a1 + 4 * (u8)a2 + 4);
  v42 = *(u32 *)(a1 + 51620);
  *(u32 *)(a1 + 33740) = *(u32 *)(a1 + 4 * (u8)a2 + 1028);
  *(u16 *)(a1 + 32800) = a2 | (*(u8 *)(a1 + 34213) << 8);
  *(u8 *)(hist - *(u32 *)(a1 + 51624) + v42) = a2;
  ++*(u32 *)(a1 + 51620);
  v43 = *(u32 *)(a1 + 51612);
  v44 = *(u32 *)(a1 + 51620);
  v45 = v43 + *(u32 *)(a1 + 51624);
  if ( v44 >= v45 )
    *(u32 *)(a1 + 51624) = v45;
  if ( (v44 & 0xC0000000) != 0 )
  {
    v46 = *(u32 *)(a1 + 51624);
    if ( v46 > v43 )
    {
      v47 = 0;
      for ( i = v46 - v43; v47 <= (int)*(u32 *)(a1 + 51628); ++v47 )
      {
        MemModel *mm = objs[v47];
        if ( mm->f13 )
        {
          int vk;
          for ( vk = 0; vk < (int)mm->f13; vk++ )
          {
            u32 *pp = (u32 *)(mm->entries + 6 * vk);
            if ( *pp >= i )
              *pp -= i;
            else
              *pp = 0;
          }
        }
      }
      v52 = (unsigned int *)(a1 + 34244);
      v71 = 256;
      do
      {
        v53 = v52;
        v54 = 8;
        do
        {
          if ( *v53 >= i )
            *v53 -= i;
          else
            *v53 = 0;
          v53 += 256;
          --v54;
        }
        while ( v54 );
        ++v52;
        --v71;
      }
      while ( v71 );
      v55 = *(u32 *)(a1 + 51612);
      *(u32 *)(a1 + 51620) -= i;
      *(u32 *)(a1 + 51624) = v55;
      *(u32 *)(a1 + 53072) = *(u32 *)(a1 + 53268) & (i + *(u32 *)(a1 + 53072));
    }
  }
  v56 = *(u32 *)(a1 + 33768) & *(u32 *)(a1 + 51628);
  v66 = *(u32 *)(a1 + 51620);
  v65 = *(u32 *)(a1 + 51624);
  *(u32 *)(a1 + 52664) = v56;
  v58 = g413113(objs[v56], v65, v66, (int *)(a1 + 51636));
  v59 = *(u32 *)(a1 + 52672);
  v60 = v58;
  *(u32 *)(a1 + 52660) = v58;
  if ( v59 && *(u8 *)(hist + v59) == a2 )
  {
    v61 = v59 + 1;
    v62 = ++*(u32 *)(a1 + 52668);
    *(u32 *)(a1 + 52672) = v61;
    if ( v62 > 255 )
      *(u32 *)(a1 + 52668) = 255;
    v63 = *(u32 *)(a1 + 51612);
    if ( v61 >= v63 )
      *(u32 *)(a1 + 52672) = v61 - v63;
  }
  else
  {
    *(u32 *)(a1 + 52672) = 0;
    *(u32 *)(a1 + 52668) = 0;
  }
  *(u8 *)(a1 + 52676) = v60 >= 8;
  result = 1;
  *(u32 *)(a1 + 32776) = 0;
  *(u32 *)(a1 + 32780) = 1;
  *(u32 *)(a1 + 32784) = 1;
  return result;
}




static int g4178CD(Pwcm *p)
{
  u8 *a1 = p->raw;
  u8 *hist = (u8 *)MPTR(p, 51616);
  Predictor *pr = (Predictor *)MPTR(p, 51564);
  MemModel **objs = (MemModel **)MPTR(p, 51632);
  u8 *mul = (u8 *)MPTR(p, 53336);
  int v2; 
  int v12; 
  int v15; 
  int v16; 
  int v17; 
  int v18; 
  int v19; 
  int v20; 
  int v21; 
  int v22; 
  int v23; 
  int v24; 
  int v25; 
  int v26; 
  int v27; 
  int v28; 
  int v29; 
  int v30; 
  int v31; 
  int v32; 
  int v33; 
  MemModel *v34; 
  unsigned int v35; 
  int v36; 
  unsigned int v37; 
  unsigned int v38; 
  u8 *v39; 
  int v40; 
  int v41; 
  int v43; 
  int v44; 
  int v45; 
  int v46; 
  int v47; 
  int v48; 
  int v49; 
  int v50; 
  int v52; 
  int v53; 
  int v54; 
  unsigned int v55; 
  int v56; 
  u8 *v57; 
  char v58; 
  unsigned int v59; 
  int v60; 
  char v61; 
  int v62; 
  unsigned int v63; 
  int v64; 
  u8 v65; 
  int v66; 
  int v67; 
  unsigned int v68; 
  int v69; 
  u8 v70; 
  unsigned int v71; 
  int v72; 
  u8 v73; 
  unsigned int v74; 
  int v75; 
  u8 v76; 
  int v77; 
  int v78; 
  int v79; 
  int v80; 
  int v81; 
  int v82; 
  int v83; 
  int v84; 
  int v85; 
  int v86; 
  int v87; 
  int v88; 
  int v89; 
  int v90; 
  unsigned int v91; 
  int v92; 
  int v93; 
  int v94; 
  int v95; 
  int v96; 
  int v97; 
  int v98; 
  int v99; 
  u8 *v100; 
  u8 *v101; 
  int v102; 
  u8 *v103; 
  u8 *v104; 
  int v105; 
  int v106; 
  int v109; 
  int v110; 
  int *v111; 
  int *v112; 
  int *v113; 
  int *v114; 
  int *v115; 
  int v116; 
  short v117; 
  int v118; 
  int v119; 
  int v120; 
  int v121; 
  int v122; 
  int v123; 
  int v124; 
  int v125; 
  int v126; 
  int v127; 
  int v128; 
  int v129; 
  int v130; 
  int v131; 
  int v132; 
  int v133; 
  int v134; 
  int v135; 
  int v136; 
  int v137; 
  int v138; 
  u16 v139; 
  u8 v140; 
  u8 v141; 

  v130 = 0;
  if ( *(int *)(a1 + 32796) > 0 )
  {
    for ( v130 = 0; v130 < (int)*(u32 *)(a1 + 32796); v130++ )
      g4128A1((ContextMap *)MPTR(p, 32848 + 4 * v130), pr,
              (int)*(u32 *)(a1 + 32780), (int)*(u32 *)(a1 + 32776));
  }
  g4128A1((ContextMap *)MPTR(p, 33476), pr, (int)*(u32 *)(a1 + 32780), (int)*(u32 *)(a1 + 32776));
  g4128A1((ContextMap *)MPTR(p, 33472), pr, (int)*(u32 *)(a1 + 32780), (int)*(u32 *)(a1 + 32776));
  v2 = 0;
  pred_append(pr, 0);
  if ( *(int *)(a1 + 33104) > 0 )
  {
    for ( v2 = 0; v2 < (int)*(u32 *)(a1 + 33104); v2++ )
    {
      g4127FF((ContextMap *)MPTR(p, 33108 + 4 * v2), pr,
              (int)*(u32 *)(a1 + 32780), (int)*(u32 *)(a1 + 32776));
      if ( !*(u8 *)(a1 + 34201) )
      {
        pr->inputs[pr->count - 1] >>= 1;
        pr->inputs[pr->count - 2] >>= 1;
      }
    }
  }
  v131 = 0;
  if ( *(int *)(a1 + 33236) > 0 )
  {
    for ( v131 = 0; v131 < (int)*(u32 *)(a1 + 33236); v131++ )
    {
      v110 = *(u32 *)(a1 + 32776);
      v109 = *(u32 *)(a1 + 32780);
      if ( v131 <= 16 )
        g4127FF((ContextMap *)MPTR(p, 33240 + 4 * v131), pr, (int)v109, (int)v110);
      else
        g41296E((ContextMap *)MPTR(p, 33240 + 4 * v131), pr, (int)v109, (int)v110);
      if ( *(u8 *)(a1 + 34201) )
      {
        pr->inputs[pr->count - 1] >>= 1;
        pr->inputs[pr->count - 2] >>= 1;
      }
    }
  }
  v132 = 0;
  if ( *(int *)(a1 + 33436) > 0 )
  {
    for ( v132 = 0; v132 < (int)*(u32 *)(a1 + 33436); v132++ )
      g412D80(pr, (int)*(u32 *)(a1 + 32780),
              (Coder2 *)MPTR(p, 33440 + 4 * v132));
  }
  v12 = 0;
  if ( *(int *)(a1 + 33368) > 0 )
  {
    for ( v12 = 0; v12 < (int)*(u32 *)(a1 + 33368); v12++ )
    {
      g412787((ContextMap *)MPTR(p, 33372 + 4 * v12),
              (int)*(u32 *)(a1 + 32780), pr, (int)*(u32 *)(a1 + 32776));
      if ( *(u8 *)(a1 + 34201) )
        pr->inputs[pr->count - 1] >>= 1;
    }
  }
  if ( *(int *)(a1 + 52912) > 0 )
  {
    v15 = *(u32 *)(a1 + 32776);
    v16 = (u8)(*(u32 *)(a1 + 32784) << (8 - v15));
    v17 = 1 << (7 - v15);
    v18 = v16 - *(u32 *)(a1 + 53052);
    v126 = v17 + v18;
    v119 = 2 * v17;
    v111 = (int *)MPTR(p, 53076 + 4 * *(u32 *)(a1 + 53048));
    v122 = v18;
    v133 = g40FAC8(v17 + v18, v18 + 2 * v17, v111);
    v19 = g40FAC8(v122, v126, v111);
    pred_append(pr, (signed short)g_inv_sig[(v133 << 12) / (v133 + v19)]);
    v20 = v16 - *(u32 *)(a1 + 53056);
    v112 = (int *)MPTR(p, 53088 + 4 * *(u32 *)(a1 + 53048));
    v123 = v20;
    v127 = v17 + v20;
    v134 = g40FAC8(v17 + v20, v20 + 2 * v17, v112);
    v21 = g40FAC8(v123, v127, v112);
    pred_append(pr, (signed short)g_inv_sig[(v134 << 12) / (v134 + v21)]);
    v22 = v16 - *(u32 *)(a1 + 53060);
    v113 = (int *)MPTR(p, 53100 + 4 * *(u32 *)(a1 + 53048));
    v124 = v22;
    v128 = v17 + v22;
    v135 = g40FAC8(v17 + v22, v22 + 2 * v17, v113);
    v23 = g40FAC8(v124, v128, v113);
    pred_append(pr, (signed short)g_inv_sig[(v135 << 12) / (v135 + v23)]);
    v24 = v16 - *(u32 *)(a1 + 53064);
    v114 = (int *)MPTR(p, 53112 + 4 * *(u32 *)(a1 + 53048));
    v125 = v24;
    v129 = v17 + v24;
    v136 = g40FAC8(v17 + v24, v24 + 2 * v17, v114);
    v25 = g40FAC8(v125, v129, v114);
    pred_append(pr, (signed short)g_inv_sig[(v136 << 12) / (v136 + v25)]);
    v26 = v16 - *(u32 *)(a1 + 53068);
    v27 = v26 + v17;
    v115 = (int *)MPTR(p, 53124 + 4 * (*(u32 *)(a1 + 53048) + 4 * *(u32 *)(a1 + 53300)));
    v137 = g40FAC8(v27, v119 + v26, v115);
    v28 = g40FAC8(v26, v27, v115);
    pred_append(pr, (signed short)g_inv_sig[(v137 << 12) / (v137 + v28)]);
  }
  v29 = *(u32 *)(a1 + 52668);
  if ( v29 >= 8
    && (v30 = *(u32 *)(a1 + 32776), (*(u32 *)(a1 + 53056) + 256) >> (8 - v30) == *(u32 *)(a1 + 32784)) )
  {
    v31 = *(u32 *)(a1 + 52668);
    if ( v29 > 32 )
      v31 = ((v29 - 32) >> 4) + 32;
    if ( v31 > 64 )
      v31 = 64;
    v32 = 2 * (((int)hist[*(u32 *)(a1 + 52672)] >> (7 - v30)) & 1) - 1;
    pred_append(pr, 8 * v32 * (u8)g_byte_edb0[*(u16 *)(a1 + 52668)]);
    pred_append(pr, 32 * v31 * v32);
  }
  else
  {
    pred_append(pr, 0);
    pred_append(pr, 0);
  }
  v33 = *(u32 *)(a1 + 52660);
  if ( v33 < 8 )
  {
    pred_append(pr, 0);
    pred_append(pr, 0);
  }
  else
  {
    v34 = objs[*(u32 *)(a1 + 52664)];
    v35 = mem143(v34, *(u32 *)(a1 + 4 * v33 + 51636) + 1) - *(u32 *)(a1 + 51624);
    v36 = mem143(v34, *(u32 *)(a1 + 51640) + 1);
    v37 = *(u32 *)(a1 + 51612);
    v38 = v36 - *(u32 *)(a1 + 51624);
    if ( v35 >= v37 || v38 >= v37 )
    {
      pred_append(pr, 0);
      pred_append(pr, 0);
      *(u8 *)(a1 + 52676) = 0;
    }
    else
    {
      v39 = hist;
      v40 = *(u8 *)(v39 + v35);
      v116 = *(u8 *)(v39 + v38);
      v41 = *(u32 *)(a1 + 32776);
      v120 = v40;
      if ( (v40 + 256) >> (8 - v41) == *(u32 *)(a1 + 32784) )
      {
        v43 = 2 * ((v40 >> (7 - v41)) & 1) - 1;
        pred_append(pr, 8 * v43 * (u8)g_byte_edb0[*(u16 *)(a1 + 52660)]);
        v44 = *(u32 *)(a1 + 52660);
        if ( v44 > 32 )
          v44 = 32;
        pred_append(pr, 32 * (v43 * v44 + 2 * (v120 == v116)));
      }
      else
      {
        *(u8 *)(a1 + 52676) = 0;
        pred_append(pr, 0);
        pred_append(pr, 0);
      }
      if ( !*(u32 *)(a1 + 52672) )
      {
        *(u32 *)(a1 + 52672) = v35;
        *(u32 *)(a1 + 52668) = *(u32 *)(a1 + 52660);
      }
    }
  }
  if ( *(u8 *)(a1 + 52869) )
    goto LABEL_63;
  v45 = *(u32 *)(a1 + 52872);
  if ( *(u8 *)(a1 + 52870) )
    v46 = *(u8 *)(v45 + a1 + 52741);
  else
    v46 = *(u8 *)(v45 + a1 + 52805);
  v47 = *(u32 *)(a1 + 32776);
  v48 = (v46 + 256) >> (8 - v47);
  v49 = *(u32 *)(a1 + 32784);
  if ( v48 != v49 )
  {
    if ( v48 <= v49 )
      --*(u32 *)(a1 + 52892);
    else
      ++*(u32 *)(a1 + 52892);
    *(u8 *)(a1 + 52869) = 1;
LABEL_63:
    pred_append(pr, 0);
    goto LABEL_64;
  }
  v50 = ((v46 >> (7 - v47)) & 1) == 0;
  if ( v50 )
  {
    if ( *(int *)(a1 + 52892) <= 0 )
      pred_append(pr, -5000);
    else
      pred_append(pr, -128);
  }
  else if ( *(int *)(a1 + 52892) <= 0 )
  {
    pred_append(pr, 128);
  }
  else
  {
    pred_append(pr, 5000);
  }
LABEL_64:
  v52 = *(u32 *)(a1 + 51620) - *(u32 *)(a1 + 51624);
  v53 = 2 * *(u32 *)(a1 + 52896);
  v54 = v52 - v53;
  if ( v52 - v53 - 1 >= 0 )
  {
    v57 = hist;
    v58 = *(u8 *)(v57 - v53 + v52 - 1);
  }
  else
  {
    v55 = *(u32 *)(a1 + 51612);
    if ( v54 - 1 < v55 )
      v56 = v55 - v53 + v52 - 1;
    else
      v56 = 0;
    v57 = hist;
    v58 = *(u8 *)(v56 + v57);
  }
  v139 = (u16)((u8)v58 << 8);
  if ( v54 >= 0 )
  {
    v61 = *(u8 *)(v57 - v53 + v52);
  }
  else
  {
    v59 = *(u32 *)(a1 + 51612);
    if ( v54 < v59 )
      v60 = v52 + v59 - v53;
    else
      v60 = 0;
    v61 = *(u8 *)(v60 + v57);
  }
  v62 = v54 + 1;
  v139 = (u16)((v139 & 0xFF00) | (u8)v61);
  if ( v62 >= 0 )
  {
    v65 = *(u8 *)(v57 - v53 + v52 + 1);
  }
  else
  {
    v63 = *(u32 *)(a1 + 51612);
    if ( v62 < v63 )
      v64 = v63 - v53 + v52 + 1;
    else
      v64 = 0;
    v65 = *(u8 *)(v64 + v57);
  }
  v66 = v52 - *(u32 *)(a1 + 52896);
  v67 = v65 | (v139 << 8);
  if ( v66 - 1 >= 0 )
  {
    v70 = *(u8 *)(v57 - *(u32 *)(a1 + 52896) + v52 - 1);
  }
  else
  {
    v68 = *(u32 *)(a1 + 51612);
    if ( v66 - 1 < v68 )
      v69 = v68 - *(u32 *)(a1 + 52896) + v52 - 1;
    else
      v69 = 0;
    v70 = *(u8 *)(v69 + v57);
  }
  v140 = v70;
  if ( v66 >= 0 )
  {
    v73 = *(u8 *)(v57 - *(u32 *)(a1 + 52896) + v52);
  }
  else
  {
    v71 = *(u32 *)(a1 + 51612);
    if ( v66 < v71 )
      v72 = v52 + v71 - *(u32 *)(a1 + 52896);
    else
      v72 = 0;
    v73 = *(u8 *)(v72 + v57);
  }
  v141 = v73;
  if ( v66 + 1 >= 0 )
  {
    v76 = *(u8 *)(v57 - *(u32 *)(a1 + 52896) + v52 + 1);
  }
  else
  {
    v74 = *(u32 *)(a1 + 51612);
    if ( v66 + 1 < v74 )
      v75 = v74 - *(u32 *)(a1 + 52896) + v52 + 1;
    else
      v75 = 0;
    v76 = *(u8 *)(v75 + v57);
  }
  v77 = v76 | ((v141 | (v140 << 8)) << 8);
  if ( *(int *)(a1 + 52896) <= 3 )
  {
    v79 = (u8)*(u16 *)(a1 + 32800);
    *(u32 *)(a1 + 53320) = *(u16 *)(a1 + 32800) + 65600;
    *(u32 *)(a1 + 53324) = v79 + 131136;
  }
  else
  {
    v117 = *(u16 *)(a1 + 32800);
    v78 = 14 - *(u32 *)(a1 + 32776);
    *(u32 *)(a1 + 53320) = (v117 & 0xF) | (16 * ((v77 >> (12 - *(u32 *)(a1 + 32776))) & 0x7F)) | (((v67 >> (13 - *(u32 *)(a1 + 32776))) & 0x1F) << 11);
    *(u32 *)(a1 + 53324) = ((v117 & 3) | (4 * ((v77 >> v78) & 7)) | (32 * ((v67 >> v78) & 1))) + 0x10000;
  }
  v80 = *(short *)(a1 + 2 * *(u8 *)(mul + *(u32 *)(a1 + 53324)) + 50630) >> 3;
  pred_append(pr, (signed short)g_inv_sig[v80]);
  pred_append(pr, (v80 - 2048) >> 1);
  pred_append(pr,
    g_word7[*(u8 *)(mul + *(u32 *)(a1 + 53324))]);
  v81 = *(short *)(a1 + 2 * *(u8 *)(mul + *(u32 *)(a1 + 53320)) + 50630) >> 3;
  pred_append(pr, (signed short)g_inv_sig[v81]);
  pred_append(pr, (v81 - 2048) >> 1);
  pred_append(pr,
    g_word7[*(u8 *)(mul + *(u32 *)(a1 + 53320))]);
  pr->idx[0] = (*(u8 *)(a1 + 34212) >> 4) | (*(u8 *)(a1 + 34214) >> 5 << 8) | (16 * (*(u8 *)(a1 + 34213) >> 4));
  v82 = *(u32 *)(a1 + 32776);
  v83 = *(u32 *)(a1 + 32784);
  if ( v82 >= 5 )
    v83 >>= v82 - 4;
  if ( *(u8 *)(a1 + 34201) )
    v84 = (v83 << 6) | (u8)pwcm_byteB70[*(u8 *)(a1 + 34212)] | (16
                                                                                       * (u8)pwcm_byteB70[*(u8 *)(a1 + 34214)]) | (4 * (u8)pwcm_byteB70[*(u8 *)(a1 + 34213)]) | 0x400;
  else
    v84 = (4 * *(u32 *)(a1 + 32784)) | (*(u8 *)(a1 + 34212) >> 6);
  pr->idx[1] = v84 + pr->nctx;
  v85 = *(u32 *)(a1 + 32776);
  v86 = *(u32 *)(a1 + 32784);
  if ( v85 > 3 )
    v86 >>= v85 - 3;
  v87 = 0;
  if ( *(u8 *)(a1 + 52676) )
  {
    v87 = *(int *)(a1 + 52660) >> 4;
    if ( v87 <= *(int *)(a1 + 52668) >> 4 )
      v87 = *(int *)(a1 + 52668) >> 4;
    if ( v87 > 3 )
      v87 = 3;
  }
  v88 = v87 << 7;
  if ( *(int *)(a1 + 52912) <= 0 )
    v89 = *(u8 *)(a1 + 34201);
  else
    v89 = *(u32 *)(a1 + 53048);
  pr->idx[2] = ((8 * v86) | v88 | (v89 << 9) | (*(u8 *)(a1 + 34212) >> 5))
                                            + 2 * pr->nctx;
  pr->idx[3] = *(u32 *)(a1 + 53312)
                                            + 3 * pr->nctx
                                            + 16
                                            * ((*(u8 *)(a1 + 34212) >> 5)
                                             + 8 * (*(u8 *)(a1 + 34212) == *(u8 *)(a1 + 34213)));
  v118 = g4123C7(pr);
  v90 = pr->count;
  if ( v90 > *(u32 *)(a1 + 53316) )
    *(u32 *)(a1 + 53316) = v90;
  v91 = *(u8 *)(a1 + 34212);
  v92 = *(u32 *)(a1 + 32784);
  v93 = (4 * v92) | (v91 >> 6);
  v94 = *(u32 *)(a1 + 32776);
  *(u32 *)(a1 + 51540) = v93;
  if ( v94 > 3 )
    v92 >>= v94 - 3;
  v95 = (v91 >> 5) | (*(u8 *)(a1 + 34214) >> 6 << 6) | (8 * (*(u8 *)(a1 + 34213) >> 5));
  v96 = *(u16 *)(a1 + 32800) & 0xFFF;
  *(u32 *)(a1 + 51548) = v96;
  v97 = (v92 << 8) | v95;
  *(u32 *)(a1 + 51544) = v97;
  v98 = *(u16 *)(a1 + 2 * v118 + 42436);
  *(u32 *)(a1 + 51556) = v98;
  *(int *)(a1 + 51556) >>= 5;
  v138 = v96;
  *(u32 *)(a1 + 51560) = v98 & 0x1F;
  v121 = *(u32 *)(a1 + 51560);
  v99 = *(u32 *)(a1 + 51556);
  *(u32 *)(a1 + 51584) = ((32 - v121) * (*(u16 *)((u16 *)MPTR(p, 51144 + 4 * v99) + v93) >> 4)
                           + v121 * (*(u16 *)((u16 *)MPTR(p, 51148 + 4 * v99) + v93) >> 4)
                           + 16) >> 5;
  v97 *= 2;
  v100 = (u8 *)(v97 + (u8 *)MPTR(p, 51276 + 4 * v99));
  v101 = (u8 *)(v97 + (u8 *)MPTR(p, 51280 + 4 * v99));
  *(u32 *)(a1 + 51588) = ((32 - v121) * (((*v100 << 18) + 4096) / ((v100[1] << 6) + 2))
                           + v121 * (((*v101 << 18) + 4096) / ((v101[1] << 6) + 2))
                           + 16) >> 5;
  v102 = *(u32 *)(a1 + 51556);
  v103 = (u8 *)(2 * v138 + (u8 *)MPTR(p, 51408 + 4 * v102));
  v104 = (u8 *)(2 * v138 + (u8 *)MPTR(p, 51412 + 4 * v102));
  v105 = *(u32 *)(a1 + 51580);
  *(u32 *)(a1 + 51592) = (v121 * (((*v104 << 18) + 4096) / ((v104[1] << 6) + 2))
                           + (32 - v121) * (((*v103 << 18) + 4096) / ((v103[1] << 6) + 2))
                           + 16) >> 5;
  *(u32 *)(a1 + 51596) = v118;
  v106 = (*(u32 *)(a1 + 51592) * *(u32 *)(a1 + 51576)
        + *(u32 *)(a1 + 51588) * *(u32 *)(a1 + 51572)
        + v118 * v105
        + *(u32 *)(a1 + 51584) * *(u32 *)(a1 + 51568)
        + 0x10000) >> 17;
  *(u32 *)(a1 + 51600) = v106;
  { int t = v106 + (v106 == 0); return 4096 - t + (t == 4096 ? 1 : 0); }
}






#define PWCM_UPD_TRANS(o, rec, key, bit) do { \
    u8 st_ = (rec)[key]; \
    (rec)[key] = (o)->trans[2 * (int)st_ + (bit)]; \
} while (0)

PWCM_INLINE void pwcm_upd_nocm_nomask(CtxBase *o, int key, int bit)
{
    u8 *rec = o->rec;
    if (rec) PWCM_UPD_TRANS(o, rec, key, bit);
}

PWCM_INLINE void pwcm_upd_nocm_mask(CtxBase *o, int key, int bit)
{
    u8 *rec = o->rec;
    if (rec) {
        int v8;
        PWCM_UPD_TRANS(o, rec, key, bit);
        v8 = bit | (2 * key);
        o->f4 = v8;
        rec[0] = g_mask_next[((v8 & 0xF) << 8) | rec[0]];
    } else {
        o->f4 = bit | (2 * key);
    }
}

PWCM_INLINE void pwcm_upd_cm_nomask(CtxBase *o, int key, int bit)
{
    u8 *rec = o->rec;
    if (rec) {
        if (o->cmflag) {
            short *v5 = &o->probs[rec[key]];
            int old = (u16)*v5;
            int d = (bit << 15) - old;
            *v5 = (short)(old + (d >> 7));
            o->cmflag = 0;
        }
        PWCM_UPD_TRANS(o, rec, key, bit);
    }
}

PWCM_INLINE void pwcm_upd_cm_mask(CtxBase *o, int key, int bit)
{
    u8 *rec = o->rec;
    if (rec) {
        int v8;
        if (o->cmflag) {
            short *v5 = &o->probs[rec[key]];
            int oldp = (u16)*v5;
            int d = (bit << 15) - oldp;
            *v5 = (short)(oldp + (d >> 7));
            o->cmflag = 0;
        }
        PWCM_UPD_TRANS(o, rec, key, bit);
        v8 = bit | (2 * key);
        o->f4 = v8;
        rec[0] = g_mask_next[((v8 & 0xF) << 8) | rec[0]];
    } else {
        o->f4 = bit | (2 * key);
    }
}

PWCM_INLINE void pwcm_update_group(Pwcm *p, u32 base, int count, int key, int bit,
                                   int bitpos, int cm_from)
{
    int i;
    void **ptrs = p->mpool + (base >> 2);
    if ((bitpos & 3) == 3) {
        for (i = 0; i < count; i++)
            g412AC2((ContextMap *)ptrs[i], key, bit, bitpos);
    } else if (key & 8) {
        for (i = 0; i < cm_from; i++)
            pwcm_upd_nocm_mask(&((ContextMap *)ptrs[i])->b, key, bit);
        for (; i < count; i++)
            pwcm_upd_cm_mask(&((ContextMap *)ptrs[i])->b, key, bit);
    } else {
        for (i = 0; i < cm_from; i++)
            pwcm_upd_nocm_nomask(&((ContextMap *)ptrs[i])->b, key, bit);
        for (; i < count; i++)
            pwcm_upd_cm_nomask(&((ContextMap *)ptrs[i])->b, key, bit);
    }
}

PWCM_INLINE void pwcm_update_coders(Pwcm *p, u32 base, int count, int key, int bit, int bitpos)
{
    int i;
    if ((bitpos & 3) == 3) {
        for (i = 0; i < count; i++)
            g412E29((Coder2 *)MPTR(p, base + 4u * (u32)i), bit, key, bitpos);
    } else {
        for (i = 0; i < count; i++) {
            Coder2 *co = (Coder2 *)MPTR(p, base + 4u * (u32)i);
            g412DD6(co, bit, key);
        }
    }
}

static int g4185E0(Pwcm *p, int a2)
{
  u8 *a1 = p->raw;
  Predictor *pr = (Predictor *)MPTR(p, 51564);
  u8 *mul = (u8 *)MPTR(p, 53336);
  u16 *v2; 
  u16 *v3; 
  int v4; 
  int v5; 
  int v6; 
  int *v7; 
  int v8; 
  int v9; 
  int i; 
  int v11; 
  int *v12; 
  int *v13; 
  int v14; 
  int v15; 
  int j; 
  int v17; 
  int v18; 
  int *v19; 
  int v20; 
  int *v21; 
  u16 *v27; 
  u8 *v28; 
  u16 *v29; 
  u8 *v30; 
  int v31; 
  int result; 
  int v33; 
  int v34[4]; 
  int v35; 
  int v36; 

  v2 = (u16 *)((u16 *)MPTR(p, 51144 + 4 * *(u32 *)(a1 + 51556)) + *(u32 *)(a1 + 51540));
  *v2 += ((a2 << 16) - (u16)*v2) >> 6;
  v3 = (u16 *)((u16 *)MPTR(p, 51148 + 4 * *(u32 *)(a1 + 51556)) + *(u32 *)(a1 + 51540));
  *v3 += ((a2 << 16) - (u16)*v3) >> 6;
  g412104((u8 *)((u8 *)MPTR(p, 51276 + 4 * *(u32 *)(a1 + 51556)) + 2 * *(u32 *)(a1 + 51544)), a2);
  g412104((u8 *)((u8 *)MPTR(p, 51280 + 4 * *(u32 *)(a1 + 51556)) + 2 * *(u32 *)(a1 + 51544)), a2);
  v4 = *(u32 *)(a1 + 51556);
  if ( v4 > 0 )
    g412104((u8 *)((u8 *)MPTR(p, 51272 + 4 * v4) + 2 * *(u32 *)(a1 + 51544)), a2);
  g412104((u8 *)((u8 *)MPTR(p, 51408 + 4 * *(u32 *)(a1 + 51556)) + 2 * *(u32 *)(a1 + 51548)), a2);
  g412104((u8 *)((u8 *)MPTR(p, 51412 + 4 * *(u32 *)(a1 + 51556)) + 2 * *(u32 *)(a1 + 51548)), a2);
  v5 = *(u32 *)(a1 + 51556);
  if ( v5 < 31 )
    g412104((u8 *)((u8 *)MPTR(p, 51284 + 4 * v5) + 2 * *(u32 *)(a1 + 51544)), a2);
  v6 = (a2 << 12) - *(u32 *)(a1 + 51600);
  v35 = 0;
  memset(v34, 0, sizeof(v34));
  v36 = 0;
  v7 = (int *)(a1 + 51584);
  do
  {
    v8 = (v6 * *v7 + 4096) >> 13;
    v34[v36] += v8;
    v9 = v8 / 3;
    for ( i = 0; i < 4; ++i )
    {
      if ( v36 != i )
        v34[i] -= v9;
    }
    ++v36;
    ++v7;
  }
  while ( v36 < 4 );
  v11 = 0;
  v12 = (int *)(a1 + 51568);
  do
  {
    v13 = &v34[v11];
    v14 = *v13 + *v12 - 256;
    if ( v14 < 0 )
    {
      *v13 -= v14;
      v15 = v14 / 3;
      for ( j = 0; j < 4; ++j )
      {
        if ( v11 != j )
          v34[j] += v15;
      }
    }
    ++v11;
    ++v12;
  }
  while ( v11 < 4 );
  v17 = v35;
  v18 = 0;
  v19 = (int *)(a1 + 51568);
  do
  {
    *v19 += v34[v18];
    v17 += *v19;
    ++v18;
    ++v19;
  }
  while ( v18 < 4 );
  v20 = v17 - 0x20000;
  if ( v17 != 0x20000 )
  {
    v21 = (int *)(a1 + 4 * ((*(int *)(a1 + 51604) >> 3) & 3) + 51568);
    *v21 -= v20;
    *(u32 *)(a1 + 51604) = 1664525 * *(u32 *)(a1 + 51604) + 1013904223;
  }
  g41249F(pr, a2);
  v36 = 0;
  if ( *(int *)(a1 + 32796) > 0 )
  {
    pwcm_update_group(p, 32848u, (int)*(u32 *)(a1 + 32796),
                      (int)*(u32 *)(a1 + 32780), a2, (int)*(u32 *)(a1 + 32776), 0);
  }
  {
    int key_ = (int)*(u32 *)(a1 + 32780);
    ContextMap *cm_ = (ContextMap *)MPTR(p, 33476);
    if (key_ & 8) pwcm_upd_cm_mask(&cm_->b, key_, a2);
    else pwcm_upd_cm_nomask(&cm_->b, key_, a2);
    cm_ = (ContextMap *)MPTR(p, 33472);
    if (key_ & 8) pwcm_upd_cm_mask(&cm_->b, key_, a2);
    else pwcm_upd_cm_nomask(&cm_->b, key_, a2);
  }
  v36 = 0;
  if ( *(int *)(a1 + 33104) > 0 )
  {
    pwcm_update_group(p, 33108u, (int)*(u32 *)(a1 + 33104),
                      (int)*(u32 *)(a1 + 32780), a2, (int)*(u32 *)(a1 + 32776),
                      (int)*(u32 *)(a1 + 33104));
  }
  v36 = 0;
  if ( *(int *)(a1 + 33236) > 0 )
  {
    int cnt_ = (int)*(u32 *)(a1 + 33236);
    pwcm_update_group(p, 33240u, cnt_,
                      (int)*(u32 *)(a1 + 32780), a2, (int)*(u32 *)(a1 + 32776),
                      cnt_ < 17 ? cnt_ : 17);
  }
  v36 = 0;
  if ( *(int *)(a1 + 33436) > 0 )
  {
    pwcm_update_coders(p, 33440u, (int)*(u32 *)(a1 + 33436),
                       (int)*(u32 *)(a1 + 32780), a2, (int)*(u32 *)(a1 + 32776));
  }
  v36 = 0;
  if ( *(int *)(a1 + 33368) > 0 )
  {
    pwcm_update_group(p, 33372u, (int)*(u32 *)(a1 + 33368),
                      (int)*(u32 *)(a1 + 32780), a2, (int)*(u32 *)(a1 + 32776),
                      (int)*(u32 *)(a1 + 33368));
  }
  v27 = (u16 *)(a1 + 2 * mul[*(u32 *)(a1 + 53320)] + 50630);
  *v27 += ((a2 << 15) - (u16)*v27) >> 7;
  v28 = (u8 *)(mul + *(u32 *)(a1 + 53320));
  *v28 = pwcm_byte970[2 * (u8)*v28 + a2];
  v29 = (u16 *)(a1 + 2 * mul[*(u32 *)(a1 + 53324)] + 50630);
  *v29 += ((a2 << 15) - (u16)*v29) >> 7;
  v30 = (u8 *)(*(u32 *)(a1 + 53324) + mul);
  *v30 = pwcm_byte970[2 * (u8)*v30 + a2];
  v31 = *(u32 *)(a1 + 32780);
  *(u32 *)(a1 + 32784) = a2 | (2 * *(u32 *)(a1 + 32784));
  result = a2 | (2 * v31);
  *(u16 *)(a1 + 32800) = a2 | (2 * *(u16 *)(a1 + 32800));
  v33 = ++*(u32 *)(a1 + 32776) == 4;
  *(u32 *)(a1 + 32780) = result;
  if ( v33 )
  {
    ((ContextMap *)MPTR(p, 33476))->b.rec = (u8 *)MPTR(p, 32808)
        + 16 * (*(u8 *)(a1 + 34212) + (((result & 0xF) + 1) << 8));
    ((ContextMap *)MPTR(p, 33472))->b.rec = (u8 *)MPTR(p, 32804)
        + 16 * ((*(u32 *)(a1 + 32780) & 0xF) + 1);
    result = 0;
    *(u32 *)(a1 + 32780) = 1;
  }
  return result;
}




static int g415A99(Pwcm *p)
{
  u8 *a1 = p->raw;
  size_t hist = (size_t)MPTR(p, 51616);
  u32 *arr84 = (u32 *)MPTR(p, 53284);
  u32 *arr88 = (u32 *)MPTR(p, 53288);
  u32 *arr92 = (u32 *)MPTR(p, 53292);
  u32 *sumarr = (u32 *)MPTR(p, 53304);
  u32 *cntarr = (u32 *)MPTR(p, 53308);
  int v1; 
  int v2; 
  int v3; 
  unsigned int v4; 
  unsigned int v5; 
  u8 v6; 
  int v7; 
  int v8; 
  u8 v9; 
  int v10; 
  int v11; 
  int v12; 
  int v14; 
  int v15; 
  int v16; 
  u8 v17; 
  int v18; 
  int v19; 
  int v20; 
  int v21; 
  int v22; 
  int v23; 
  int v24; 
  int v25; 
  int v26; 
  int v27; 
  int v28; 
  int v29; 
  int v30; 
  int v31; 
  int v32; 
  int v33; 
  int v34; 
  int v35; 
  int v36; 
  int v37; 
  int v38; 
  int v39; 
  int v40; 
  int v41; 
  int v42; 
  int v43; 
  int v44; 
  int v45; 
  int v46; 
  int v47; 
  int v48; 
  int v49; 
  int v50; 
  int v51; 
  int *v52; 
  u16 *v53; 
  int v54; 
  int v55; 
  int v56; 
  int v57; 
  int v58; 
  int v59; 
  int v60; 
  u8 v61; 
  u8 v62; 
  int v63; 
  int v64; 
  int v65; 
  int v66; 
  int v67; 
  int v68; 
  int v69; 
  int v70; 
  int v71; 
  u32 *v72; 
  int v73; 
  int v74; 
  int v75; 
  int v76; 
  int v77; 
  int v78; 
  unsigned int v79; 
  unsigned int v80; 
  size_t v81; 
  u8 v82; 
  unsigned int v83; 
  unsigned int v84; 
  u8 v85; 
  int v86; 
  int v87; 
  unsigned int v88; 
  int v89; 
  size_t v90; 
  u8 v91; 
  int v92; 
  unsigned int v93; 
  unsigned int v94; 
  u8 v95; 
  unsigned int v96; 
  int v97; 
  u8 v98; 
  unsigned int v99; 
  unsigned int v100; 
  u8 v101; 
  int v102; 
  int v103; 
  unsigned int v104; 
  int v105; 
  size_t v106; 
  u8 v107; 
  int v108; 
  unsigned int v109; 
  int v110; 
  u8 v111; 
  unsigned int v112; 
  unsigned int v113; 
  u8 v114; 
  unsigned int v115; 
  int v116; 
  u8 v117; 
  unsigned int v118; 
  int v119; 
  u8 v120; 
  unsigned int v121; 
  unsigned int v122; 
  u8 v123; 
  int v124; 
  int v125; 
  unsigned int v126; 
  int v127; 
  size_t v128; 
  u8 v129; 
  unsigned int v130; 
  int v131; 
  u8 v132; 
  unsigned int v133; 
  int v134; 
  u8 v135; 
  unsigned int v136; 
  unsigned int v137; 
  u8 v138; 
  unsigned int v139; 
  int v140; 
  u8 v141; 
  unsigned int v142; 
  int v143; 
  u8 v144; 
  unsigned int v145; 
  int v146; 
  u8 v147; 
  unsigned int v148; 
  unsigned int v149; 
  u8 v150; 
  int v151; 
  unsigned int v152; 
  unsigned int v153; 
  u8 v154; 
  unsigned int v155; 
  int v156; 
  u8 v157; 
  unsigned int v158; 
  unsigned int v159; 
  u8 v160; 
  unsigned int v161; 
  int v162; 
  u8 v163; 
  int v164; 
  int v165; 
  int v166; 
  unsigned int v167; 
  unsigned int v168; 
  size_t v169; 
  u8 v170; 
  unsigned int v171; 
  unsigned int v172; 
  u8 v173; 
  unsigned int v174; 
  unsigned int v175; 
  u8 v176; 
  unsigned int v177; 
  unsigned int v178; 
  u8 v179; 
  int v180; 
  int v181; 
  int v182; 
  unsigned int v183; 
  unsigned int v184; 
  size_t v185; 
  u8 v186; 
  int v187; 
  unsigned int v188; 
  unsigned int v189; 
  u8 v190; 
  int v191; 
  unsigned int v192; 
  unsigned int v193; 
  u8 v194; 
  unsigned int v195; 
  unsigned int v196; 
  u8 v197; 
  unsigned int v198; 
  unsigned int v199; 
  u8 v200; 
  unsigned int v201; 
  unsigned int v202; 
  u8 v203; 
  int v204; 
  int v205; 
  int v206; 
  int v207; 
  unsigned int v208; 
  unsigned int v209; 
  size_t v210; 
  u8 v211; 
  unsigned int v212; 
  unsigned int v213; 
  u8 v214; 
  unsigned int v215; 
  unsigned int v216; 
  u8 v217; 
  unsigned int v218; 
  unsigned int v219; 
  u8 v220; 
  int v221; 
  int v222; 
  int v223; 
  int v224; 
  int v225; 
  int v226; 
  int v227; 
  int v228; 
  int v229; 
  int v230; 
  u32 *v231; 
  int v232; 
  u32 *v233; 
  int v234; 
  int *v236; 
  int v237; 
  unsigned int v238; 
  unsigned int v239; 
  size_t v240; 
  u8 v241; 
  int v242; 
  int v243; 
  unsigned int v244; 
  unsigned int v245; 
  u8 v246; 
  int v247; 
  unsigned int v248; 
  unsigned int v249; 
  u8 v250; 
  int v251; 
  int v252; 
  unsigned int v253; 
  unsigned int v254; 
  u8 v255; 
  int v256; 
  int v257; 
  int v258; 
  int v259; 
  int result; 
  int v261; 
  unsigned int v262; 
  unsigned int v263; 
  int v264; 
  size_t v265; 
  unsigned int v266; 
  int v267; 
  u8 v268; 
  int v269; 
  int v270; 
  int v271; 
  int v272; 
  int j; 
  int v274; 
  int i; 
  int v276; 
  const void *v277; 
  size_t v278; 
  u8 v279; 
  u8 v280; 
  int v281; 
  int v282; 
  int v283; 
  u8 v284; 
  u8 v285; 
  u8 v286; 
  u8 v287; 
  u8 v288; 
  u8 v289; 
  u8 v290; 
  int v291; 
  u8 v292; 
  u8 v293; 
  u8 v294; 
  u8 v295; 
  u8 v296; 
  u8 v297; 
  u8 v298; 
  u8 v301; 
  u8 v302; 
  u8 v303; 
  unsigned int v304; 
  u8 v305; 
  int v306; 
  u8 v307; 
  u8 v308; 
  int v309; 
  size_t v310; 
  u8 v312; 
  u8 v313; 
  u8 v314; 
  unsigned int v315; 
  int v316; 
  u8 v317; 
  int v318; 
  u8 v319; 
  int v320; 
  int v321; 
  int v322; 
  int v323; 
  int v324; 
  u8 v325; 
  u8 v326; 
  int v327; 
  int v328; 
  int v329; 
  u8 v330; 
  int v331; 
  int v332; 
  int v333; 
  int v334; 
  int v335; 
  int v336; 
  u8 v337; 
  int v338; 
  u8 v339; 
  int v340; 
  int v341; 
  int v342; 
  int v343; 
  int v344; 

  v1 = *(u32 *)(a1 + 51620) - *(u32 *)(a1 + 51624);
  v322 = *(u8 *)(a1 + 34212);
  v283 = v1;
  cm_lookup((ContextMap *)MPTR(p, 33108), *(u32 *)(a1 + 34040), *(u32 *)(a1 + 34064));
  cm_lookup((ContextMap *)MPTR(p, 33112),
    *(u32 *)(a1 + 34040) - *(u32 *)(a1 + 34044),
    *(u32 *)(a1 + 34064) - *(u32 *)(a1 + 34068));
  cm_lookup((ContextMap *)MPTR(p, 33116),
    *(u32 *)(a1 + 34048) + *(u32 *)(a1 + 34040) - *(u32 *)(a1 + 34044),
    *(u32 *)(a1 + 34064) + *(u32 *)(a1 + 34072) - *(u32 *)(a1 + 34068));
  cm_lookup((ContextMap *)MPTR(p, 33120),
    *(u32 *)(a1 + 34048) + *(u32 *)(a1 + 34040) - *(u32 *)(a1 + 34052) - *(u32 *)(a1 + 34044),
    *(u32 *)(a1 + 34064) + *(u32 *)(a1 + 34072) - *(u32 *)(a1 + 34076) - *(u32 *)(a1 + 34068));
  cm_lookup((ContextMap *)MPTR(p, 33124),
    *(u32 *)(a1 + 34048)
  + *(u32 *)(a1 + 34040)
  - *(u32 *)(a1 + 34056)
  - *(u32 *)(a1 + 34052)
  - *(u32 *)(a1 + 34044),
    *(u32 *)(a1 + 34064)
  + *(u32 *)(a1 + 34072)
  - *(u32 *)(a1 + 34080)
  - *(u32 *)(a1 + 34076)
  - *(u32 *)(a1 + 34068));
  cm_lookup((ContextMap *)MPTR(p, 33128),
    *(u32 *)(a1 + 34048)
  + *(u32 *)(a1 + 34040)
  + *(u32 *)(a1 + 34060)
  - *(u32 *)(a1 + 34056)
  - *(u32 *)(a1 + 34052)
  - *(u32 *)(a1 + 34044),
    *(u32 *)(a1 + 34064)
  + *(u32 *)(a1 + 34072)
  + *(u32 *)(a1 + 34084)
  - *(u32 *)(a1 + 34080)
  - *(u32 *)(a1 + 34076)
  - *(u32 *)(a1 + 34068));
  cm_lookup((ContextMap *)MPTR(p, 33132), *(u32 *)(a1 + 33992), *(u32 *)(a1 + 34016));
  cm_lookup((ContextMap *)MPTR(p, 33136), *(u32 *)(a1 + 34088), *(u32 *)(a1 + 34112));
  cm_lookup((ContextMap *)MPTR(p, 33140),
    *(u32 *)(a1 + 34088) - *(u32 *)(a1 + 34092),
    *(u32 *)(a1 + 34112) - *(u32 *)(a1 + 34116));
  cm_lookup((ContextMap *)MPTR(p, 33144),
    *(u32 *)(a1 + 34096) + *(u32 *)(a1 + 34088),
    *(u32 *)(a1 + 34112) + *(u32 *)(a1 + 34120));
  cm_lookup((ContextMap *)MPTR(p, 33148),
    *(u32 *)(a1 + 34088) - *(u32 *)(a1 + 34100),
    *(u32 *)(a1 + 34112) - *(u32 *)(a1 + 34124));
  cm_lookup((ContextMap *)MPTR(p, 33152),
    *(u32 *)(a1 + 34104) + *(u32 *)(a1 + 34088),
    *(u32 *)(a1 + 34112) + *(u32 *)(a1 + 34128));
  cm_lookup((ContextMap *)MPTR(p, 33156),
    *(u32 *)(a1 + 34088) + *(u32 *)(a1 + 34108),
    *(u32 *)(a1 + 34112) + *(u32 *)(a1 + 34132));
  cm_lookup((ContextMap *)MPTR(p, 33160),
    *(u32 *)(a1 + 34096) + *(u32 *)(a1 + 34088) - *(u32 *)(a1 + 34092),
    *(u32 *)(a1 + 34112) + *(u32 *)(a1 + 34120) - *(u32 *)(a1 + 34116));
  cm_lookup((ContextMap *)MPTR(p, 33164),
    *(u32 *)(a1 + 34092) + *(u32 *)(a1 + 34088) - *(u32 *)(a1 + 34100),
    *(u32 *)(a1 + 34112) + *(u32 *)(a1 + 34116) - *(u32 *)(a1 + 34124));
  cm_lookup((ContextMap *)MPTR(p, 33168),
    *(u32 *)(a1 + 34092) + *(u32 *)(a1 + 34088) - *(u32 *)(a1 + 34104),
    *(u32 *)(a1 + 34112) + *(u32 *)(a1 + 34116) - *(u32 *)(a1 + 34128));
  v2 = *(u32 *)(a1 + 51620) - *(u32 *)(a1 + 34284);
  v3 = *(u32 *)(a1 + 51620) - *(u32 *)(a1 + 35308) - v2;
  v298 = v2;
  if ( v2 > 255 )
    v298 = -1;
  if ( v1 - v3 >= 0 )
  {
    v6 = *(u8 *)(hist - v3 + v1);
  }
  else
  {
    v4 = *(u32 *)(a1 + 51612);
    if ( v1 - v3 < v4 )
      v5 = v1 + v4 - v3;
    else
      v5 = 0;
    v6 = *(u8 *)(v5 + hist);
  }
  v7 = g40A8F8(4, a1, v6, *(u8 *)(a1 + 34212));
  v8 = g40A8F8(3, a1, v6, *(u8 *)(a1 + 34212));
  cm_lookup((ContextMap *)MPTR(p, 33172), v8, v7);
  v9 = *(u8 *)(a1 + 34212);
  v10 = g40A8F8(6, a1, v298, v9);
  v11 = g40A8F8(5, a1, v298, v9);
  cm_lookup((ContextMap *)MPTR(p, 33176), v11, v10);
  v12 = 0;
  if ( *(int *)(a1 + 32788) >= 2 )
  {
    int k = 0;
    for (;;)
    {
      if ( k + 2 > 8 )
        break;
      k++;
      cm_lookup((ContextMap *)MPTR(p, 32848 + 4 * (k - 1)),
                (int)*(u32 *)(a1 + 33488 + 4 * (k - 1)),
                (int)*(u32 *)(a1 + 33744 + 4 * (k - 1)));
      if ( !(k + 2 <= (int)*(u32 *)(a1 + 32788)) )
        break;
    }
    v12 = k;
  }
  v323 = 12;
  if ( *(int *)(a1 + 32788) >= 12 )
  {
    int k = 0;
    do
    {
      cm_lookup((ContextMap *)MPTR(p, 32848 + 4 * v12),
                (int)*(u32 *)(a1 + 33528 + 4 * k),
                (int)*(u32 *)(a1 + 33528 + 4 * k + 256));
      ++v12;
      ++v323;
      ++k;
    }
    while ( v323 <= (int)*(u32 *)(a1 + 32788) );
  }
  ((ContextMap *)MPTR(p, 33472))->b.rec = (u8 *)MPTR(p, 32804);
  v14 = v12 - 1;
  ((ContextMap *)MPTR(p, 33476))->b.rec = (u8 *)MPTR(p, 32808) + 16 * v322;
  *(u32 *)(a1 + 53312) = v14;
  if ( v14 > 0 )
  {
    do
    {
      v15 = *(u32 *)(a1 + 53312);
      if ( ((ContextMap *)MPTR(p, 32848 + 4 * v15))->b.rec )
        break;
      v16 = v15 - 1;
      *(u32 *)(a1 + 53312) = v16;
    }
    while ( v16 > 0 );
  }
  v17 = *(u8 *)(a1 + 34201) * (*(u8 *)(a1 + 34208) + 1);
  v18 = g40A8F8(2, a1, *(u8 *)(a1 + 34213), v17);
  v19 = g40A8F8(1, a1, *(u8 *)(a1 + 34213), v17);
  cm_lookup((ContextMap *)MPTR(p, 33240), v19, v18);
  v20 = g40A8F8(3, a1, *(u8 *)(a1 + 34214), v17);
  v21 = g40A8F8(2, a1, *(u8 *)(a1 + 34214), v17);
  cm_lookup((ContextMap *)MPTR(p, 33244), v21, v20);
  v22 = g40A922(21, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34214), v17);
  v23 = g40A922(20, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34214), v17);
  cm_lookup((ContextMap *)MPTR(p, 33248), v23, v22);
  v24 = g40A922(4, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34216), v17);
  v25 = g40A922(3, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34216), v17);
  cm_lookup((ContextMap *)MPTR(p, 33252), v25, v24);
  v26 = g40A922(22, a1, *(u8 *)(a1 + 34213), *(u8 *)(a1 + 34214), v17);
  v27 = g40A922(21, a1, *(u8 *)(a1 + 34213), *(u8 *)(a1 + 34214), v17);
  cm_lookup((ContextMap *)MPTR(p, 33256), v27, v26);
  v28 = g40A922(18, a1, *(u8 *)(a1 + 34213), *(u8 *)(a1 + 34215), v17);
  v29 = g40A922(17, a1, *(u8 *)(a1 + 34213), *(u8 *)(a1 + 34215), v17);
  cm_lookup((ContextMap *)MPTR(p, 33260), v29, v28);
  v30 = g40A922(20, a1, *(u8 *)(a1 + 34214), *(u8 *)(a1 + 34215), v17);
  v31 = g40A922(19, a1, *(u8 *)(a1 + 34214), *(u8 *)(a1 + 34215), v17);
  cm_lookup((ContextMap *)MPTR(p, 33264), v31, v30);
  v32 = g40A922(23, a1, *(u8 *)(a1 + 34215), *(u8 *)(a1 + 34216), v17);
  v33 = g40A922(22, a1, *(u8 *)(a1 + 34215), *(u8 *)(a1 + 34216), v17);
  cm_lookup((ContextMap *)MPTR(p, 33268), v33, v32);
  v34 = g40A962(8, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34215), *(u8 *)(a1 + 34216), v17);
  v35 = g40A962(7, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34215), *(u8 *)(a1 + 34216), v17);
  cm_lookup((ContextMap *)MPTR(p, 33272), v35, v34);
  v36 = g40A962(12, a1, *(u8 *)(a1 + 34213), *(u8 *)(a1 + 34215), *(u8 *)(a1 + 34217), v17);
  v37 = g40A962(11, a1, *(u8 *)(a1 + 34213), *(u8 *)(a1 + 34215), *(u8 *)(a1 + 34217), v17);
  cm_lookup((ContextMap *)MPTR(p, 33276), v37, v36);
  v38 = g40A962(10, a1, *(u8 *)(a1 + 34214), *(u8 *)(a1 + 34217), *(u8 *)(a1 + 34220), v17);
  v39 = g40A962(9, a1, *(u8 *)(a1 + 34214), *(u8 *)(a1 + 34217), *(u8 *)(a1 + 34220), v17);
  cm_lookup((ContextMap *)MPTR(p, 33280), v39, v38);
  v40 = g40A962(11, a1, *(u8 *)(a1 + 34215), *(u8 *)(a1 + 34219), *(u8 *)(a1 + 34223), v17);
  v41 = g40A962(10, a1, *(u8 *)(a1 + 34215), *(u8 *)(a1 + 34219), *(u8 *)(a1 + 34223), v17);
  cm_lookup((ContextMap *)MPTR(p, 33284), v41, v40);
  v42 = g40A9B7(
          14,
          a1,
          *(u8 *)(a1 + 34212),
          *(u8 *)(a1 + 34216),
          *(u8 *)(a1 + 34220),
          *(u8 *)(a1 + 34224),
          v17);
  v43 = g40A9B7(
          13,
          a1,
          *(u8 *)(a1 + 34212),
          *(u8 *)(a1 + 34216),
          *(u8 *)(a1 + 34220),
          *(u8 *)(a1 + 34224),
          v17);
  cm_lookup((ContextMap *)MPTR(p, 33288), v43, v42);
  v44 = g40A9B7(
          13,
          a1,
          *(u8 *)(a1 + 34213),
          *(u8 *)(a1 + 34215),
          *(u8 *)(a1 + 34217),
          *(u8 *)(a1 + 34219),
          v17);
  v45 = g40A9B7(
          12,
          a1,
          *(u8 *)(a1 + 34213),
          *(u8 *)(a1 + 34215),
          *(u8 *)(a1 + 34217),
          *(u8 *)(a1 + 34219),
          v17);
  cm_lookup((ContextMap *)MPTR(p, 33292), v45, v44);
  v46 = g40A9B7(
          17,
          a1,
          *(u8 *)(a1 + 34213),
          *(u8 *)(a1 + 34217),
          *(u8 *)(a1 + 34221),
          *(u8 *)(a1 + 34225),
          v17);
  v47 = g40A9B7(
          16,
          a1,
          *(u8 *)(a1 + 34213),
          *(u8 *)(a1 + 34217),
          *(u8 *)(a1 + 34221),
          *(u8 *)(a1 + 34225),
          v17);
  cm_lookup((ContextMap *)MPTR(p, 33296), v47, v46);
  v48 = g40A9B7(
          15,
          a1,
          *(u8 *)(a1 + 34214),
          *(u8 *)(a1 + 34218),
          *(u8 *)(a1 + 34223),
          *(u8 *)(a1 + 34226),
          v17);
  v49 = g40A9B7(
          14,
          a1,
          *(u8 *)(a1 + 34214),
          *(u8 *)(a1 + 34218),
          *(u8 *)(a1 + 34223),
          *(u8 *)(a1 + 34226),
          v17);
  cm_lookup((ContextMap *)MPTR(p, 33300), v49, v48);
  v50 = g40A9B7(
          16,
          a1,
          *(u8 *)(a1 + 34215),
          *(u8 *)(a1 + 34219),
          *(u8 *)(a1 + 34223),
          *(u8 *)(a1 + 34227),
          v17);
  v51 = g40A9B7(
          15,
          a1,
          *(u8 *)(a1 + 34215),
          *(u8 *)(a1 + 34219),
          *(u8 *)(a1 + 34223),
          *(u8 *)(a1 + 34227),
          v17);
  cm_lookup((ContextMap *)MPTR(p, 33304), v51, v50);
  v52 = (int *)(a1 + 4 * *(u8 *)(a1 + 34213) + 53344);
  *v52 = *(u8 *)(a1 + 34212) | (*v52 << 8);
  v53 = (u16 *)MPTR(p, 54368) + *(u16 *)(a1 + 34213);
  *v53 = *(u8 *)(a1 + 34212) | (u16)(*v53 << 8);
  v54 = *(u32 *)(a1 + 4 * *(u8 *)(a1 + 34212) + 53344);
  v55 = g40A8F8(18, a1, *(u8 *)(a1 + 34212), v54);
  v56 = g40A8F8(17, a1, *(u8 *)(a1 + 34212), v54);
  cm_lookup((ContextMap *)MPTR(p, 33308), v56, v55);
  v57 = g40A922(20, a1, *(u8 *)(a1 + 34212), v54, BYTE1(v54));
  v58 = g40A922(19, a1, *(u8 *)(a1 + 34212), v54, BYTE1(v54));
  cm_lookup((ContextMap *)MPTR(p, 33312), v58, v57);
  v59 = g40A962(22, a1, *(u8 *)(a1 + 34212), v54, BYTE1(v54), BYTE2(v54));
  v60 = g40A962(21, a1, *(u8 *)(a1 + 34212), v54, BYTE1(v54), BYTE2(v54));
  cm_lookup((ContextMap *)MPTR(p, 33316), v60, v59);
  v61 = *(u8 *)(a1 + 34213);
  v62 = *(u8 *)(a1 + 34212);
  v54 = *(u16 *)((u16 *)MPTR(p, 54368) + (v62 | (v61 << 8)));
  v63 = g40A922(24, a1, v62, v61, v54);
  v64 = g40A922(23, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34213), v54);
  cm_lookup((ContextMap *)MPTR(p, 33320), v64, v63);
  v65 = g40A962(26, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34213), v54, BYTE1(v54));
  v66 = g40A962(25, a1, *(u8 *)(a1 + 34212), *(u8 *)(a1 + 34213), v54, BYTE1(v54));
  cm_lookup((ContextMap *)MPTR(p, 33324), v66, v65);
  coder_lookup((Coder2 *)MPTR(p, 33440), *(u32 *)(a1 + 33484), *(u32 *)(a1 + 33740));
  coder_lookup((Coder2 *)MPTR(p, 33444), *(u32 *)(a1 + 33488), *(u32 *)(a1 + 33744));
  coder_lookup((Coder2 *)MPTR(p, 33448), *(u32 *)(a1 + 33492), *(u32 *)(a1 + 33748));
  coder_lookup((Coder2 *)MPTR(p, 33452), *(u32 *)(a1 + 33496), *(u32 *)(a1 + 33752));
  coder_lookup((Coder2 *)MPTR(p, 33456), *(u32 *)(a1 + 33512), *(u32 *)(a1 + 33768));
  v67 = *(u32 *)(a1 + 4 * v322 + 35268);
  v68 = *(u32 *)(a1 + 4 * v322 + 36292);
  v69 = *(u32 *)(a1 + 4 * v322 + 34244) - v67;
  v70 = v67 - v68;
  if ( v69 > 3 && v69 == v70 && v70 == v68 - *(u32 *)(a1 + 4 * v322 + 37316) && v322 )
  {
    v324 = 8;
    v71 = 1;
    v72 = (u32 *)(a1 + 52952);
    *(u32 *)(a1 + 52904) = v69 == *(u32 *)(a1 + 52896);
    do
    {
      v73 = *(v72 - 1);
      *v72 = v73;
      v71 += v73 == v69;
      --v72;
      *(u32 *)(a1 + 52904) += v73 == *(u32 *)(a1 + 52896);
      --v324;
    }
    while ( v324 > 0 );
    *(u32 *)(a1 + 52920) = v69;
    v74 = (*(u32 *)(a1 + 52904) == 0) + *(u32 *)(a1 + 52904);
    *(u32 *)(a1 + 52904) = v74;
    if ( v71 <= v74 )
    {
      if ( v69 != *(u32 *)(a1 + 52896) )
      {
        *(u32 *)(a1 + 52900) = v69;
        *(u32 *)(a1 + 52908) = v71;
      }
    }
    else
    {
      v75 = *(u32 *)(a1 + 52896);
      if ( v69 < v75 || v75 < 31 || v69 % v75 )
      {
        *(u32 *)(a1 + 52900) = *(u32 *)(a1 + 52896);
        *(u32 *)(a1 + 52908) = *(u32 *)(a1 + 52904);
        *(u32 *)(a1 + 52896) = v69;
        *(u32 *)(a1 + 52904) = v71;
      }
    }
  }
  else if ( v69 > 2 && v69 == v70 && !*(u32 *)(a1 + 52904) )
  {
    *(u32 *)(a1 + 52896) = v69;
    *(u32 *)(a1 + 52900) = v69;
    *(u32 *)(a1 + 52904) = 1;
  }
  v76 = *(u32 *)(a1 + 52912);
  if ( v76 > 0 )
    *(u32 *)(a1 + 52896) = v76;
  v77 = v283;
  v78 = *(u32 *)(a1 + 52896);
  v335 = v283 - v78;
  if ( v283 - v78 >= 0 )
  {
    v81 = hist;
    v82 = *(u8 *)(v81 - v78 + v283);
  }
  else
  {
    v79 = *(u32 *)(a1 + 51612);
    if ( v335 < v79 )
      v80 = v283 + v79 - v78;
    else
      v80 = 0;
    v81 = hist;
    v82 = *(u8 *)(v81 + v80);
  }
  v301 = v82;
  if ( v335 >= 0 )
  {
    v85 = *(u8 *)(v81 - v78 + v283);
  }
  else
  {
    v83 = *(u32 *)(a1 + 51612);
    if ( v335 < v83 )
      v84 = v283 + v83 - v78;
    else
      v84 = 0;
    v85 = *(u8 *)(v81 + v84);
  }
  v312 = v85;
  v86 = g40A8F8(1, a1, v301, *(u8 *)(a1 + 52896));
  v87 = g40A8F8(0, a1, v312, *(u8 *)(a1 + 52896));
  cm_lookup((ContextMap *)MPTR(p, 33372), v87, v86);
  if ( v283 - 1 >= 0 )
  {
    v90 = hist;
    v91 = *(u8 *)(v90 + v283 - 1);
  }
  else
  {
    v88 = *(u32 *)(a1 + 51612);
    if ( v283 - 1 < v88 )
      v89 = v88 + v283 - 1;
    else
      v89 = 0;
    v90 = hist;
    v91 = *(u8 *)(v89 + v90);
  }
  v92 = *(u32 *)(a1 + 52896);
  v336 = v283 - v92;
  v302 = v91;
  if ( v283 - v92 >= 0 )
  {
    v95 = *(u8 *)(v90 - v92 + v283);
  }
  else
  {
    v93 = *(u32 *)(a1 + 51612);
    if ( v336 < v93 )
      v94 = v283 + v93 - v92;
    else
      v94 = 0;
    v95 = *(u8 *)(v94 + v90);
  }
  v313 = v95;
  if ( v283 - 1 >= 0 )
  {
    v98 = *(u8 *)(v90 + v283 - 1);
  }
  else
  {
    v96 = *(u32 *)(a1 + 51612);
    if ( v283 - 1 < v96 )
      v97 = v96 + v283 - 1;
    else
      v97 = 0;
    v98 = *(u8 *)(v97 + v90);
  }
  v325 = v98;
  if ( v336 >= 0 )
  {
    v101 = *(u8 *)(v90 - v92 + v283);
  }
  else
  {
    v99 = *(u32 *)(a1 + 51612);
    if ( v336 < v99 )
      v100 = v283 + v99 - v92;
    else
      v100 = 0;
    v101 = *(u8 *)(v100 + v90);
  }
  v337 = v101;
  v102 = g40A922(2, a1, v313, v302, *(u8 *)(a1 + 52896));
  v103 = g40A922(1, a1, v337, v325, *(u8 *)(a1 + 52896));
  cm_lookup((ContextMap *)MPTR(p, 33376), v103, v102);
  if ( v283 - 1 >= 0 )
  {
    v106 = hist;
    v107 = *(u8 *)(v106 + v283 - 1);
  }
  else
  {
    v104 = *(u32 *)(a1 + 51612);
    if ( v283 - 1 < v104 )
      v105 = v104 + v283 - 1;
    else
      v105 = 0;
    v106 = hist;
    v107 = *(u8 *)(v105 + v106);
  }
  v108 = *(u32 *)(a1 + 52896);
  v303 = v107;
  v338 = v283 - v108;
  if ( v283 - v108 - 1 >= 0 )
  {
    v111 = *(u8 *)(v106 - v108 + v283 - 1);
  }
  else
  {
    v109 = *(u32 *)(a1 + 51612);
    if ( v338 - 1 < v109 )
      v110 = v109 - v108 + v283 - 1;
    else
      v110 = 0;
    v111 = *(u8 *)(v110 + v106);
  }
  v314 = v111;
  if ( v338 >= 0 )
  {
    v114 = *(u8 *)(v106 - v108 + v283);
  }
  else
  {
    v112 = *(u32 *)(a1 + 51612);
    if ( v338 < v112 )
      v113 = v283 + v112 - v108;
    else
      v113 = 0;
    v114 = *(u8 *)(v113 + v106);
  }
  v326 = v114;
  if ( v283 - 1 >= 0 )
  {
    v117 = *(u8 *)(v106 + v283 - 1);
  }
  else
  {
    v115 = *(u32 *)(a1 + 51612);
    if ( v283 - 1 < v115 )
      v116 = v115 + v283 - 1;
    else
      v116 = 0;
    v117 = *(u8 *)(v116 + v106);
  }
  v292 = v117;
  if ( v338 - 1 >= 0 )
  {
    v120 = *(u8 *)(v106 - v108 + v283 - 1);
  }
  else
  {
    v118 = *(u32 *)(a1 + 51612);
    if ( v338 - 1 < v118 )
      v119 = v118 - v108 + v283 - 1;
    else
      v119 = 0;
    v120 = *(u8 *)(v119 + v106);
  }
  v284 = v120;
  if ( v338 >= 0 )
  {
    v123 = *(u8 *)(v106 - v108 + v77);
  }
  else
  {
    v121 = *(u32 *)(a1 + 51612);
    if ( v338 < v121 )
      v122 = v77 + v121 - v108;
    else
      v122 = 0;
    v123 = *(u8 *)(v122 + v106);
  }
  v339 = v123;
  v124 = g40A962(5, a1, v326, v314, v303, *(u8 *)(a1 + 52896));
  v125 = g40A962(4, a1, v339, v284, v292, *(u8 *)(a1 + 52896));
  cm_lookup((ContextMap *)MPTR(p, 33380), v125, v124);
  v340 = v77 - *(u32 *)(a1 + 52896);
  if ( v340 + 1 >= 0 )
  {
    v128 = hist;
    v129 = *(u8 *)(v128 - *(u32 *)(a1 + 52896) + v77 + 1);
  }
  else
  {
    v126 = *(u32 *)(a1 + 51612);
    if ( v340 + 1 < v126 )
      v127 = v126 - *(u32 *)(a1 + 52896) + v77 + 1;
    else
      v127 = 0;
    v128 = hist;
    v129 = *(u8 *)(v127 + v128);
  }
  v285 = v129;
  if ( v77 - 1 >= 0 )
  {
    v132 = *(u8 *)(v128 + v77 - 1);
  }
  else
  {
    v130 = *(u32 *)(a1 + 51612);
    if ( v77 - 1 < v130 )
      v131 = v130 + v77 - 1;
    else
      v131 = 0;
    v132 = *(u8 *)(v131 + v128);
  }
  v293 = v132;
  if ( v340 - 1 >= 0 )
  {
    v135 = *(u8 *)(v128 - *(u32 *)(a1 + 52896) + v77 - 1);
  }
  else
  {
    v133 = *(u32 *)(a1 + 51612);
    if ( v340 - 1 < v133 )
      v134 = v133 - *(u32 *)(a1 + 52896) + v77 - 1;
    else
      v134 = 0;
    v135 = *(u8 *)(v134 + v128);
  }
  if ( v340 >= 0 )
  {
    v138 = *(u8 *)(v128 - *(u32 *)(a1 + 52896) + v77);
  }
  else
  {
    v136 = *(u32 *)(a1 + 51612);
    if ( v340 < v136 )
      v137 = v77 + v136 - *(u32 *)(a1 + 52896);
    else
      v137 = 0;
    v138 = *(u8 *)(v137 + v128);
  }
  v315 = g40A9B7(10, a1, v138, v135, v293, v285, *(u8 *)(a1 + 52896));
  if ( v340 + 1 >= 0 )
  {
    v141 = *(u8 *)(v128 - *(u32 *)(a1 + 52896) + v77 + 1);
  }
  else
  {
    v139 = *(u32 *)(a1 + 51612);
    if ( v340 + 1 < v139 )
      v140 = v139 - *(u32 *)(a1 + 52896) + v77 + 1;
    else
      v140 = 0;
    v141 = *(u8 *)(v140 + v128);
  }
  v286 = v141;
  if ( v77 - 1 >= 0 )
  {
    v144 = *(u8 *)(v128 + v77 - 1);
  }
  else
  {
    v142 = *(u32 *)(a1 + 51612);
    if ( v77 - 1 < v142 )
      v143 = v142 + v77 - 1;
    else
      v143 = 0;
    v144 = *(u8 *)(v143 + v128);
  }
  v294 = v144;
  if ( v340 - 1 >= 0 )
  {
    v147 = *(u8 *)(v128 - *(u32 *)(a1 + 52896) + v77 - 1);
  }
  else
  {
    v145 = *(u32 *)(a1 + 51612);
    if ( v340 - 1 < v145 )
      v146 = v145 - *(u32 *)(a1 + 52896) + v77 - 1;
    else
      v146 = 0;
    v147 = *(u8 *)(v146 + v128);
  }
  if ( v340 >= 0 )
  {
    v150 = *(u8 *)(v128 - *(u32 *)(a1 + 52896) + v77);
  }
  else
  {
    v148 = *(u32 *)(a1 + 51612);
    if ( v340 < v148 )
      v149 = v77 + v148 - *(u32 *)(a1 + 52896);
    else
      v149 = 0;
    v150 = *(u8 *)(v149 + v128);
  }
  v304 = g40A9B7(11, a1, v150, v147, v294, v286, *(u8 *)(a1 + 52896));
  cm_lookup((ContextMap *)MPTR(p, 33384), v315, v304);
  v151 = 2 * *(u32 *)(a1 + 52896);
  v327 = v77 - v151;
  if ( v77 - v151 >= 0 )
  {
    v154 = *(u8 *)(hist - v151 + v77);
  }
  else
  {
    v152 = *(u32 *)(a1 + 51612);
    if ( v327 < v152 )
      v153 = v77 + v152 - v151;
    else
      v153 = 0;
    v154 = *(u8 *)(hist + v153);
  }
  v287 = v154;
  if ( v77 - 2 >= 0 )
  {
    v157 = *(u8 *)(hist + v77 - 2);
  }
  else
  {
    v155 = *(u32 *)(a1 + 51612);
    if ( v77 - 2 < v155 )
      v156 = v155 + v77 - 2;
    else
      v156 = 0;
    v157 = *(u8 *)(hist + v156);
  }
  v316 = g40A922(10, a1, v157, v287, v315 ^ (v315 >> 11)) ^ v315;
  if ( v327 >= 0 )
  {
    v160 = *(u8 *)(hist - v151 + v77);
  }
  else
  {
    v158 = *(u32 *)(a1 + 51612);
    if ( v327 < v158 )
      v159 = v77 + v158 - v151;
    else
      v159 = 0;
    v160 = *(u8 *)(hist + v159);
  }
  v288 = v160;
  if ( v77 - 2 >= 0 )
  {
    v163 = *(u8 *)(hist + v77 - 2);
  }
  else
  {
    v161 = *(u32 *)(a1 + 51612);
    if ( v77 - 2 < v161 )
      v162 = v161 + v77 - 2;
    else
      v162 = 0;
    v163 = *(u8 *)(hist + v162);
  }
  v164 = g40A922(11, a1, v163, v288, v304 ^ (v304 >> 11));
  cm_lookup((ContextMap *)MPTR(p, 33388), v316, v304 ^ v164);
  v165 = *(u32 *)(a1 + 52896);
  v166 = 2 * v165;
  v328 = v77 - 2 * v165;
  if ( v328 >= 0 )
  {
    v169 = hist;
    v170 = *(u8 *)(v169 - v166 + v77);
  }
  else
  {
    v167 = *(u32 *)(a1 + 51612);
    if ( v328 < v167 )
      v168 = v77 + v167 - v166;
    else
      v168 = 0;
    v169 = hist;
    v170 = *(u8 *)(v169 + v168);
  }
  v341 = v77 - v165;
  v289 = v170;
  if ( v77 - v165 >= 0 )
  {
    v173 = *(u8 *)(v169 - v165 + v77);
  }
  else
  {
    v171 = *(u32 *)(a1 + 51612);
    if ( v341 < v171 )
      v172 = v77 + v171 - v165;
    else
      v172 = 0;
    v173 = *(u8 *)(v169 + v172);
  }
  v295 = v173;
  if ( v328 >= 0 )
  {
    v176 = *(u8 *)(v169 - 2 * v165 + v77);
  }
  else
  {
    v174 = *(u32 *)(a1 + 51612);
    if ( v328 < v174 )
      v175 = v77 + v174 - 2 * v165;
    else
      v175 = 0;
    v176 = *(u8 *)(v169 + v175);
  }
  v305 = v176;
  if ( v341 >= 0 )
  {
    v179 = *(u8 *)(v169 - v165 + v77);
  }
  else
  {
    v177 = *(u32 *)(a1 + 51612);
    if ( v341 < v177 )
      v178 = v77 + v177 - v165;
    else
      v178 = 0;
    v179 = *(u8 *)(v169 + v178);
  }
  v317 = v179;
  v180 = g40A922(3, a1, v295, v289, *(u8 *)(a1 + 52896));
  v181 = g40A922(2, a1, v317, v305, *(u8 *)(a1 + 52896));
  cm_lookup((ContextMap *)MPTR(p, 33392), v181, v180);
  v182 = 3 * *(u32 *)(a1 + 52896);
  v318 = v77 - v182;
  if ( v77 - v182 >= 0 )
  {
    v185 = hist;
    v186 = *(u8 *)(v185 - v182 + v77);
  }
  else
  {
    v183 = *(u32 *)(a1 + 51612);
    if ( v318 < v183 )
      v184 = v77 + v183 - v182;
    else
      v184 = 0;
    v185 = hist;
    v186 = *(u8 *)(v185 + v184);
  }
  v187 = 2 * *(u32 *)(a1 + 52896);
  v329 = v77 - v187;
  v306 = v187;
  if ( v77 - v187 >= 0 )
  {
    v190 = *(u8 *)(v185 - v187 + v77);
  }
  else
  {
    v188 = *(u32 *)(a1 + 51612);
    if ( v329 < v188 )
      v189 = v77 + v188 - v306;
    else
      v189 = 0;
    v190 = *(u8 *)(v185 + v189);
  }
  v296 = v190;
  v191 = *(u32 *)(a1 + 52896);
  v342 = v77 - v191;
  if ( v77 - v191 >= 0 )
  {
    v194 = *(u8 *)(v185 - v191 + v77);
  }
  else
  {
    v192 = *(u32 *)(a1 + 51612);
    if ( v342 < v192 )
      v193 = v77 + v192 - *(u32 *)(a1 + 52896);
    else
      v193 = 0;
    v194 = *(u8 *)(v185 + v193);
  }
  v279 = v194;
  if ( v318 >= 0 )
  {
    v197 = *(u8 *)(v185 - v182 + v77);
  }
  else
  {
    v195 = *(u32 *)(a1 + 51612);
    if ( v318 < v195 )
      v196 = v77 + v195 - v182;
    else
      v196 = 0;
    v197 = *(u8 *)(v185 + v196);
  }
  v319 = v197;
  if ( v329 >= 0 )
  {
    v200 = *(u8 *)(v185 - v306 + v77);
  }
  else
  {
    v198 = *(u32 *)(a1 + 51612);
    if ( v329 < v198 )
      v199 = v77 + v198 - v306;
    else
      v199 = 0;
    v200 = *(u8 *)(v185 + v199);
  }
  v307 = v200;
  if ( v342 >= 0 )
  {
    v203 = *(u8 *)(v185 - *(u32 *)(a1 + 52896) + v77);
  }
  else
  {
    v201 = *(u32 *)(a1 + 51612);
    if ( v342 < v201 )
      v202 = v77 + v201 - *(u32 *)(a1 + 52896);
    else
      v202 = 0;
    v203 = *(u8 *)(v185 + v202);
  }
  v330 = v203;
  v204 = g40A962(4, a1, v279, v296, v186, *(u8 *)(a1 + 52896));
  v205 = g40A962(3, a1, v330, v307, v319, *(u8 *)(a1 + 52896));
  cm_lookup((ContextMap *)MPTR(p, 33396), v205, v204);
  v206 = *(u32 *)(a1 + 52900);
  v207 = 2 * v206;
  v320 = v77 - 2 * v206;
  if ( v320 >= 0 )
  {
    v210 = hist;
    v211 = *(u8 *)(v210 - v207 + v77);
  }
  else
  {
    v208 = *(u32 *)(a1 + 51612);
    if ( v320 < v208 )
      v209 = v77 + v208 - v207;
    else
      v209 = 0;
    v210 = hist;
    v211 = *(u8 *)(v210 + v209);
  }
  v331 = v77 - v206;
  v280 = v211;
  if ( v77 - v206 >= 0 )
  {
    v214 = *(u8 *)(v210 - v206 + v77);
  }
  else
  {
    v212 = *(u32 *)(a1 + 51612);
    if ( v331 < v212 )
      v213 = v77 + v212 - v206;
    else
      v213 = 0;
    v214 = *(u8 *)(v210 + v213);
  }
  v290 = v214;
  if ( v320 >= 0 )
  {
    v217 = *(u8 *)(v210 - 2 * v206 + v77);
  }
  else
  {
    v215 = *(u32 *)(a1 + 51612);
    if ( v320 < v215 )
      v216 = v77 + v215 - 2 * v206;
    else
      v216 = 0;
    v217 = *(u8 *)(v210 + v216);
  }
  v297 = v217;
  if ( v331 >= 0 )
  {
    v220 = *(u8 *)(v210 - v206 + v77);
  }
  else
  {
    v218 = *(u32 *)(a1 + 51612);
    if ( v331 < v218 )
      v219 = v77 + v218 - v206;
    else
      v219 = 0;
    v220 = *(u8 *)(v210 + v219);
  }
  v308 = v220;
  v221 = g40A922(13, a1, v290, v280, *(u8 *)(a1 + 52900));
  v222 = g40A922(12, a1, v308, v297, *(u8 *)(a1 + 52900));
  cm_lookup((ContextMap *)MPTR(p, 33400), v222, v221);
  v343 = (*(u8 *)(a1 + 34214) >> 4) ^ (16 * (*(u8 *)(a1 + 34215) >> 4));
  v321 = (*(u8 *)(a1 + 34216) >> 4) ^ (16 * (*(u8 *)(a1 + 34217) >> 4));
  v309 = (*(u8 *)(a1 + 34218) >> 4) ^ (16 * (*(u8 *)(a1 + 34219) >> 4));
  v332 = (*(u8 *)(a1 + 34212) >> 4) ^ (16 * (*(u8 *)(a1 + 34213) >> 4));
  v281 = (*(u8 *)(a1 + 34220) >> 4) ^ (16 * (*(u8 *)(a1 + 34221) >> 4));
  cm_lookup((ContextMap *)MPTR(p, 33404),
    *(u32 *)(a1 + 4 * (u8)v332 + 19460),
    *(u32 *)(a1 + 4 * (u8)v332 + 20484));
  v223 = g40A8F8(21, a1, v332, v343);
  v224 = g40A8F8(20, a1, v332, v343);
  cm_lookup((ContextMap *)MPTR(p, 33408), v224, v223);
  v225 = g40A922(22, a1, v332, v343, v321);
  v226 = g40A922(21, a1, v332, v343, v321);
  cm_lookup((ContextMap *)MPTR(p, 33412), v226, v225);
  v227 = g40A962(23, a1, v332, v343, v321, v309);
  v228 = g40A962(22, a1, v332, v343, v321, v309);
  cm_lookup((ContextMap *)MPTR(p, 33416), v228, v227);
  v229 = g40A9B7(25, a1, v332, v343, v321, v309, v281);
  v230 = g40A9B7(24, a1, v332, v343, v321, v309, v281);
  cm_lookup((ContextMap *)MPTR(p, 33420), v230, v229);
  {
    u32 idx = *(u32 *)(a1 + 53268) & (*(u32 *)(a1 + 51620) + *(u32 *)(a1 + 53072));
    arr84[idx] = (v322 - *(u32 *)(a1 + 53052)) * (v322 - *(u32 *)(a1 + 53052));
    arr88[idx] = (v322 - *(u32 *)(a1 + 53056)) * (v322 - *(u32 *)(a1 + 53056));
    arr92[idx] = (v322 - *(u32 *)(a1 + 53060)) * (v322 - *(u32 *)(a1 + 53060));
  }
  if ( *(u32 *)(a1 + 52916) == 3 )
    v232 = v322 - *(u32 *)(a1 + 53068);
  else
    v232 = v322 - *(u32 *)(a1 + 53052);
  v231 = sumarr + *(u32 *)(a1 + 53296);
  *v231 += v232;
  v233 = cntarr + *(u32 *)(a1 + 53296);
  ++*v233;
  v234 = *(u32 *)(a1 + 53296);
  if ( (int)cntarr[v234] > 0x10000 )
  {
    cntarr[v234] >>= 1;
    v236 = (int *)(sumarr + *(u32 *)(a1 + 53296));
    *v236 >>= 1;
  }
  g40FA6D(v322 - *(u16 *)(a1 + 53052), (int *)MPTR(p, 53076 + 4 * *(u32 *)(a1 + 53048)));
  g40FA6D(v322 - *(u16 *)(a1 + 53056), (int *)MPTR(p, 53088 + 4 * *(u32 *)(a1 + 53048)));
  g40FA6D(v322 - *(u16 *)(a1 + 53060), (int *)MPTR(p, 53100 + 4 * *(u32 *)(a1 + 53048)));
  g40FA6D(v322 - *(u16 *)(a1 + 53064), (int *)MPTR(p, 53112 + 4 * *(u32 *)(a1 + 53048)));
  g40FA6D(
    v322 - *(u16 *)(a1 + 53068),
    (int *)MPTR(p, 53124 + 4 * (*(u32 *)(a1 + 53048) + 4 * *(u32 *)(a1 + 53300))));
  v237 = *(u32 *)(a1 + 52896);
  if ( v77 - v237 >= 0 )
  {
    v240 = hist;
    v241 = *(u8 *)(v240 - v237 + v77);
  }
  else
  {
    v238 = *(u32 *)(a1 + 51612);
    if ( v77 - v237 < v238 )
      v239 = v77 + v238 - v237;
    else
      v239 = 0;
    v240 = hist;
    v241 = *(u8 *)(v239 + v240);
  }
  v242 = 2 * v237;
  v243 = v77 - 2 * v237;
  v310 = v240;
  v333 = v241;
  if ( v243 >= 0 )
  {
    v246 = *(u8 *)(v240 - v242 + v77);
  }
  else
  {
    v244 = *(u32 *)(a1 + 51612);
    if ( v243 < v244 )
      v245 = v77 + v244 - v242;
    else
      v245 = 0;
    v246 = *(u8 *)(v245 + v240);
  }
  v247 = 3 * *(u32 *)(a1 + 52896);
  if ( v77 - v247 >= 0 )
  {
    v250 = *(u8 *)(v240 - v247 + v77);
  }
  else
  {
    v248 = *(u32 *)(a1 + 51612);
    if ( v77 - v247 < v248 )
      v249 = v77 + v248 - v247;
    else
      v249 = 0;
    v250 = *(u8 *)(v249 + v310);
  }
  v251 = v250;
  v252 = 4 * *(u32 *)(a1 + 52896);
  if ( v77 - v252 >= 0 )
  {
    v255 = *(u8 *)(v310 - v252 + v77);
  }
  else
  {
    v253 = *(u32 *)(a1 + 51612);
    if ( v77 - v252 < v253 )
      v254 = v77 + v253 - v252;
    else
      v254 = 0;
    v255 = *(u8 *)(v254 + v310);
  }
  v334 = (v333 >> 4) ^ (16 * ((int)v246 >> 4));
  v344 = (v251 >> 4) ^ (16 * (v255 >> 4));
  *(u32 *)(a1 + 53048) = *(u32 *)(a1 + 51620) % *(u32 *)(a1 + 52896) % 3u;
  v256 = g40A8F8(24, a1, v334, 0);
  v257 = g40A8F8(23, a1, v334, 0);
  cm_lookup((ContextMap *)MPTR(p, 33424), v257, v256);
  v258 = g40A922(25, a1, v334, v344, 0);
  v259 = g40A922(24, a1, v334, v344, 0);
  cm_lookup((ContextMap *)MPTR(p, 33428), v259, v258); result = 0;
  if ( *(int *)(a1 + 52912) > 0 )
  {
    v261 = *(u32 *)(a1 + 52896);
    v262 = v77 - v261;
    v282 = *(u8 *)(a1 + 34214);
    if ( v77 - v261 >= 0 )
    {
      v265 = hist;
      v264 = *(u8 *)(v265 - v261 + v77);
    }
    else
    {
      v263 = *(u32 *)(a1 + 51612);
      if ( v262 < v263 )
        v264 = v77 + v263 - v261;
      else
        v264 = 0;
      v265 = hist;
      v264 = *(u8 *)(v264 + v265);
    }
    v264 = (u8)v264;
    v291 = (u8)v264;
    if ( (int)(v262 - 3) >= 0 )
    {
      v268 = *(u8 *)(v265 - v261 + v77 - 3);
    }
    else
    {
      v266 = *(u32 *)(a1 + 51612);
      if ( v77 - v261 - 3 < v266 )
        v267 = v266 - v261 + v77 - 3;
      else
        v267 = 0;
      v268 = *(u8 *)(v265 + v267);
      v264 = v291;
    }
    v269 = v264 - v268 + v282;
    *(u32 *)(a1 + 53064) = v269;
    v270 = v282;
    if ( v282 >= v264 )
      v270 = v264;
    if ( v269 < v270 )
    {
      v271 = v282;
      if ( v282 >= v264 )
        v271 = v264;
      *(u32 *)(a1 + 53064) = v271;
    }
    v272 = v282;
    if ( v282 <= v264 )
      v272 = v264;
    if ( *(u32 *)(a1 + 53064) > v272 )
    {
      if ( v282 > v264 )
        v264 = v282;
      *(u32 *)(a1 + 53064) = v264;
    }
    result = g414E98(p, *(u32 *)(a1 + 51620));
    *(u32 *)(a1 + 53068) = result;
  }
  if ( v322 == 32 || v322 == 10 || v322 == 13 )
  {
    *(u8 *)(a1 + 52869) = 0;
    if ( *(int *)(a1 + 52872) > 0 )
    {
      if ( *(int *)(a1 + 52876) > 0 && *(u8 *)(a1 + 52677) == *(u8 *)(a1 + 52741) )
      {
        *(u32 *)(a1 + 52884) += *(u32 *)(a1 + 52884) < 64;
      }
      else if ( *(int *)(a1 + 52884) > 0 )
      {
        --*(u32 *)(a1 + 52884);
      }
      if ( *(int *)(a1 + 52880) > 0 && *(int *)(a1 + 52872) > 0 && *(u8 *)(a1 + 52677) == *(u8 *)(a1 + 52805) )
      {
        *(u32 *)(a1 + 52888) += *(u32 *)(a1 + 52888) < 64;
      }
      else if ( *(int *)(a1 + 52888) > 0 )
      {
        --*(u32 *)(a1 + 52888);
      }
      v278 = *(u32 *)(a1 + 52872);
      v277 = (const void *)(a1 + 52677);
      if ( v322 == 32 )
      {
        memcpy((void *)(a1 + 52741), v277, v278);
        result = *(u32 *)(a1 + 52872);
        *(u32 *)(a1 + 52876) = result;
      }
      else
      {
        memcpy((void *)(a1 + 52805), v277, v278);
        result = *(u32 *)(a1 + 52872);
        *(u32 *)(a1 + 52880) = result;
      }
      *(u32 *)(a1 + 52872) = 0;
    }
    if ( *(int *)(a1 + 52884) <= 5 )
    {
      if ( *(int *)(a1 + 52888) <= 5 )
        *(u8 *)(a1 + 52869) = 1;
      else
        *(u8 *)(a1 + 52870) = 0;
    }
    else
    {
      *(u8 *)(a1 + 52870) = 1;
    }
  }
  else
  {
    *(u8 *)(*(u32 *)(a1 + 52872) + a1 + 52677) = v322;
    ++*(u32 *)(a1 + 52872);
    if ( *(int *)(a1 + 52884) <= 5 )
    {
      if ( *(int *)(a1 + 52888) <= 5 )
      {
        *(u8 *)(a1 + 52869) = 1;
      }
      else
      {
        *(u8 *)(a1 + 52870) = 0;
        *(u8 *)(a1 + 52869) = *(u32 *)(a1 + 52872) >= *(u32 *)(a1 + 52880);
        for ( i = 0; i < *(u32 *)(a1 + 52872); *(u8 *)(a1 + 52869) = v276 )
        {
          if ( *(u8 *)(a1 + 52869) )
            break;
          v276 = *(u8 *)(i + a1 + 52677) != *(u8 *)(i + a1 + 52805);
          ++i;
        }
      }
    }
    else
    {
      *(u8 *)(a1 + 52870) = 1;
      *(u8 *)(a1 + 52869) = *(u32 *)(a1 + 52872) >= *(u32 *)(a1 + 52876);
      for ( j = 0; j < *(u32 *)(a1 + 52872); *(u8 *)(a1 + 52869) = v274 )
      {
        if ( *(u8 *)(a1 + 52869) )
          break;
        v274 = *(u8 *)(j + a1 + 52677) != *(u8 *)(j + a1 + 52741);
        ++j;
      }
    }
    result = 63;
    if ( *(int *)(a1 + 52872) > 63 )
      *(u32 *)(a1 + 52872) = 63;
  }
  return result;
}




static void g41340C(short *dest)
{
    int i;
    for (i = 0; i < 4096; i++) {
        double v = log(((double)i + 0.5) / (4095.5 - (double)i)) * 64.0 + 512.0;
        int lv = (int)v;
        if (lv > 1023) lv = 1023;
        if (lv < 0) lv = 0;
        dest[i] = (short)lv;
    }
    dest[4096] = dest[4095];
}

static int pwcm_ctor(Pwcm *p, unsigned int memsize_in)
{
    static const int W1[33] = {
        632, 598, 614, 641, 672, 788, 999, 1437, 2023, 3150, 4687, 7020,
        9826, 11724, 17942, 23854, 30631, -26383, -18814, -12808, -8610,
        -5888, -3806, -2650, -1695, -1301, -988, -900, -836, -870, -873,
        -897, -954
    };
    static const int A[33] = {
        100, 99, 98, 97, 95, 92, 80, 64, 44, 27, 17, 11, 7, 5, 4,
        3, 3, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0
    };
    u8 *m = p->raw;
    int i, j;
    int mem;
    int v8, v9, blocks, v11, v12, v13;
    MemModel **objs;
    Predictor *pr;

    if (memsize_in > 0x40000000u) return 0;
    mem = (int)memsize_in;

    g4126C6(m);
    g41340C((short *)(void *)(m + 42436));
    g4125D8((short *)(void *)(m + 50630));

    M32(p, 32772) = 0;
    M32(p, 32788) = 12;
    v8 = (int)((double)mem * 0.06);
    if (v8 <= 0x400000) v8 = 0x400000;
    M32(p, 51612) = v8;
    blocks = 1;
    do { blocks *= 2; } while (700 * blocks < v8);
    v9 = v8 / (7 * blocks);
    blocks--;
    M32(p, 51628) = blocks;
    M32(p, 53268) = 0x10000;

    v11 = 6 * v9;
    v12 = (blocks + 1) * (v11 + 4);
    v13 = -2906705 - 4 * 0x10000 - v8;
    mem += v13 - v12;
    if (mem < 0x400000) mem = 0x400000;

    MSPTR(p, 32812, ht_new(p, (u32)(int)((double)mem * 0.4), 0));
    MSPTR(p, 32816, ht_new(p, (u32)(int)((double)mem * 0.44), 0));
    MSPTR(p, 32820, ht_new(p, (u32)(int)((double)mem * 0.08), 0));
    MSPTR(p, 32824, ht_new(p, (u32)(int)((double)mem * 0.08), 0));
    if (p->oom) return 0;

    MSPTR(p, 51616, pw_alloc0(p, (u32)v8));
    M32(p, 51624) = 0;
    M32(p, 51620) = 0;
    objs = (MemModel **)pw_alloc0(p, (u32)((blocks + 1) * (int)sizeof(MemModel *)));
    MSPTR(p, 51632, objs);
    if (!objs) return 0;
    for (i = 0; i <= blocks; i++) {
        objs[i] = mem_new(p, (u8 *)MPTR(p, 51616), v8, v9);
        if (!objs[i]) return 0;
    }
    M32(p, 52664) = 0;
    M32(p, 52660) = 0;
    MSPTR(p, 32804, pw_alloc0(p, 272));
    MSPTR(p, 32808, pw_alloc0(p, 69632));
    if (p->oom) return 0;

    MSPTR(p, 33472, cm_new_simple(p));
    MSPTR(p, 33476, cm_new_simple(p));
    for (i = 0, j = 2; j <= M32(p, 32788) && j <= 8; j++, i++) {
        HashTable *h = (HashTable *)MPTR(p, j <= 4 ? 32812 : 32816);
        MSPTR(p, 32848 + 4 * i, cm_new_pair(p, h));
    }
    for (j = 12; j <= M32(p, 32788); j++, i++) {
        HashTable *h = (HashTable *)MPTR(p, 32816);
        MSPTR(p, 32848 + 4 * i, cm_new_pair(p, h));
    }
    M32(p, 32796) = i;
    M32(p, 33104) = 18;
    for (j = 0; j < 18; j++)
        MSPTR(p, 33108 + 4 * j, cm_new_pair(p, (HashTable *)MPTR(p, 32812)));
    M32(p, 33236) = 22;
    for (j = 0; j < 22; j++)
        MSPTR(p, 33240 + 4 * j, cm_new_pair(p, (HashTable *)MPTR(p, 32824)));
    M32(p, 33436) = 5;
    MSPTR(p, 32828, ht_new(p, 0xBB8u, 0));
    MSPTR(p, 33440, coder2_new(p, (HashTable *)MPTR(p, 32828)));
    MSPTR(p, 32832, ht_new(p, 0x2710u, 0));
    MSPTR(p, 33444, coder2_new(p, (HashTable *)MPTR(p, 32832)));
    MSPTR(p, 32836, ht_new(p, 0x4E20u, 0));
    MSPTR(p, 33448, coder2_new(p, (HashTable *)MPTR(p, 32836)));
    MSPTR(p, 32840, ht_new(p, 0x7530u, 0));
    MSPTR(p, 33452, coder2_new(p, (HashTable *)MPTR(p, 32840)));
    MSPTR(p, 32844, ht_new(p, 0xC350u, 0));
    MSPTR(p, 33456, coder2_new(p, (HashTable *)MPTR(p, 32844)));
    M32(p, 33368) = 15;
    for (j = 0; j < 15; j++)
        MSPTR(p, 33372 + 4 * j, cm_new_pair(p, (HashTable *)MPTR(p, 32820)));
    memset(m + 33480, 0, 0x100);
    memset(m + 33736, 0, 0x100);
    M32(p, 32780) = 1;
    M32(p, 32784) = 1;
    M32(p, 32776) = 0;
    pr = pred_new(p, 152, 2048, 4);
    MSPTR(p, 51564, pr);
    if (!pr || p->oom) return 0;
    M32(p, 32792) = 0;
    memset(m + 34212, 0, 0x20);
    for (i = 0; i <= 32; i++) {
        u16 *p1 = (u16 *)pw_alloc0(p, 2048);
        u8 *p2 = (u8 *)pw_alloc0(p, 0x2000);
        u8 *p3 = (u8 *)pw_alloc0(p, 0x2000);
        MSPTR(p, 51144 + 4 * i, p1);
        MSPTR(p, 51276 + 4 * i, p2);
        MSPTR(p, 51408 + 4 * i, p3);
        if (!p1 || !p2 || !p3) return 0;
        for (j = 0; j < 1024; j++) p1[j] = (u16)W1[i];
        {
            int v76 = A[32 - i];
            int v77 = A[i];
            for (j = 0; j < 4096; j++) {
                p2[2 * j] = (u8)v76;
                p2[2 * j + 1] = (u8)(v76 + v77);
                p3[2 * j] = (u8)v76;
                p3[2 * j + 1] = (u8)(v76 + v77);
            }
        }
    }
    M32(p, 51568) = 0x8000;
    M32(p, 51580) = 0x8000;
    M32(p, 51572) = 45056;
    M32(p, 51576) = 20480;
    M32(p, 51604) = 0;
    M32(p, 51596) = 0;
    M32(p, 51592) = 0;
    M32(p, 51588) = 0;
    M32(p, 51584) = 0;
    M32(p, 51600) = 0;
    MU16(p, 32800) = 0;
    memset(m + 33992, 0, 0x18);
    memset(m + 34016, 0, 0x18);
    memset(m + 34040, 0, 0x18);
    memset(m + 34064, 0, 0x18);
    memset(m + 34088, 0, 0x18);
    memset(m + 34112, 0, 0x18);
    m[34200] = 0;
    M32(p, 34204) = 0;
    M32(p, 34208) = 0;
    {
        u32 seed = MU32(p, 0);
        for (j = 0; j < 16; j++) {
            seed = 1664525u * seed + 1013904223u;
            MU32(p, 0) = seed;
            MU32(p, 34136 + 4 * j) = seed;
        }
    }
    memset(m + 34244, 0, 0x2000);
    M32(p, 51608) = 0;
    memset(m + 51636, 0, 1024);
    m[34201] = 0;
    M32(p, 52900) = 3;
    M32(p, 52896) = 3;
    M32(p, 52668) = 0;
    M32(p, 52672) = 0;
    m[52676] = 0;
    M32(p, 52908) = 0;
    M32(p, 52904) = 0;
    M32(p, 52912) = 0;
    memset(m + 52920, 0, 128);
    m[52869] = 1;
    m[52870] = 0;
    M32(p, 52880) = 0;
    M32(p, 52876) = 0;
    M32(p, 52872) = 0;
    M32(p, 52884) = 0;
    M32(p, 52888) = 0;
    M32(p, 52892) = 1;
    MSPTR(p, 53336, pw_alloc0(p, 131393));
    M32(p, 53328) = 0;
    M32(p, 53324) = 0;
    M32(p, 53320) = 0;
    for (i = 0; i < 48; i++) {
        int *fa = (int *)pw_alloc0(p, 0x804);
        MSPTR(p, 53076 + 4 * i, fa);
        if (!fa) return 0;
        g40FA59(fa);
    }
    M32(p, 53068) = 128;
    M32(p, 53064) = 128;
    M32(p, 53060) = 128;
    M32(p, 53056) = 128;
    M32(p, 53052) = 128;
    M32(p, 53048) = 0;
    M32(p, 52916) = 1;
    for (i = 0; i < 3; i++)
        MSPTR(p, 53284 + 4 * i, pw_alloc0(p, 4u * (u32)M32(p, 53268)));
    M32(p, 53268) = M32(p, 53268) - 1;
    M32(p, 53280) = 0;
    M32(p, 53276) = 0;
    M32(p, 53272) = 0;
    M32(p, 53300) = 0;
    M32(p, 53296) = 0;
    MSPTR(p, 53304, pw_alloc0(p, 0x2000));
    MSPTR(p, 53308, pw_alloc0(p, 0x2000));
    M32(p, 53072) = 0;
    MSPTR(p, 54368, pw_alloc0(p, 0x20000));
    M32(p, 53316) = 0;
    if (p->oom) return 0;
    return 1;
}



static int rc_next_byte(Pwcm *p)
{
    if (p->inpos < p->inlen) return (int)p->in[p->inpos++];
    p->rc_eof = 1;
    return 0;
}

#define RC_RENORM(lo, hi, cd) \
    while ((((lo) ^ (hi)) & 0xFF000000u) == 0) { \
        (lo) <<= 8; \
        (hi) = ((hi) << 8) + 255u; \
        (cd) = ((cd) << 8) + (u32)rc_next_byte(p); \
    }

#define RC_HALF_BIT(bit) \
    do { \
        u32 sp_ = v4 + ((v5 - v4) >> 1); \
        if (v37 > sp_) { v4 = sp_ + 1; (bit) = 1; } \
        else { v5 = sp_; (bit) = 0; } \
        RC_RENORM(v4, v5, v37); \
    } while (0)

static void pwcm_decode_stream(Pwcm *p, u8 *out, u32 outlen)
{
    u32 i;
    i = 0;
    if (outlen) {
        do {
            u32 v4 = p->rc_low;
            u32 v5 = p->rc_high;
            u32 v37 = p->rc_code;
            u32 j;
            u32 v6;
            int v26;
            int k;
            int b0, b1, b2, v32, v24, v35;
            while (1) {
                v6 = v4 + ((v5 - v4) >> 12);
                if (v37 > v6) break;
                v5 = v4 + ((v5 - v4) >> 12);
                RC_RENORM(v4, v5, v37);
                RC_HALF_BIT(b0);
                RC_HALF_BIT(b1);
                RC_HALF_BIT(b2);
                v32 = b2 + 2 * b1 + 4 * b0;
                v24 = 0;
                for (i = 1u << (v32 + 7); i; i >>= 1) {
                    int bit;
                    RC_HALF_BIT(bit);
                    v24 = bit | (2 * v24);
                }
                {
                    int e0, e1;
                    RC_HALF_BIT(e0);
                    RC_HALF_BIT(e1);
                    v35 = e1 + 2 * e0;
                }
                M32(p, 52912) = v24;
                M32(p, 52916) = v35;
            }
            for (j = v6 + 1; ((j ^ v5) & 0xFF000000u) == 0;
                 v37 = (v37 << 8) + (u32)rc_next_byte(p)) {
                j <<= 8;
                v5 = (v5 << 8) + 255u;
            }
            g4154BB(p, M32(p, 32792));
            g415A99(p);
            v26 = 0;
            for (k = 7; k >= 0; k--) {
                int v19 = 0;
                u32 v20 = j + ((v5 - j) >> 12) * (u32)g4178CD(p);
                if (v37 > v20) {
                    j = v20 + 1;
                    v19 = 1;
                } else {
                    v5 = v20;
                }
                RC_RENORM(j, v5, v37);
                v26 = v19 + 2 * v26;
                g4185E0(p, v19);
            }
            out[i] = (u8)v26;
            M32(p, 32792) = v26;
            p->rc_low = j;
            p->rc_high = v5;
            p->rc_code = v37;
            ++i;
        } while (i < outlen);
    }
}

int pwcm_decompress(const unsigned char *payload, unsigned int len,
                    unsigned char *out, unsigned int outlen)
{
    Pwcm *p;
    unsigned int mem;
    if (!payload || len < 7) return 0;
    if (payload[0] != 1 || payload[1] != 0) return 0;
    if (payload[2] != 5) return 0;
    if (outlen && !out) return 0;
    mem = (unsigned int)payload[3] |
          ((unsigned int)payload[4] << 8) |
          ((unsigned int)payload[5] << 16) |
          ((unsigned int)payload[6] << 24);
    pwcm_init_tables();
    p = (Pwcm *)calloc(1, sizeof(Pwcm));
    if (!p) return 0;
    p->in = payload + 7;
    p->inlen = len - 7;
    p->inpos = 0;
    p->rc_eof = 0;
    if (!pwcm_ctor(p, mem)) {
        pw_free_all(p);
        free(p);
        return 0;
    }
    p->rc_low = 0;
    p->rc_high = 0xFFFFFFFFu;
    p->rc_code = ((u32)rc_next_byte(p) << 24) |
                 ((u32)rc_next_byte(p) << 16) |
                 ((u32)rc_next_byte(p) << 8) |
                 (u32)rc_next_byte(p);
    if (outlen) {
        pwcm_decode_stream(p, out, outlen);
    }
    pw_free_all(p);
    free(p);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Method 5 encoder                                                   */
/*                                                                    */
/* Mirrors WinRK rkPWCMCodec.cpp's encoder entry points:              */
/*   sub_51F660 -> pwcm_ctor       (model construction)               */
/*   sub_521E70 -> g4154BB         (byte update + MemModel match find)*/
/*   loc_522830 -> g415A99         (context/match prediction lookup)  */
/*   sub_524980 -> g4178CD         (mixed probability)               */
/*   sub_526100 -> g4185E0         (bit model update)                 */
/*   sub_526730 -> pwcm_encode_stream (arithmetic encoder loop)       */
/*   sub_58F930 -> final low-byte flush                               */
/* WinRK PWCM has no explicit LZ token stream: matches are found and  */
/* used by the model's MemModel/hash predictors and context mixers.   */
/* ------------------------------------------------------------------ */

#define PWCM_COMPRESS_MEM 0x01000000u

typedef struct {
    u8 *buf;
    u32 len;
    u32 cap;
} PwcmEncBuf;

static int enc_reserve(PwcmEncBuf *b, u32 extra)
{
    u32 need;
    u32 ncap;
    u8 *nb;
    if (extra > 0xFFFFFFFFu - b->len) return 0;
    need = b->len + extra;
    if (need <= b->cap) return 1;
    ncap = b->cap ? b->cap : 64u;
    while (ncap < need) {
        if (ncap > 0x7FFFFFFFu) {
            ncap = need;
            break;
        }
        ncap <<= 1;
    }
    nb = (u8 *)realloc(b->buf, (size_t)ncap);
    if (!nb) return 0;
    b->buf = nb;
    b->cap = ncap;
    return 1;
}

static int enc_put(PwcmEncBuf *b, u8 v)
{
    if (!enc_reserve(b, 1u)) return 0;
    b->buf[b->len++] = v;
    return 1;
}

static int enc_renorm(u32 *low, u32 *high, PwcmEncBuf *out)
{
    /* Same byte-aligned range renormalization as WinRK sub_526730. */
    while (((*low ^ *high) & 0xFF000000u) == 0) {
        if (!enc_put(out, (u8)(*low >> 24))) return 0;
        *low <<= 8;
        *high = (*high << 8) + 255u;
    }
    return 1;
}

static int pwcm_encode_stream(Pwcm *p, const u8 *in, u32 inlen,
                              PwcmEncBuf *out)
{
    u32 low = 0u;
    u32 high = 0xFFFFFFFFu;
    u32 i;
    for (i = 0u; i < inlen; ++i) {
        u32 cur = (u32)in[i];
        u32 v6;
        int k;
        /* Mirror the decoder's non-header branch at each byte boundary. */
        v6 = low + ((high - low) >> 12);
        if (v6 >= high) return 0;
        low = v6 + 1u;
        if (!enc_renorm(&low, &high, out)) return 0;
        g4154BB(p, M32(p, 32792));
        g415A99(p);
        for (k = 7; k >= 0; --k) {
            int bit;
            int pv;
            u32 split;
            bit = (int)((cur >> (u32)k) & 1u);
            pv = g4178CD(p);
            split = low + ((high - low) >> 12) * (u32)pv;
            if (bit) {
                if (split >= high) return 0;
                low = split + 1u;
            } else {
                high = split;
            }
            if (!enc_renorm(&low, &high, out)) return 0;
            g4185E0(p, bit);
        }
        M32(p, 32792) = (int)cur;
    }
    /* WinRK sub_58F930 flush: emit the final 32-bit low state. */
    if (!enc_put(out, (u8)(low >> 24))) return 0;
    if (!enc_put(out, (u8)(low >> 16))) return 0;
    if (!enc_put(out, (u8)(low >> 8))) return 0;
    if (!enc_put(out, (u8)low)) return 0;
    return 1;
}

unsigned char *pwcm_compress(const unsigned char *in, unsigned int inlen,
                             unsigned int *outlen)
{
    Pwcm *p;
    PwcmEncBuf out;
    u32 mem;
    if (!outlen) return NULL;
    *outlen = 0;
    if (inlen && !in) return NULL;
    pwcm_init_tables();
    p = (Pwcm *)calloc(1, sizeof(Pwcm));
    if (!p) return NULL;
    mem = PWCM_COMPRESS_MEM;
    if (!pwcm_ctor(p, mem)) {
        pw_free_all(p);
        free(p);
        return NULL;
    }
    out.buf = NULL;
    out.len = 0;
    out.cap = 0;
    if (!enc_put(&out, 1u) ||
        !enc_put(&out, 0u) ||
        !enc_put(&out, 5u) ||
        !enc_put(&out, (u8)(mem & 0xFFu)) ||
        !enc_put(&out, (u8)((mem >> 8) & 0xFFu)) ||
        !enc_put(&out, (u8)((mem >> 16) & 0xFFu)) ||
        !enc_put(&out, (u8)((mem >> 24) & 0xFFu)) ||
        !pwcm_encode_stream(p, (const u8 *)in, (u32)inlen, &out)) {
        pw_free_all(p);
        free(p);
        free(out.buf);
        return NULL;
    }
    pw_free_all(p);
    free(p);
    *outlen = out.len;
    return out.buf;
}

