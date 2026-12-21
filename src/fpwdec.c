/* Native port of WinRK FPW (methods 6..9) decompressor.
 * Portable C89, no external runtime dependencies besides libc.
 */
#include <stdlib.h>
#include <string.h>
#include <math.h>

#include "fpwdec_tables.h"
#include "fpwenc_tables.h"
#include "fpwdec.h"
#if defined(__SSE2__) || (defined(_MSC_VER) && defined(_M_IX86))
#include <emmintrin.h>
#define FPW_SSE2 1
#endif

#if defined(_MSC_VER)
#define FPW_INLINE static __forceinline
#elif defined(__GNUC__)
#define FPW_INLINE static __inline__ __attribute__((always_inline))
#else
#define FPW_INLINE static
#endif

typedef unsigned char u8;
typedef signed char i8;
typedef unsigned short u16;
typedef signed short i16;
typedef unsigned int u32;
typedef signed int i32;

/* 64-bit arithmetic helpers using only 32-bit C89 types. */
static void add_mul32(u32 *hi, u32 *lo, u32 a, u32 b)
{
    u32 a0 = a & 0xFFFFu, a1 = a >> 16;
    u32 b0 = b & 0xFFFFu, b1 = b >> 16;
    u32 p00 = a0 * b0;
    u32 p01 = a0 * b1;
    u32 p10 = a1 * b0;
    u32 p11 = a1 * b1;
    u32 t = (p00 >> 16) + (p01 & 0xFFFFu) + (p10 & 0xFFFFu);
    u32 pl = (p00 & 0xFFFFu) | (t << 16);
    u32 ph = p11 + (p01 >> 16) + (p10 >> 16) + (t >> 16);
    u32 nlo = *lo + pl;
    u32 carry = (nlo < *lo);
    *lo = nlo;
    *hi = *hi + ph + carry;
}

static u32 div64_32(u32 hi, u32 lo, u32 d)
{
    u32 rem = 0;
    u32 q = 0;
    int i;
    for (i = 63; i >= 0; i--) {
        u32 bit;
        if (i >= 32) bit = (hi >> (i - 32)) & 1u;
        else bit = (lo >> i) & 1u;
        rem = (rem << 1) | bit;
        if (rem >= d) {
            rem -= d;
            q = (q << 1) | 1u;
        } else {
            q <<= 1;
        }
    }
    return q;
}

/* ------------------------------------------------------------------ */
/* unaligned memory helpers                                           */
/* ------------------------------------------------------------------ */
static u32 rd32p(const void *p)
{
    u32 v;
    memcpy(&v, p, 4);
    return v;
}
static void wr32p(void *p, u32 v)
{
    memcpy(p, &v, 4);
}
static u16 rd16p(const void *p)
{
    u16 v;
    memcpy(&v, p, 2);
    return v;
}
static void wr16p(void *p, u16 v)
{
    memcpy(p, &v, 2);
}
static i32 ab32(i32 x)
{
    return x < 0 ? -x : x;
}

/* ------------------------------------------------------------------ */
/* static tables (initialized once)                                   */
/* ------------------------------------------------------------------ */
static i16 g_inv_squash[4096];
static i16 g_44F5B0[256];
static i16 g_44F7B0[256];
static i32 g_44F9B0[256];
static u8 g_fpw_trans2[512];
static u8 g_fpw_mask_next[4096];
static int g_tables_done = 0;

static i32 squash(i32 x)
{
    i32 idx, mid;
    if (x > 2047) return 4095;
    if (x < -2047) return 0;
    idx = (x >> 7) + 16;
    mid = x & 0x7F;
    return (g_fpw_squash[idx] * (128 - mid) + g_fpw_squash[idx + 1] * mid + 64) >> 7;
}

static void init_tables(void)
{
    i32 x, i, prev, lim;
    if (g_tables_done) return;
    g_tables_done = 1;

    /* inverse squash table (dword_43EDAC in original) */
    prev = 0;
    for (x = -2047; x <= 2047; x++) {
        lim = squash(x);
        if (prev <= lim) {
            for (i = prev; i <= lim && i < 4096; i++)
                g_inv_squash[i] = (i16)x;
        }
        prev = lim + 1;
    }
    g_inv_squash[4095] = 2047;

    /* tables built from g_fpw_base_436570 */
    for (i = 0; i < 256; i++) {
        i32 a = (i32)g_fpw_base_436570[2 * i];
        i32 b = (i32)g_fpw_base_436570[2 * i + 1];
        i32 ecx = (a << 3) + (b << 3);
        i32 den = ecx + 2;
        i32 num = ((b << 3) + 1) << 12;
        i32 q = num / den;
        g_44F5B0[i] = (i16)q;
        g_44F7B0[i] = g_inv_squash[q];
        g_44F9B0[i] = ecx * 256 + i;
    }
    for (i = 0; i < 512; i++)
        g_fpw_trans2[i] = g_fpw_byte_436970[2 * g_fpw_byte_436970[i] + (i & 1)];
    for (i = 0; i < 4096; i++) {
        i32 tgt = (i >> 8) & 0xF;
        i32 old = i & 0xFF;
        i32 nv;
        if ((tgt ^ old) & 0xF) nv = tgt;
        else if (old < 0xF0) nv = old + 16;
        else nv = old;
        g_fpw_mask_next[i] = (u8)nv;
    }
}

/* ------------------------------------------------------------------ */
/* model / predictor structures                                       */
/* ------------------------------------------------------------------ */
typedef struct StateMap {
    u8 mode;          /* +0 */
    u8 pad[3];
    u32 field4;       /* +4  (original: main context pointer) */
    u32 size;         /* +8 */
    u32 mask;         /* +12 */
    u8 *table;        /* +16 */
    u32 field20;      /* +20 (allocator) */
} StateMap;

typedef struct ModelA {
    i32 f0;           /* +0 */
    i32 f4;           /* +4 */
    i32 f8;           /* +8 */
    u8 *state;        /* +12 */
    i16 table[256];   /* +16 */
    u8 flag528;       /* +528 */
    u8 pad[3];
    i32 cacheOff;     /* +532 */
    i32 f536;         /* +536 */
    i32 f540;         /* +540 */
    StateMap *map;    /* +544 */
} ModelA;

typedef struct SaveModel {
    u32 mainctx;      /* +0 */
    u8 *state;        /* +4 */
    i16 table[256];   /* +8 */
    u8 flag520;       /* +520 */
    u8 pad[3];
} SaveModel;

typedef struct Mixer {
    struct Mixer *self_alloc; /* unused */
    i32 sel[4];       /* +4..+16 */
    i32 nSel;         /* +20 */
    i32 nAligned;     /* +24 */
    i32 nCtx;         /* +28 */
    i32 count;        /* +32 */
    i16 inBuf[128];   /* original +36 pointer to aligned input buffer */
    i16 *weights;     /* +40 */
    i32 pred[4];      /* +44..+56 */
    struct Mixer *next; /* +60 */
} Mixer;

struct FPWEnc;

typedef struct BitStat {
    i32 total;        /* +0 */
    i32 freq[512];    /* +4 */
} BitStat;

typedef struct FPWCtx {
    u32 w[12160];     /* 48640 bytes; byte base = (u8*)w; v6 = base+4 */

    const u8 *in;
    u32 inlen;
    u32 inpos;
    int err;

    u32 ar_low;       /* ArithDecoder +6 (0x18) */
    u32 ar_high;      /* +7 */
    u32 ar_code;      /* +8 */

    u8 *p32804;
    u8 *p32808;
    StateMap *sm32812;
    StateMap *sm32820;
    StateMap *sm32824;
    StateMap *sm32828;
    StateMap *sm32832;
    ModelA *ctx_models[16];   /* v6+32912 */
    ModelA *m32980[8];
    ModelA *m33016[8];
    ModelA *m33052[8];
    SaveModel *sv33084;
    SaveModel *sv33088;
    u16 *hist_tables[33];     /* v6+46148 */
    Mixer *mixer;             /* v6+46292 */
    u8 *hist;                 /* v6+46304 */
    u8 *buf46392;             /* v6+46392 */
    BitStat *bs[8];           /* v6+46412 */
    u16 *p46444;
    u16 *p46448;
    u16 *p46452;
    i32 *p46480;
    i32 *p46484;
    u16 *p46496;
    u16 *p46500;
    u16 *p46504;
    u16 *p46512;
    u16 *p46516;
    u32 **P1;                 /* v6+48616: 256 arrays of u32 */
    u32 *P2;                  /* v6+48620 */
    u32 *P3;                  /* v6+48624 */

    /* encoder state (used only by fpw_compress) */
    u32 enc_low;
    u32 enc_high;
    u8 *enc_buf;
    u32 enc_pos;
    u32 enc_cap;
    int enc_err;
    struct FPWEnc *enc;
} FPWCtx;

#define RAWB(c) ((u8 *)(void *)((c)->w))
/* v6 base access macros */
#define V8(c, off)    (RAWB(c)[4 + (off)])
#define V16(c, off)   rd16p(RAWB(c) + 4 + (off))
#define V32(c, off)   ((c)->w[1 + ((off) >> 2)])
#define WV8(c, off, x) (RAWB(c)[4 + (off)] = (u8)(x))
#define WV16(c, off, x) wr16p(RAWB(c) + 4 + (off), (u16)(x))
#define WV32(c, off, x) ((c)->w[1 + ((off) >> 2)] = (u32)(x))
/* object base access macros (object offset = v6 offset + 4) */
#define O8(c, off)    (RAWB(c)[(off)])
#define O16(c, off)   rd16p(RAWB(c) + (off))
#define O32(c, off)   ((c)->w[(off) >> 2])
#define WO8(c, off, x) (RAWB(c)[(off)] = (u8)(x))
#define WO16(c, off, x) wr16p(RAWB(c) + (off), (u16)(x))
#define WO32(c, off, x) ((c)->w[(off) >> 2] = (u32)(x))

/* ------------------------------------------------------------------ */
/* arithmetic input byte                                              */
/* ------------------------------------------------------------------ */
static int arith_next_byte(FPWCtx *c)
{
    if (c->inpos >= c->inlen) {
        c->err = 1;
        return 0;
    }
    return (int)c->in[c->inpos++];
}

/* ------------------------------------------------------------------ */
/* RNG table functions (sub_40A8F8 etc) -- base is v6                 */
/* ------------------------------------------------------------------ */
static i32 rng_pair(FPWCtx *c, i32 idx, u8 a3, u8 a4)
{
    const u8 *v = RAWB(c) + 4;
    u32 x1 = rd32p(v + 4 + 4 * ((u32)a3 + ((idx & 0x1F) << 8)));
    u32 x2 = rd32p(v + 4 + 4 * ((u32)a4 + (((idx + 1) & 0x1F) << 8)));
    return (i32)(x1 + x2);
}

static i32 rng_triple(FPWCtx *c, i32 idx, u8 a3, u8 a4, u8 a5)
{
    const u8 *v = RAWB(c) + 4;
    u32 x1 = rd32p(v + 4 + 4 * ((u32)a3 + ((idx & 0x1F) << 8)));
    u32 x2 = rd32p(v + 4 + 4 * ((u32)a5 + (((idx + 2) & 0x1F) << 8)));
    u32 x3 = rd32p(v + 4 + 4 * ((u32)a4 + (((idx + 1) & 0x1F) << 8)));
    return (i32)(x1 + x2 + x3);
}

static i32 rng_quad(FPWCtx *c, i32 idx, u8 a3, u8 a4, u8 a5, u8 a6)
{
    const u8 *v = RAWB(c) + 4;
    u32 x1 = rd32p(v + 4 + 4 * ((u32)a3 + ((idx & 0x1F) << 8)));
    u32 x2 = rd32p(v + 4 + 4 * ((u32)a6 + (((idx + 3) & 0x1F) << 8)));
    u32 x3 = rd32p(v + 4 + 4 * ((u32)a5 + (((idx + 2) & 0x1F) << 8)));
    u32 x4 = rd32p(v + 4 + 4 * ((u32)a4 + (((idx + 1) & 0x1F) << 8)));
    return (i32)(x1 + x2 + x3 + x4);
}

static i32 rng_quint(FPWCtx *c, i32 idx, u8 a3, u8 a4, u8 a5, u8 a6, u8 a7)
{
    const u8 *v = RAWB(c) + 4;
    u32 x1 = rd32p(v + 4 + 4 * ((u32)a3 + ((idx & 0x1F) << 8)));
    u32 x2 = rd32p(v + 4 + 4 * ((u32)a7 + (((idx + 4) & 0x1F) << 8)));
    u32 x3 = rd32p(v + 4 + 4 * ((u32)a6 + (((idx + 3) & 0x1F) << 8)));
    u32 x4 = rd32p(v + 4 + 4 * ((u32)a5 + (((idx + 2) & 0x1F) << 8)));
    u32 x5 = rd32p(v + 4 + 4 * ((u32)a4 + (((idx + 1) & 0x1F) << 8)));
    return (i32)(x1 + x2 + x3 + x4 + x5);
}

/* ------------------------------------------------------------------ */
/* mixer model (sub_412282 etc)                                       */
/* ------------------------------------------------------------------ */
FPW_INLINE void mix_push(FPWCtx *c, Mixer *m, i32 val)
{
    (void)c;
    if (!m) return;
    if (m->count >= 0 && m->count < 128) {
        m->inBuf[m->count++] = (i16)val;
        if (m->count < 128)
            m->inBuf[m->count] = 0;
    }
}

FPW_INLINE void mix_push2(FPWCtx *c, Mixer *m, i32 v0, i32 v1)
{
    i32 n;
    (void)c;
    if (!m) return;
    n = m->count;
    if (n >= 0 && n < 128) {
        m->inBuf[n] = (i16)v0;
        if (n + 1 < 128) {
            m->inBuf[n + 1] = (i16)v1;
            m->count = n + 2;
            if (n + 2 < 128) m->inBuf[n + 2] = 0;
        } else {
            m->count = n + 1;
        }
    }
}

static Mixer *mixer_new(FPWCtx *c, i32 arg2, i32 arg3, i32 arg4)
{
    Mixer *m = (Mixer *)calloc(1, sizeof(Mixer));
    if (!m) return NULL;
    m->nSel = arg4;
    m->nAligned = (arg2 + 7) & ~7;
    m->nCtx = arg3;
    m->weights = (i16 *)calloc((size_t)(m->nSel * m->nAligned * m->nCtx), sizeof(i16));
    if (!m->weights) { free(m); return NULL; }
    m->count = 0;
    m->pred[0] = m->pred[1] = m->pred[2] = m->pred[3] = 2048;
    if (m->nSel > 1) {
        m->next = mixer_new(c, m->nSel, 1, 1);
        if (!m->next) { free(m->weights); free(m); return NULL; }
    }
    return m;
}

static void mixer_free(Mixer *m)
{
    if (!m) return;
    if (m->next) mixer_free(m->next);
    free(m->weights);
    free(m);
}

FPW_INLINE i32 mixer_dot(const i16 *in, const i16 *w, i32 len)
{
    i32 acc = 0;
    i32 j = 0;
#ifdef FPW_SSE2
    {
        __m128i a0 = _mm_setzero_si128();
        for (; j + 8 <= len; j += 8) {
            __m128i va = _mm_loadu_si128((const __m128i *)(const void *)(in + j));
            __m128i vw = _mm_loadu_si128((const __m128i *)(const void *)(w + j));
            __m128i p = _mm_madd_epi16(va, vw);
            a0 = _mm_add_epi32(a0, _mm_srai_epi32(p, 8));
        }
        {
            i32 tmp[4];
            _mm_storeu_si128((__m128i *)(void *)tmp, a0);
            acc = tmp[0] + tmp[1] + tmp[2] + tmp[3];
        }
    }
#endif
    for (; j < len; j += 2) {
        i32 s = (i32)w[j] * (i32)in[j] + (i32)w[j + 1] * (i32)in[j + 1];
        acc += (s >> 8);
    }
    return acc;
}

FPW_INLINE void mixer_update_row(i32 len, const i16 *in, i16 *w, i32 delta)
{
    i32 n = (len + 7) & ~7;
    i32 i = 0;
#ifdef FPW_SSE2
    {
        __m128i vd = _mm_set1_epi16((i16)delta);
        __m128i one = _mm_set1_epi16(1);
        for (; i + 8 <= n; i += 8) {
            __m128i vin = _mm_loadu_si128((const __m128i *)(const void *)(in + i));
            __m128i vw = _mm_loadu_si128((const __m128i *)(const void *)(w + i));
            __m128i lo = _mm_mullo_epi16(vd, vin);
            __m128i hi = _mm_mulhi_epi16(vd, vin);
            __m128i sh = _mm_or_si128(_mm_slli_epi16(hi, 1), _mm_srli_epi16(lo, 15));
            __m128i adj = _mm_srai_epi16(_mm_add_epi16(sh, one), 1);
            vw = _mm_adds_epi16(vw, adj);
            _mm_storeu_si128((__m128i *)(void *)(w + i), vw);
        }
    }
#endif
    for (; i < n; i++) {
        i32 prod = delta * (i32)in[i];
        i16 sh = (i16)(prod >> 15);
        i32 upd = (((i32)sh + 1) >> 1);
        i32 val = (i32)w[i] + upd;
        if (val < -32768) val = -32768;
        if (val > 32767) val = 32767;
        w[i] = (i16)val;
    }
}

static void mixer_update_nested(i32 bit, Mixer *m)
{
    i32 v2 = 8 * ((bit << 12) - m->pred[0]);
    i32 i;
    if (v2 == 0x8000) v2--;
    for (i = 0; i < m->count; i++) {
        i32 prod = v2 * (i32)m->inBuf[i];
        i16 sh = (i16)(prod >> 15);
        i32 val = (i32)m->weights[i] + ((((i32)sh + 3) >> 2));
        if (val < -32768) val = -32768;
        if (val > 32767) val = 32767;
        m->weights[i] = (i16)val;
    }
    m->count = 0;
}

static void mixer_update(FPWCtx *c, Mixer *m, i32 bit)
{
    i32 j;
    if (m->nSel > 0) {
        for (j = 0; j < m->nSel; j++) {
            i16 *row = m->weights + m->nAligned * m->sel[j];
            i32 delta = 8 * ((bit << 12) - m->pred[j]);
            if (delta == 0x8000) delta--;
            mixer_update_row(m->count, m->inBuf, row, delta);
        }
    }
    if (m->next)
        mixer_update_nested(bit, m->next);
    m->count = 0;
    (void)c;
}

static i32 mixer_predict(FPWCtx *c, Mixer *m)
{
    Mixer *i = m;
    while (i->nSel > 1) {
        i32 j;
        for (j = 0; j < i->nSel; j++) {
            i16 *row = i->weights + i->nAligned * i->sel[j];
            i32 v4 = mixer_dot(i->inBuf, row, i->count);
            i32 v5 = squash(v4 >> 8);
            i->pred[j] = v5;
            mix_push(c, i->next, (i32)g_inv_squash[v5]);
        }
        i = i->next;
    }
    {
        i16 *row = i->weights + i->nAligned * i->sel[0];
        i32 v6 = mixer_dot(i->inBuf, row, i->count);
        i32 r = squash(v6 >> 8);
        i->pred[0] = r;
        return r;
    }
}

/* ------------------------------------------------------------------ */
/* type A context models (sub_41275E / 412787 / 41296E / 412AC2 ...)  */
/* ------------------------------------------------------------------ */
static void init_pred_table(i16 *tbl)
{
    i32 i;
    for (i = 0; i < 256; i++)
        tbl[i] = (i16)(8 * g_44F5B0[i]);
}

static ModelA *model_a_new(FPWCtx *c, StateMap *sm)
{
    ModelA *m = (ModelA *)calloc(1, sizeof(ModelA));
    (void)c;
    if (!m) return NULL;
    init_pred_table(m->table);
    m->f0 = -1;
    m->f4 = 1;
    m->f8 = 0;
    m->state = NULL;
    m->flag528 = 0;
    m->cacheOff = 0;
    m->f536 = 0;
    m->f540 = 0;
    m->map = sm;
    return m;
}

static SaveModel *save_model_new(FPWCtx *c)
{
    SaveModel *m = (SaveModel *)calloc(1, sizeof(SaveModel));
    (void)c;
    if (!m) return NULL;
    init_pred_table(m->table);
    m->state = NULL;
    m->flag520 = 0;
    return m;
}

FPW_INLINE void save_model_predict(FPWCtx *c, SaveModel *m, i32 a2, Mixer *mixer)
{
    if (m->state)
        mix_push(c, mixer, (i32)g_44F7B0[m->state[a2]]);
    else
        mix_push(c, mixer, 0);
}

FPW_INLINE void save_model_update(FPWCtx *c, SaveModel *m, i32 a2, i32 a3)
{
    u8 *v3 = m->state;
    (void)c;
    if (v3) {
        if (m->flag520) {
            i16 *p = &m->table[v3[a2]];
            i32 val = (a3 << 15) - (i32)(u16)(*p);
            val >>= 7;
            *p = (i16)((u16)(*p) + (u16)val);
        }
        m->flag520 = 0;
        v3[a2] = g_fpw_byte_436970[2 * v3[a2] + a3];
    }
}

/* forward */
FPW_INLINE void model_set_cache(FPWCtx *c, ModelA *m, i32 a2, i32 a3);

FPW_INLINE void model_a19(FPWCtx *c, ModelA *m, i32 prevctx, i32 bit)
{
    u8 *st = m->state;
    (void)c;
    if (st) {
        u8 stv;
        if (m->flag528) {
            i16 *p = &m->table[st[prevctx]];
            i32 val = (bit << 15) - (i32)(u16)(*p);
            val >>= 7;
            *p = (i16)((u16)(*p) + (u16)val);
        }
        m->flag528 = 0;
        stv = st[prevctx];
        {
            const u8 *tab = (m->f0 > 1) ? g_fpw_trans2 : g_fpw_byte_436970;
            st[prevctx] = tab[2 * (i32)stv + bit];
        }
        if (prevctx & 8) {
            i32 v8 = bit | (2 * prevctx);
            m->f4 = v8;
            st[0] = g_fpw_mask_next[((v8 & 0xF) << 8) | st[0]];
        }
    } else if (prevctx & 8) {
        m->f4 = bit | (2 * prevctx);
    }
}

FPW_INLINE void model_a_ac2(FPWCtx *c, i32 prevctx, ModelA *m, i32 bit, i32 bitpos)
{
    StateMap *map;
    u8 *slot;
    i32 f0;
    u32 v33 = 0, v34 = 0, v35 = 0, v36 = 0;

    model_a19(c, m, prevctx, bit);

    if ((bitpos & 3) != 3)
        goto label23;

    map = m->map;
    slot = map->table + m->cacheOff;

    if (m->state) {
        f0 = m->f0;
        m->state = slot + 16;
        if (f0 == 1) {
            v33 = rd32p(slot + 32);
            v34 = rd32p(slot + 36);
            v35 = rd32p(slot + 40);
            v36 = rd32p(slot + 44);
            /* v25=slot+16, v26=slot+32 */
        } else if (f0 == 2) {
            v33 = rd32p(slot + 48);
            v34 = rd32p(slot + 52);
            v35 = rd32p(slot + 56);
            v36 = rd32p(slot + 60);
            wr32p(slot + 48, rd32p(slot + 32));
            wr32p(slot + 52, rd32p(slot + 36));
            wr32p(slot + 56, rd32p(slot + 40));
            wr32p(slot + 60, rd32p(slot + 44));
            wr32p(slot + 8, rd32p(slot + 4));
            /* v25=slot+16, v26=slot+32 */
        } else if (f0 == 3) {
            v33 = rd32p(slot + 64);
            v34 = rd32p(slot + 68);
            v35 = rd32p(slot + 72);
            v36 = rd32p(slot + 76);
            wr32p(slot + 64, rd32p(slot + 48));
            wr32p(slot + 68, rd32p(slot + 52));
            wr32p(slot + 72, rd32p(slot + 56));
            wr32p(slot + 76, rd32p(slot + 60));
            wr32p(slot + 12, rd32p(slot + 8));
            wr32p(slot + 48, rd32p(slot + 32));
            wr32p(slot + 52, rd32p(slot + 36));
            wr32p(slot + 56, rd32p(slot + 40));
            wr32p(slot + 60, rd32p(slot + 44));
            wr32p(slot + 8, rd32p(slot + 4));
        } else {
            goto label23;
        }
        wr32p(slot + 32, rd32p(slot + 16));
        wr32p(slot + 36, rd32p(slot + 20));
        wr32p(slot + 40, rd32p(slot + 24));
        wr32p(slot + 44, rd32p(slot + 28));
        wr32p(slot + 4, rd32p(slot + 0));
        wr32p(slot + 16, v33);
        wr32p(slot + 20, v34);
        wr32p(slot + 24, v35);
        wr32p(slot + 28, v36);
        wr32p(slot + 0, (u32)m->f540);
    } else {
        if (map->mode) {
            m->state = slot + 4;
        } else {
            i32 v38;
            i32 v7, v8;
            m->state = slot + 16;
            v7 = 0;
            {
                i32 k;
                const u8 *p = slot + 64;
                for (k = 0; k < 15; k++)
                    v7 += g_44F9B0[p[1 + k]];
            }
            v38 = 3;
            {
                i32 k;
                const u8 *p = slot + 48;
                v8 = 0;
                for (k = 0; k < 15; k++)
                    v8 += g_44F9B0[p[1 + k]];
            }
            if (v8 + 98304 < v7) {
                v38 = 2;
                v7 = v8;
            }
            {
                i32 k, vv = 0;
                const u8 *p = slot + 32;
                for (k = 0; k < 15; k++)
                    vv += g_44F9B0[p[1 + k]];
                if (vv + 458752 < v7)
                    v38 = 1;
            }
            while (v38 > 0) {
                u8 *dst = slot + 16 + 16 * v38;
                u8 *src = slot + 16 + 16 * (v38 - 1);
                memcpy(dst, src, 16);
                wr32p(slot + 4 * v38, rd32p(slot + 4 * (v38 - 1)));
                v38--;
            }
            m->f0 = 1;
        }
        /* clear state bytes */
        memset(m->state, 0, 16);
        wr32p(slot + 0, (u32)m->f540);
        {
            i32 v15 = 1;
            i32 i;
            for (i = 3; i >= 0; i--) {
                i32 v17 = (m->f4 >> i) & 1;
                u8 *p = m->state + v15;
                u8 v18 = g_fpw_byte_436970[2 * (*p) + v17];
                *p = v18;
                v15 = v17 | (2 * v15);
                *p = g_fpw_byte_436970[2 * v18 + v17];
            }
        }
    }

label23:
    if (bitpos == 3) {
        i32 v30 = (i32)m->map->field4;
        i32 v31 = m->f540 ^ rng_pair(c, 1, (u8)m->f4, (u8)m->f540);
        i32 v32 = rng_pair(c, 0, (u8)m->f4, (u8)m->f536);
        (void)v30;
        model_set_cache(c, m, m->f536 ^ v32, v31);
    }
}

FPW_INLINE void model_set_cache(FPWCtx *c, ModelA *m, i32 a2, i32 a3)
{
    StateMap *v3 = m->map;
    u32 v4, v5;
    i32 v6;
    u8 *v7;
    (void)c;
    m->f536 = a2;
    m->f540 = a3;
    v4 = ((u32)a2) & v3->mask;
    v5 = v3->size;
    if (v4 >= v5) v4 -= v5;
    v6 = v3->mode ? (i32)(20 * v4) : (i32)(80 * v4);
    m->cacheOff = v6;
    v7 = v3->table + v6;
    if (!v3->mode) {
        m->state = v7 + 16;
        if (rd32p(v7 + 0) == (u32)a3) { m->f0 = 0; return; }
        if (rd32p(v7 + 4) == (u32)a3) { m->f0 = 1; m->state = v7 + 32; }
        else if (rd32p(v7 + 8) == (u32)a3) { m->f0 = 2; m->state = v7 + 48; }
        else if (rd32p(v7 + 12) != (u32)a3) { m->state = NULL; return; }
        else { m->f0 = 3; m->state = v7 + 64; }
        return;
    }
    m->state = NULL;
    if (rd32p(v7 + 0) == (u32)a3)
        m->state = v7 + 4;
}

FPW_INLINE void model_a_predict(FPWCtx *c, ModelA *m, i32 a2, Mixer *mixer, i32 a4)
{
    u8 *v4 = m->state;
    (void)c;
    if (!v4) {
        mix_push(c, mixer, 0);
        return;
    }
    {
        i32 v5 = (i32)g_44F7B0[v4[a2]];
        i32 v6 = (*v4 & 0xF) + 16;
        i32 hit = ((v6 >> (4 - (a4 & 3))) == a2);
        i32 term = 16 * (((2 * v6) >> (3 - (a4 & 3))) & 2) - 16;
        v5 += hit * (((*v4 >> 4) + 1) * term);
        mix_push(c, mixer, v5);
    }
}

FPW_INLINE void model_a_predict2(FPWCtx *c, ModelA *m, i32 a3, Mixer *mixer, i32 a4)
{
    u8 *v4 = m->state;
    (void)c;
    if (!v4) {
        mix_push(c, mixer, 0);
        mix_push(c, mixer, 0);
        return;
    }
    {
        u8 *v6 = &v4[a3];
        i32 v5 = (i32)v4[0];
        i32 tblv = (i32)m->table[v4[a3]];
        i32 v10 = (i32)g_inv_squash[tblv >> 3];
        i32 hit = ((((v5 & 0xF) + 16) >> (4 - (a4 & 3))) == a3);
        i32 term = 16 * (((2 * ((v5 & 0xF) + 16)) >> (3 - (a4 & 3))) & 2) - 16;
        v10 += hit * (((v5 >> 4) + 1) * term);
        mix_push2(c, mixer, v10, (i32)g_44F7B0[*v6]);
        m->flag528 = 1;
    }
}

/* ------------------------------------------------------------------ */
/* StateMap constructor (sub_4126F7)                                  */
/* ------------------------------------------------------------------ */
static StateMap *statemap_new(FPWCtx *c, int modeflag, u32 a3)
{
    StateMap *sm = (StateMap *)calloc(1, sizeof(StateMap));
    u32 cnt;
    u32 allocbytes;
    (void)c;
    if (!sm) return NULL;
    sm->mode = (u8)(modeflag != 0);
    sm->field4 = 0;
    if (modeflag) {
        cnt = a3 / 20;
        sm->size = cnt;
        allocbytes = 20 * cnt;
    } else {
        cnt = a3 / 80;
        sm->size = cnt;
        allocbytes = 80 * cnt;
    }
    sm->table = (u8 *)calloc(allocbytes ? allocbytes : 1, 1);
    if (!sm->table) { free(sm); return NULL; }
    {
        u32 m = 1;
        while (m < sm->size) m *= 2;
        sm->mask = m - 1;
    }
    sm->field20 = 0;
    return sm;
}

static void statemap_free(StateMap *sm)
{
    if (!sm) return;
    free(sm->table);
    free(sm);
}

/* ------------------------------------------------------------------ */
/* Range coder table decode (sub_40E8A5)                              */
/* ------------------------------------------------------------------ */
static i32 rc_decode_tree(FPWCtx *c, u16 *tbl, i32 a3)
{
    i32 v10 = 0;
    i32 v4 = (i32)c->ar_high;
    u32 v5 = c->ar_low;
    u32 v12 = c->ar_code;
    i32 v11 = v4;
    u32 v13 = 1;

    while (a3 > 0) {
        u16 *v6 = &tbl[v13];
        u32 v7 = (u32)(*v6);
        u32 v8 = v5 + v7 * ((u32)(v4 - v5) >> 11);
        if (v12 > v8) {
            v5 = v8 + 1;
            v10 |= a3;
            *v6 = (u16)(v7 - (v7 >> 5));
            v13 = 2 * v13 + 1;
        } else {
            v11 = (i32)(v5 + v7 * ((u32)(v4 - v5) >> 11));
            v13 *= 2;
            *v6 = (u16)(v7 + ((2048 - v7) >> 5));
        }
        v4 = v11;
        if (((v5 ^ (u32)v11) & 0xFF000000u) == 0) {
            do {
                v5 <<= 8;
                v4 = (v4 << 8) + 255;
                v12 = (v12 << 8) + (u32)(u8)arith_next_byte(c);
            } while (((v5 ^ (u32)v4) & 0xFF000000u) == 0);
            v11 = v4;
        }
        a3 >>= 1;
    }
    c->ar_low = v5;
    c->ar_high = (u32)v4;
    c->ar_code = v12;
    return v10;
}

static i32 rc_ea8a(FPWCtx *c, i32 a1)
{
    /* a1 = object base context low bits */
    u16 *v4 = c->p46504 + 4 * (a1 & 3);
    u32 i = c->ar_low;
    i32 v17 = (i32)c->ar_high;
    u32 v16 = c->ar_code;
    i32 v5 = (i32)v4[1];
    i32 v6 = (i32)v4[0];
    i32 v15;
    u32 v7, v8;

    if (v6 + v5 > 2000) {
        v4[0] = (u16)((v6 + 1) >> 1);
        v4[1] = (u16)((v5 + 1) >> 1);
    }
    v7 = (u32)v4[0] + (u32)v4[1];
    v8 = i + (u32)v4[0] * ((u32)(v17 - (i32)i) / v7);
    if (v16 > v8) {
        i = v8 + 1;
        while (((i ^ (u32)v17) & 0xFF000000u) == 0) {
            i <<= 8;
            v17 = (v17 << 8) + 255;
            v16 = (v16 << 8) + (u32)(u8)arith_next_byte(c);
        }
        {
            i32 v9 = (i32)v4[3];
            i32 v10 = (i32)v4[2];
            i32 v11;
            u32 v12, v13;
            v4[1] = (u16)(v4[1] + 4);
            if (v10 + v9 > 2000) {
                v4[2] = (u16)((v10 + 1) >> 1);
                v4[3] = (u16)((v9 + 1) >> 1);
            }
            v11 = (i32)v4[2];
            v12 = i + (u32)v11 * ((u32)(v17 - (i32)i) / ((u32)v11 + (u32)v4[3]));
            if (v16 > v12) {
                i = v12 + 1;
                v15 = 2;
                v4[3] = (u16)(v4[3] + 1);
                while (((i ^ (u32)v17) & 0xFF000000u) == 0) {
                    i <<= 8;
                    v17 = (v17 << 8) + 255;
                    v16 = (v16 << 8) + (u32)(u8)arith_next_byte(c);
                }
                v13 = i + ((u32)(v17 - (i32)i) >> 11);
                if (v16 > v13) {
                    i = v13 + 1;
                } else {
                    v17 = (i32)(i + ((u32)(v17 - (i32)i) >> 11));
                    v15 = 4;
                }
            } else {
                v17 = (i32)(i + (u32)v11 * ((u32)(v17 - (i32)i) / ((u32)v4[2] + (u32)v4[3])));
                v15 = 1;
                v4[2] = (u16)(v11 + 1);
            }
        }
    } else {
        v15 = 0;
        v17 = (i32)(i + (u32)v4[0] * ((u32)(v17 - (i32)i) / v7));
        v4[0] = (u16)(v4[0] + 4);
    }
    while (((i ^ (u32)v17) & 0xFF000000u) == 0) {
        i <<= 8;
        v17 = (v17 << 8) + 255;
        v16 = (v16 << 8) + (u32)(u8)arith_next_byte(c);
    }
    c->ar_high = (u32)v17;
    c->ar_low = i;
    c->ar_code = v16;
    return v15;
}

static i32 rc_e985(FPWCtx *c)
{
    i32 v1;
    i32 v3, v8, v9, i;
    i32 v12;
    u32 v4;
    u32 v10;
    v1 = rc_decode_tree(c, c->p46512, (i32)V32(c, 48588));
    if (v1 <= 0) return 1;
    v12 = (i32)c->ar_high;
    v4 = c->ar_low;
    v10 = c->ar_code;
    v3 = v1 - 1;
    v8 = v3;
    v9 = 0;
    for (i = 0; i < (i32)V32(c, 46536 + 4 * v3); i++) {
        u32 v5 = v4 + (((u32)(v12 - (i32)v4)) >> 1);
        i32 v6 = 0;
        if (v10 > v5) {
            v4 = v5 + 1;
            v6 = 1;
        } else {
            v12 = (i32)v5;
        }
        v9 |= v6 << i;
        if (((v4 ^ (u32)v12) & 0xFF000000u) == 0) {
            do {
                v4 <<= 8;
                v12 = (v12 << 8) + 255;
                v10 = (v10 << 8) + (u32)(u8)arith_next_byte(c);
            } while (((v4 ^ (u32)v12) & 0xFF000000u) == 0);
            v3 = v8;
        }
    }
    c->ar_high = (u32)v12;
    c->ar_low = v4;
    c->ar_code = v10;
    return (i32)V32(c, 47560 + 4 * v3) + v9 + 1;
}

static i32 rc_ea68(FPWCtx *c) { return rc_decode_tree(c, c->p46496, 512); }
static i32 rc_ea79(FPWCtx *c) { return rc_decode_tree(c, c->p46500, 512); }
static i32 rc_ed13(FPWCtx *c) { return rc_decode_tree(c, c->p46516, 2); }

/* ------------------------------------------------------------------ */
/* history access helpers                                             */
/* ------------------------------------------------------------------ */
static u8 hist_byte(FPWCtx *c, i32 idx)
{
    i32 hs = (i32)V32(c, 46300);
    if (hs <= 0) return 0;
    idx %= hs;
    if (idx < 0) idx += hs;
    return c->hist[idx];
}

static u32 ring_pos(FPWCtx *c, u32 a2)
{
    u32 hs = V32(c, 46300);
    u32 v5 = a2 - V32(c, 46316);
    if (v5 >= hs) v5 -= hs;
    return v5;
}

/* ------------------------------------------------------------------ */
/* predictor 0 (sub_40BE80)                                           */
/* ------------------------------------------------------------------ */
static i32 pred_be80(FPWCtx *c, u32 a2)
{
    i32 v3 = (i32)V32(c, 46408);
    u32 v5;
    i32 v7, v59, v71, v80, v84, v81, v66;
    i32 v85, v82, v86, v72, v67, v28, v31, v33;
    i32 v75, v76, v61, v62, v34, v39, v60, v40, v41, v42, v43;
    i32 v44, v45, v46, v47, v48, v49, v50, v51, v52, v53, v54, v56, v57;

    if (!v3) return 128;
    v5 = ring_pos(c, a2);
    V32(c, 46472) = 0;
    v7 = (i32)V32(c, 46404);
    v59 = v7;
    if (a2 < (u32)v7)
        return (i32)hist_byte(c, (i32)v5 - v3);

    v71 = ab32((i32)hist_byte(c, (i32)v5 - v3) -
               (i32)hist_byte(c, (i32)v5 - v3 - v7));
    v80 = hist_byte(c, (i32)v5 - v7);
    v84 = hist_byte(c, (i32)v5 - 2 * v7);
    v86 = hist_byte(c, (i32)v5 - v3 - v7);
    v72 = ab32((i32)v86 - (i32)hist_byte(c, (i32)v5 - 2 * v7 - v3))
        + v71 + ab32((i32)v80 - (i32)v84);

    v81 = hist_byte(c, (i32)v5 - v3);
    v66 = ab32((i32)v81 - (i32)hist_byte(c, (i32)v5 - 2 * v3));
    v85 = hist_byte(c, (i32)v5 - v7);
    v82 = hist_byte(c, (i32)v5 - v3 - v7);
    v28 = v3 - v7;
    v31 = hist_byte(c, (i32)v5 + v28);
    v67 = ab32((i32)v85 - (i32)v82) + v66
        + ab32((i32)v31 - (i32)hist_byte(c, (i32)v5 - v7));
    v33 = v72 + v67;

    V32(c, 46476) = 7;
    if (v33 >= 5) {
        if (v33 >= 15) {
            if (v33 >= 25) {
                if (v33 >= 42) {
                    if (v33 >= 60) {
                        if (v33 >= 85) {
                            if (v33 < 140) V32(c, 46476) = 6;
                        } else V32(c, 46476) = 5;
                    } else V32(c, 46476) = 4;
                } else V32(c, 46476) = 3;
            } else V32(c, 46476) = 2;
        } else V32(c, 46476) = 1;
    } else V32(c, 46476) = 0;

    v75 = 128; v76 = 128; v61 = 128; v62 = 128;
    v34 = v3;
    if (a2 >= (u32)v34)
        v75 = hist_byte(c, (i32)v5 - v3);
    if (v5 >= (u32)v59)
        v76 = hist_byte(c, (i32)v5 - v7);
    if (v5 >= (u32)v59 + (u32)v34)
        v61 = hist_byte(c, (i32)v5 - v3 - v7);
    if (v5 >= (u32)v59 - (u32)v34)
        v62 = hist_byte(c, (i32)v5 + v28);

    v39 = v72 - v67;
    if (v39 <= 70) {
        v60 = v67 - v72;
        if (v60 > 70) {
            v40 = v76;
        } else {
            v40 = (v75 + v76) / 2 + (v62 - v61) / 4;
            if (v39 > 32) {
                v41 = v75;
                v42 = (v40 + v41 + 1) / 2;
                v40 = v42;
            } else if (v39 <= 8) {
                if (v60 > 32) {
                    v41 = v76;
                    v42 = (v40 + v41 + 1) / 2;
                    v40 = v42;
                } else if (v60 > 8) {
                    v43 = v76;
                    v42 = (3 * v40 + v43 + 2) / 4;
                    v40 = v42;
                }
            } else {
                v43 = v75;
                v42 = (3 * v40 + v43 + 2) / 4;
                v40 = v42;
            }
        }
    } else {
        v40 = v75;
    }

    v44 = ((i32)V32(c, 46476) << 8)
        | (v75 > v40) | (2 * (v76 > v40))
        | (4 * (v61 > v40)) | (8 * (v62 > v40));
    V32(c, 46472) = (u32)v44;
    v45 = hist_byte(c, (i32)v5 - 2 * v3);
    v46 = v44 | (16 * (v45 > v40));
    V32(c, 46472) = (u32)v46;
    v47 = hist_byte(c, (i32)v5 - 2 * v7);
    v48 = v46 | (32 * (v47 > v40));
    V32(c, 46472) = (u32)v48;
    v49 = hist_byte(c, (i32)v5 - v3);
    v50 = hist_byte(c, (i32)v5 - 2 * v3);
    v51 = v48 | (((2 * (i32)v49 - (i32)v50 > v40) ? 1 : 0) << 6);
    V32(c, 46472) = (u32)v51;
    v52 = hist_byte(c, (i32)v5 - v7);
    v53 = hist_byte(c, (i32)v5 - 2 * v7);
    v54 = v51 | (((2 * (i32)v52 - (i32)v53 > v40) ? 1 : 0) << 7);
    V32(c, 46472) = (u32)v54;
    v56 = c->p46484[v54];
    v57 = 2 * v7;
    if (v56 > 0 && (v72 + v67) > 15 && a2 > (u32)v57) {
        v40 += (v56 / 2 + c->p46480[v54]) / v56;
    }
    if (v40 < 0) v40 = 0;
    if (v40 > 255) return 255;
    return v40;
}

/* ------------------------------------------------------------------ */
/* predictor 1 (sub_40C3B3)                                           */
/* ------------------------------------------------------------------ */
static i32 pred_c3b3(FPWCtx *c, u32 a2)
{
    u32 v5;
    i32 v3, v36, v6, v8, v44, v9, v11, v46, v48;
    i32 v14, v20, v21, v35, v32, v49, v38, v47;
    i32 v22, v33, v45, v23, v43, v39, v50, v25, v34, v26, v27, v29, v30, v40;

    v3 = pred_be80(c, a2);
    v36 = v3;
    V32(c, 46456) = (u32)v3;
    v5 = ring_pos(c, a2);
    v6 = (i32)V32(c, 46408);
    v8 = hist_byte(c, (i32)v5 - v6);
    v44 = (i32)v8 - (i32)hist_byte(c, (i32)v5 - 1 - v6);
    v9 = (i32)V32(c, 46404);
    v11 = hist_byte(c, (i32)v5 - v9);
    v46 = (i32)v11 - (i32)hist_byte(c, (i32)v5 - 1 - v9);
    v14 = hist_byte(c, (i32)v5 - v6 - v9);
    v48 = v44 + v46 + (i32)hist_byte(c, (i32)v5 - 1 - v6 - v9) - (i32)v14;
    V32(c, 46460) = (u32)v48;
    if (v48 < (v44 < v46 ? v44 : v46))
        V32(c, 46460) = (u32)(v44 < v46 ? v44 : v46);
    {
        i32 mx = (v44 > v46 ? v44 : v46);
        if ((i32)V32(c, 46460) > mx)
            V32(c, 46460) = (u32)mx;
    }

    v21 = (i32)hist_byte(c, (i32)v5 - 1);
    v20 = V32(c, 46488) + a2;
    v49 = (u16)v20;
    v35 = (u16)(v20 - (u32)(2 * v9));
    v40 = (i16)v6;
    v32 = 2 * (u16)(v35 - v40);
    v38 = (u16)(v20 - 2 * (u32)v40);
    v47 = 2 * (u16)(v38 - (u16)V32(c, 46404));
    v22 = (i32)V32(c, 46404);
    v33 = (u16)(v49 - v40);
    v45 = 2 * (u16)(v49 - v40 - v22);
    v23 = v40 - v22;
    v43 = 2 * (u16)(v49 + v23);
    v39 = 2 * (i32)v38;
    v50 = 2 * (i32)v35;
    v25 = 2 * (i32)v33;
    v34 = 2 * (u16)(v49 - v22);
    v26 = (u8)(V8(c, 46460) + (u8)v21);
    V32(c, 46460) = (u32)v26;

    v27 = c->p46444[v32 / 2] + c->p46444[v47 / 2] + c->p46444[v45 / 2]
        + c->p46444[v43 / 2] + c->p46444[v39 / 2] + c->p46444[v50 / 2]
        + c->p46444[v25 / 2] + c->p46444[v34 / 2];
    v29 = c->p46448[v47 / 2] + c->p46448[v45 / 2] + c->p46448[v43 / 2]
        + c->p46448[v25 / 2] + c->p46448[v39 / 2] + c->p46448[v50 / 2]
        + c->p46448[v34 / 2] + c->p46448[v32 / 2];
    v30 = (i32)v27 + 2 * (i32)v29;
    if (v30 >= 6)
        return ((i32)v27 * v26 + 2 * (i32)v29 * v36 + v30 / 2) / v30;
    return (v26 + v36 + 1) / 2;
}

/* ------------------------------------------------------------------ */
/* predictor 2 (sub_40C673)                                           */
/* ------------------------------------------------------------------ */
static i32 pred_c673(FPWCtx *c, u32 a2)
{
    u32 v6;
    i32 v4, v51, v7, v9, v72, v10, v65, v73, v68;
    i32 v12;
    i32 v15, v74, v70, v75, v66, v69, v28, v34, v61, v71;
    u32 v40, v42;
    u32 ii, v45, v46, v47, v48, v49;
    i32 result;
    u16 d7, d10;
    u32 idx[8];

    v4 = pred_be80(c, a2);
    v51 = v4;
    V32(c, 46456) = (u32)v4;
    v6 = ring_pos(c, a2);
    v7 = (i32)V32(c, 46408);
    d7 = (u16)v7;
    v9 = hist_byte(c, (i32)v6 - v7);
    v72 = v9;
    v65 = v72 - (i32)hist_byte(c, (i32)v6 - v7 - 1);
    v10 = (i32)V32(c, 46404);
    d10 = (u16)v10;
    v12 = hist_byte(c, (i32)v6 - v10);
    v73 = v12;
    v68 = v73 - (i32)hist_byte(c, (i32)v6 - v10 - 1);
    v15 = hist_byte(c, (i32)v6 - v7 - v10);
    v74 = v15;
    v70 = v65 + v68 + (i32)hist_byte(c, (i32)v6 - v7 - v10 - 1) - v74;
    V32(c, 46460) = (u32)v70;
    if (v70 < (v65 < v68 ? v65 : v68))
        V32(c, 46460) = (u32)(v65 < v68 ? v65 : v68);
    {
        i32 mx = (v65 > v68 ? v65 : v68);
        if ((i32)V32(c, 46460) > mx) V32(c, 46460) = (u32)mx;
    }
    V32(c, 46460) = (u32)(u8)(V8(c, 46460) + hist_byte(c, (i32)v6 - 1));

    v75 = hist_byte(c, (i32)v6 - v7);
    v66 = v75 - (i32)hist_byte(c, (i32)v6 - v7 - 2);
    v69 = (i32)hist_byte(c, (i32)v6 - v10) - (i32)hist_byte(c, (i32)v6 - v10 - 2);
    v28 = v69 + (i32)hist_byte(c, (i32)v6 - v7 - v10 - 2)
        - (i32)hist_byte(c, (i32)v6 - v7 - v10);
    V32(c, 46464) = (u32)(v66 + v28);
    if (v66 + v28 < (v66 < v69 ? v66 : v69))
        V32(c, 46464) = (u32)(v66 < v69 ? v66 : v69);
    {
        i32 mx = (v66 > v69 ? v66 : v69);
        if ((i32)V32(c, 46464) > mx) V32(c, 46464) = (u32)mx;
    }
    v34 = (i32)(u8)(V8(c, 46464) + hist_byte(c, (i32)v6 - 2));
    V32(c, 46464) = (u32)v34;
    v61 = v34;

    v71 = V32(c, 46488) + a2;
    idx[0] = (u16)(v71 - d10);
    idx[1] = (u16)(v71 - 2 * (u32)d10 - (u32)d7);
    idx[2] = (u16)(v71 - (u32)d10 - (u32)d7);
    idx[3] = (u16)(v71 + (u32)d7 - (u32)d10);
    idx[4] = (u16)(v71 - 2 * (u32)d7);
    idx[5] = (u16)(v71 - (u32)d10 - 2 * (u32)d7);
    idx[6] = (u16)(v71 - (u32)d7);
    idx[7] = (u16)(v71 - 2 * (u32)d10);

    v40 = 0; v42 = 0; ii = 0;
    {
        int k;
        for (k = 0; k < 8; k++) {
            v40 += c->p46444[idx[k]];
            v42 += c->p46448[idx[k]];
            ii += c->p46452[idx[k]];
        }
    }
    while (v40 > 0x4000u || v42 > 0x4000u || ii > 0x4000u) {
        v40 >>= 1;
        v42 >>= 1;
        ii >>= 1;
    }
    v45 = ii;
    v46 = v40 * ii;
    v47 = v42 * v45;
    v48 = v40 * v42;
    v49 = v40 * v42 + 2 * (v46 + 2 * v47);
    if (v49 >= 6) {
        if (v49 <= 0x100000u) {
            result = (i32)((v48 * (u32)v61 + 2 * (v46 * V32(c, 46460) + 2 * v47 * (u32)v51) + v49 / 2) / v49);
        } else {
            u32 hi = 0, lo = 0;
            lo = v49 >> 1;
            add_mul32(&hi, &lo, v48, (u32)v61);
            add_mul32(&hi, &lo, (u32)v51, (u32)(4 * (i32)v47));
            add_mul32(&hi, &lo, V32(c, 46460), (u32)(2 * (i32)v46));
            result = (i32)div64_32(hi, lo, v49);
        }
    } else {
        result = (v51 + 2 * (v61 + 2 * (i32)V32(c, 46460)) + 3) / 7;
    }
    if (result < 0) result = 0;
    if (result > 255) return 255;
    return result;
}

/* ------------------------------------------------------------------ */
/* context update (sub_40CB44)                                        */
/* ------------------------------------------------------------------ */
static i32 ctx_update(FPWCtx *c, i32 a2, u32 a3)
{
    i32 v5, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17;
    i32 v18, v19, v20, v21, v22, v23, v24, v25, v27, v28, v29, v31, v32, v33;
    i32 v34, v35, v36, v37, v39, v40, v41, v44, v45, v46, v47, v48, v49;
    i32 v50, v51l, v53, v54, v55, v56, v59, v60, v61, v62, v63;
    u32 off;

    /* shift bytes 33825..33840 */
    for (off = 33840; off > 33824; off--)
        WV8(c, off, V8(c, off - 1));
    WV8(c, 33824, a2);

    for (v5 = 3, off = 36928 + 4 * (u32)a2; v5 > 0; v5--, off -= 1024) {
        v8 = (i32)V32(c, off - 1024);
        WV32(c, off, v8);
        if (a3 - (u32)v8 >= V32(c, 46300))
            WV32(c, off, 0);
    }
    WV32(c, 4 * (u32)a2 + 33856, a3);
    v9 = (i32)(a3 - V32(c, 33856));
    WV16(c, 32800, (u16)(a2 | (V8(c, 33825) << 8)));
    v10 = (i32)V32(c, 46300);
    if (v9 >= v10)
        WV32(c, 33856, 0);
    if ((i32)(a3 - V32(c, 34876)) >= v10) WV32(c, 34876, 0);
    if ((i32)(a3 - V32(c, 37056)) >= v10) WV32(c, 37056, 0);
    if ((i32)(a3 - V32(c, 36968)) >= v10) WV32(c, 36968, 0);
    if ((i32)(a3 - V32(c, 36980)) >= v10) WV32(c, 36980, 0);

    v11 = (i32)V32(c, 33856);
    v12 = (i32)V32(c, 37056);
    v13 = (v11 < v12 && (i32)V32(c, 34876) < v12);
    WV8(c, 33813, v13);
    v15 = 1;
    if (!v13) {
        v14 = (i32)V32(c, 36968);
        if (v11 >= v14 || (i32)V32(c, 34876) >= v14) v15 = 0;
    }
    WV8(c, 33813, v15);
    v17 = 1;
    if (!v15) {
        v16 = (i32)V32(c, 36980);
        if (v11 >= v16 || (i32)V32(c, 34876) >= v16) v17 = 0;
    }
    WV8(c, 33813, v17);

    v18 = (i32)V32(c, 32772);
    if (v18 < 3) {
        if (a2 <= 32) {
            v20 = (i32)V32(c, 33820);
            if (v20 <= 0) goto label42;
            v21 = (i32)V32(c, 33700);
            v22 = 2 * v20;
            v23 = v21 ^ rng_pair(c, v22, (u8)v21, (u8)(v21 >> 10));
            v24 = (i32)V32(c, 33724);
            WV32(c, 33700, v23);
            WV32(c, 33724, v24 ^ rng_pair(c, v22 + 1, (u8)v24, (u8)(v24 >> 10)));
            for (v25 = 5, off = 33768; v25 > 0; v25--, off -= 4) {
                v27 = (i32)V32(c, off);
                WV32(c, off - 48, v27 ^ (i32)V32(c, off - 52));
                WV32(c, off - 24, v27 ^ (i32)V32(c, off - 28));
            }
            WV32(c, 33820, 0);
            WV32(c, 33700, 1727708290u);
            WV32(c, 33724, (u32)(-1165225929));
        } else {
            v59 = (u8)a2;
            if (v18 > 0 && (u32)(a2 - 65) <= 0x19u)
                v59 = (u8)(a2 + 32);
            v19 = (i32)V32(c, 33820);
            WV32(c, 33700, V32(c, 33700) ^ (u32)rng_pair(c, 2 * v19, v59, (u8)V32(c, 33700)));
            WV32(c, 33724, V32(c, 33724) ^ (u32)rng_pair(c, 2 * v19 + 1, v59, (u8)V32(c, 33724)));
            WV32(c, 33820, v19 + 1);
        }
label42:
        if (g_fpw_byte_436B70[(u8)a2] <= 1) {
            if (V8(c, 33812)) {
                v61 = (u8)a2;
                if (a2 != 46 && a2 != 44) v61 = 32;
                v33 = (i32)V32(c, 33604);
                v34 = 2 * (i32)V8(c, 33816);
                v35 = v33 ^ rng_triple(c, 2 * V8(c, 33816), (u8)v61, (u8)v33, (u8)(v33 >> 10));
                v36 = (i32)V32(c, 33628);
                WV32(c, 33604, v35);
                WV32(c, 33628, v36 ^ rng_triple(c, v34 + 1, (u8)v61, (u8)v36, (u8)(v36 >> 10)));
                for (v37 = 5, off = 33768; v37 > 0; v37--, off -= 4) {
                    v39 = (i32)V32(c, off);
                    WV32(c, off - 144, v39 ^ (i32)V32(c, off - 148));
                    WV32(c, off - 120, v39 ^ (i32)V32(c, off - 124));
                }
                WV32(c, 33816, 0);
                WV32(c, 33604, 1058553888u);
                WV32(c, 33628, 683133097u);
                WV8(c, 33812, 0);
            }
            if ((i32)V32(c, 32772) < 1) {
                v40 = 2 * (i32)V8(c, 33816);
                WV32(c, 33652, V32(c, 33652) ^ (u32)rng_pair(c, 2 * V8(c, 33816), (u8)a2, (u8)V32(c, 33652)));
                WV32(c, 33676, V32(c, 33676) ^ (u32)rng_pair(c, v40 + 1, (u8)a2, (u8)V32(c, 33676)));
            }
            WV32(c, 33816, V32(c, 33816) + 1);
        } else {
            if (!V8(c, 33812)) {
                if ((i32)V32(c, 32772) < 1) {
                    v28 = 2 * (i32)V8(c, 33816);
                    WV32(c, 33652, V32(c, 33652) ^ (u32)rng_pair(c, 2 * V8(c, 33816),
                        (u8)V32(c, 33652), (u8)(V32(c, 33652) >> 10)));
                    WV32(c, 33676, V32(c, 33676) ^ (u32)rng_pair(c, v28 + 1,
                        (u8)V32(c, 33676), (u8)(V32(c, 33676) >> 10)));
                    for (v29 = 5, off = 33768; v29 > 0; v29--, off -= 4) {
                        v31 = (i32)V32(c, off);
                        WV32(c, off - 96, v31 ^ (i32)V32(c, off - 100));
                        WV32(c, off - 72, v31 ^ (i32)V32(c, off - 76));
                    }
                    WV32(c, 33652, 260149763u);
                    WV32(c, 33676, 210897492u);
                }
                WV32(c, 33816, 0);
                WV8(c, 33812, 1);
            }
            v60 = (u8)a2;
            if ((u32)(a2 - 65) <= 0x19u) v60 = (u8)(a2 + 32);
            v32 = (i32)V32(c, 33816);
            WV32(c, 33604, V32(c, 33604) ^ (u32)rng_pair(c, 2 * v32, v60, (u8)V32(c, 33604)));
            WV32(c, 33628, V32(c, 33628) ^ (u32)rng_pair(c, 2 * v32 + 1, v60, (u8)V32(c, 33628)));
            WV32(c, 33816, v32 + 1);
        }
    }

    v41 = (i32)V32(c, 46380);
    v62 = v41;
    if (v41 > 1) {
        off = 33088 + 4 * (u32)v62;
        do {
            i32 x = (i32)V32(c, off);
            WV32(c, off + 4, x ^ (u32)rng_pair(c, 2 * v62, (u8)a2, (u8)x));
            {
                i32 y = (i32)V32(c, off + 256);
                WV32(c, off + 260, y ^ (u32)rng_pair(c, 2 * v62 + 1, (u8)a2, (u8)y));
            }
            v62--;
            off -= 4;
        } while (v62 > 1);
    }

    WV32(c, 33096, V32(c, 4 * (u32)(u8)a2 + 4));
    WV32(c, 33352, V32(c, 4 * (u32)(u8)a2 + 1028));

    v44 = (V8(c, 46400) == 0);
    if (!v44) {
        v45 = (i32)V32(c, 46408);
        if (v45 >= 2) {
            v46 = (v45 == 2) ? pred_c3b3(c, a3) : pred_c673(c, a3);
        } else {
            v46 = pred_be80(c, a3);
        }
        WV32(c, 46468, v46);
    }

    if ((i32)V32(c, 32772) < 3) {
        v47 = (i32)V32(c, 4 * (u32)a2 + 34880);
        v48 = (i32)V32(c, 4 * (u32)a2 + 35904);
        v49 = (i32)V32(c, 4 * (u32)a2 + 33856) - v47;
        v50 = v47 - v48;
        if (v49 > 3 && v49 == v50 &&
            v50 == v48 - (i32)V32(c, 4 * (u32)a2 + 36928) && a2 != 0) {
            i32 count;
            v51l = 1;
            WV32(c, 46328, (u32)(v49 == (i32)V32(c, 46320)));
            count = 1;
            off = 46372;
            for (v63 = 8; v63 > 0; v63--) {
                i32 val = (i32)V32(c, off - 4);
                if (val == v49) count++;
                WV32(c, off, (u32)val);
                if (val == (i32)V32(c, 46320))
                    WV32(c, 46328, V32(c, 46328) + 1);
                off -= 4;
            }
            (void)v51l;
            {
                i32 lo = (i32)V32(c, 46328);
                v53 = (lo == 0);
                WV32(c, 46340, (u32)v49);
                v54 = lo + v53;
                WV32(c, 46328, (u32)v54);
                if (count <= v54) {
                    if (v49 != (i32)V32(c, 46320)) {
                        WV32(c, 46324, (u32)v49);
                        WV32(c, 46332, (u32)count);
                    }
                    goto label91;
                }
                v55 = (i32)V32(c, 46320);
                if (!(v49 >= v55 && v55 >= 31 && (v49 % v55) == 0)) {
                    WV32(c, 46324, (u32)v55);
                    WV32(c, 46332, (u32)v54);
                    WV32(c, 46328, (u32)count);
                    WV32(c, 46320, (u32)v49);
                }
                goto label91;
            }
        } else {
            if (v49 > 2 && v49 == v50 && (i32)V32(c, 46328) == 0) {
                WV32(c, 46324, (u32)v49);
                WV32(c, 46328, 1);
                WV32(c, 46320, (u32)v49);
            }
        }
label91:
        v56 = (i32)V32(c, 46336);
        if (v56 > 0) WV32(c, 46320, (u32)v56);
        while ((i32)V32(c, 46320) > (i32)(V32(c, 46300) / 8))
            WV32(c, 46320, V32(c, 46320) >> 1);
        WV32(c, 46320, V32(c, 46320) + (V32(c, 46320) == 0));
    }
    WV32(c, 32776, 0);
    WV32(c, 32780, 1);
    WV32(c, 32784, 1);
    return 1;
}

/* ------------------------------------------------------------------ */
/* prepare context models (sub_40D1EE)                                */
/* ------------------------------------------------------------------ */
static void pred_d1ee(FPWCtx *c, u32 a2)
{
    i32 v84 = (i32)V8(c, 33824);
    i32 mode = (i32)V32(c, 32772);

    if (mode < 2) {
        i32 v99 = 0;
        if ((i32)V32(c, 32788) >= 2) {
            i32 k = 0;
            do {
                if (v99 + 2 > 8) break;
                v99++;
                if (c->ctx_models[k])
                    model_set_cache(c, c->ctx_models[k],
                        (i32)V32(c, 33100 + 4 * k),
                        (i32)V32(c, 33356 + 4 * k));
                k++;
            } while (v99 + 2 <= (i32)V32(c, 32788));
        }
        {
            i32 v106 = 12;
            if ((i32)V32(c, 32788) >= 12) {
                i32 k = 0;
                do {
                    i32 idx = v99 + k;
                    if (idx < 16 && c->ctx_models[idx])
                        model_set_cache(c, c->ctx_models[idx],
                            (i32)V32(c, 33140 + 16 * k),
                            (i32)V32(c, 33396 + 16 * k));
                    v106 += 4;
                    k++;
                } while (v106 <= (i32)V32(c, 32788));
            }
        }
    } else if (V8(c, 32844)) {
        /* dead branch in this codec variant */
    } else {
        if (c->ctx_models[0])
            model_set_cache(c, c->ctx_models[0], (i32)V32(c, 33100), (i32)V32(c, 33356));
        if (c->ctx_models[1])
            model_set_cache(c, c->ctx_models[1], (i32)V32(c, 33104), (i32)V32(c, 33360));
        if (c->ctx_models[2])
            model_set_cache(c, c->ctx_models[2], (i32)V32(c, 33108), (i32)V32(c, 33364));
        if (mode == 2 && c->ctx_models[3])
            model_set_cache(c, c->ctx_models[3], (i32)V32(c, 33116), (i32)V32(c, 33372));
    }

    if (c->sv33084) c->sv33084->state = c->p32804;
    if (c->sv33088) c->sv33088->state = c->p32808 + ((u32)v84 << 8);

    if (mode < 3) {
        if (!V8(c, 46400)) {
            if (c->m32980[0])
                model_set_cache(c, c->m32980[0], (i32)V32(c, 33604), (i32)V32(c, 33628));
            if (c->m32980[1])
                model_set_cache(c, c->m32980[1],
                    (i32)V32(c, 33700) - (i32)V32(c, 33704),
                    (i32)V32(c, 33724) - (i32)V32(c, 33728));
            if (mode < 1) {
                if (c->m32980[2])
                    model_set_cache(c, c->m32980[2],
                        (i32)V32(c, 33700) + (i32)V32(c, 33708),
                        (i32)V32(c, 33724) + (i32)V32(c, 33732));
                if (c->m32980[3])
                    model_set_cache(c, c->m32980[3],
                        (i32)V32(c, 33700) - (i32)V32(c, 33712),
                        (i32)V32(c, 33724) - (i32)V32(c, 33736));
                if (c->m32980[4])
                    model_set_cache(c, c->m32980[4], (i32)V32(c, 33652), (i32)V32(c, 33676));
                if (c->m32980[5])
                    model_set_cache(c, c->m32980[5],
                        (i32)V32(c, 33652) - (i32)V32(c, 33656),
                        (i32)V32(c, 33676) - (i32)V32(c, 33680));
            }
        }
        {
            u8 v85 = (u8)(V8(c, 33813) * (V8(c, 33820) + 1));
            i32 v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17;
            v6 = rng_triple(c, 22, V8(c, 33825), V8(c, 33826), v85);
            v7 = rng_triple(c, 21, V8(c, 33825), V8(c, 33826), v85);
            if (c->m33016[0]) model_set_cache(c, c->m33016[0], v7, v6);
            v8 = rng_quint(c, 16, V8(c, 33827), V8(c, 33831), V8(c, 33835), V8(c, 33839), v85);
            v9 = rng_quint(c, 15, V8(c, 33827), V8(c, 33831), V8(c, 33835), V8(c, 33839), v85);
            if (c->m33016[1]) model_set_cache(c, c->m33016[1], v9, v8);
            if (mode < 2) {
                v10 = rng_triple(c, 4, V8(c, 33824), V8(c, 33828), v85);
                v11 = rng_triple(c, 3, V8(c, 33824), V8(c, 33828), v85);
                if (c->m33016[2]) model_set_cache(c, c->m33016[2], v11, v10);
                v12 = rng_triple(c, 20, V8(c, 33826), V8(c, 33827), v85);
                v13 = rng_triple(c, 19, V8(c, 33826), V8(c, 33827), v85);
                if (c->m33016[3]) model_set_cache(c, c->m33016[3], v13, v12);
            }
            if (mode < 1) {
                v14 = rng_quint(c, 13, V8(c, 33825), V8(c, 33827), V8(c, 33829), V8(c, 33831), v85);
                v15 = rng_quint(c, 12, V8(c, 33825), V8(c, 33827), V8(c, 33829), V8(c, 33831), v85);
                if (c->m33016[4]) model_set_cache(c, c->m33016[4], v15, v14);
                v16 = rng_quint(c, 17, V8(c, 33825), V8(c, 33829), V8(c, 33833), V8(c, 33837), v85);
                v17 = rng_quint(c, 16, V8(c, 33825), V8(c, 33829), V8(c, 33833), V8(c, 33837), v85);
                if (c->m33016[5]) model_set_cache(c, c->m33016[5], v17, v16);
                if (c->m33016[6]) model_set_cache(c, c->m33016[6], (i32)V32(c, 33096), (i32)V32(c, 33352));
                if (c->m33016[7]) model_set_cache(c, c->m33016[7], (i32)V32(c, 33100), (i32)V32(c, 33356));
            }

            {
                i32 v18 = (i32)ring_pos(c, a2);
                i32 v19 = (i32)V32(c, 46300);
                i32 v20 = (i32)V32(c, 46320);
                i32 v22 = (i32)hist_byte(c, v18 - 2 * v20);
                i32 v24 = (i32)hist_byte(c, v18 - v20);
                u8 v95 = (u8)v22;
                u8 v110 = (u8)v22;
                u8 v100 = (u8)v24;
                i32 v107 = 1;
                i32 v25, v26;
                (void)v19;
                v25 = rng_triple(c, 3, (u8)v24, v95, (u8)v20);
                v26 = rng_triple(c, 2, v100, v110, (u8)v20);
                if (c->m33052[0]) model_set_cache(c, c->m33052[0], v26, v25);

                if (mode < 2) {
                    i32 v28 = (i32)hist_byte(c, v18 - 1);
                    i32 v29 = (i32)V32(c, 46320);
                    i32 v32 = (i32)hist_byte(c, v18 - v29 - 1);
                    i32 v33 = (i32)hist_byte(c, v18 - v29);
                    i32 v37, v38;
                    u8 v96 = (u8)v33, v93 = (u8)v28, v86 = (u8)v32, v102 = (u8)v33;
                    i32 v111 = v28;
                    v107 = 2;
                    v37 = rng_quad(c, 5, v96, (u8)v32, (u8)v111, (u8)v29);
                    v38 = rng_quad(c, 4, v102, v86, v93, (u8)v29);
                    if (c->m33052[1]) model_set_cache(c, c->m33052[1], v38, v37);
                }
                if (mode < 1) {
                    i32 v39 = (i32)V32(c, 46320);
                    i32 v42 = (i32)hist_byte(c, v18 - v39);
                    i32 v43 = v42;
                    i32 v44, v45, v46;
                    u8 v112 = (u8)v43;
                    (void)v42;
                    v44 = v107++;
                    v45 = rng_pair(c, 1, (u8)v42, (u8)v39);
                    v46 = rng_pair(c, 0, v112, (u8)v39);
                    if (c->m33052[v44]) model_set_cache(c, c->m33052[v44], v46, v45);
                }
                if (mode < 2) {
                    i32 v113 = (V8(c, 33824) >> 4) ^ (16 * (V8(c, 33825) >> 4));
                    i32 v103 = (V8(c, 33826) >> 4) ^ (16 * (V8(c, 33827) >> 4));
                    i32 v108;
                    i32 v49, v50, v51;
                    if (mode < 1) {
                        i32 v48 = v107++;
                        if (c->m33052[v48])
                            model_set_cache(c, c->m33052[v48],
                                (i32)V32(c, 19460 + 4 * (u8)v113),
                                (i32)V32(c, 20484 + 4 * (u8)v113));
                    }
                    v49 = v107;
                    v108 = v107 + 1;
                    v50 = rng_pair(c, 21, (u8)v113, (u8)v103);
                    v51 = rng_pair(c, 20, (u8)v113, (u8)v103);
                    if (c->m33052[v49]) model_set_cache(c, c->m33052[v49], v51, v50);
                    {
                        i32 v52 = (i32)V32(c, 46320);
                        i32 v114 = (i32)hist_byte(c, v18 - v52);
                        i32 v58 = (i32)hist_byte(c, v18 - 2 * v52);
                        i32 v62 = (v114 >> 4) ^ (16 * (v58 >> 4));
                        i32 v104 = ((i32)hist_byte(c, v18 - 3 * v52) >> 4)
                                  ^ (16 * ((i32)hist_byte(c, v18 - 4 * v52) >> 4));
                        if (mode < 1) {
                            i32 v63 = v108++;
                            i32 v64 = rng_pair(c, 24, (u8)v62, 0);
                            i32 v65 = rng_pair(c, 23, (u8)v62, 0);
                            if (c->m33052[v63]) model_set_cache(c, c->m33052[v63], v65, v64);
                        }
                        {
                            i32 v66 = v108;
                            i32 v67 = rng_triple(c, 25, (u8)v62, (u8)v104, 0);
                            i32 v68 = rng_triple(c, 24, (u8)v62, (u8)v104, 0);
                            v107 = v108 + 1;
                            if (c->m33052[v66]) model_set_cache(c, c->m33052[v66], v68, v67);
                        }
                    }
                }
                if (V8(c, 46400)) {
                    i32 v69 = (i32)V32(c, 46320);
                    i32 v105 = v18 - v69;
                    i32 v91 = (i32)hist_byte(c, v18 - v69);
                    i32 v75 = (i32)hist_byte(c, v18 - 2 * v69);
                    i32 v97 = (i32)hist_byte(c, v18 - 3 * v69);
                    i32 v78 = (i32)hist_byte(c, v18 - 4 * v69);
                    i32 v79 = (i32)hist_byte(c, v18 - v69 - 1);
                    i32 v80 = (i32)hist_byte(c, v18 - v69 + 1);
                    i32 v117, v81, v98, v82, v83;
                    (void)v105;
                    v117 = (v97 >> 4) ^ (16 * (v78 >> 4));
                    v81 = (v79 >> 4) ^ (16 * (v80 >> 4));
                    v98 = (v91 >> 4) ^ (16 * (v75 >> 4));
                    v82 = rng_triple(c, 25, (u8)v98, (u8)v117, (u8)v81);
                    v83 = rng_triple(c, 24, (u8)v98, (u8)v117, (u8)v81);
                    if (v107 < 8 && c->m33052[v107])
                        model_set_cache(c, c->m33052[v107], v83, v82);
                }
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* mix and predict one bit (sub_40DC74)                               */
/* ------------------------------------------------------------------ */
static i32 bitstat_range(const BitStat *bs, i32 a1, i32 a2)
{
    i32 v3 = a1 + 256;
    i32 v4 = a2 + 256;
    i32 result = 0;
    for (; v3 < v4; v3++)
        result += bs->freq[v3 & 0x1FF];
    return result;
}

static i32 pred_dc74(FPWCtx *c, u32 a2)
{
    i32 mode = (i32)V32(c, 32772);
    i32 prevctx = (i32)V32(c, 32780);
    i32 bitpos = (i32)V32(c, 32776);
    i32 lastb = (i32)V32(c, 32784);
    i32 v6, v8, v10, v12;
    Mixer *mix;

    if (!V8(c, 32844)) {
        if ((i32)V32(c, 32796) > 0) {
            i32 cnt = (i32)V32(c, 32796);
            i32 k;
            for (k = 0; k < cnt; k++) {
                if (c->ctx_models[k])
                    model_a_predict2(c, c->ctx_models[k], prevctx, c->mixer, bitpos);
            }
        }
    }
    if (c->sv33088) save_model_predict(c, c->sv33088, lastb, c->mixer);
    if (c->sv33084) save_model_predict(c, c->sv33084, lastb, c->mixer);
    mix_push(c, c->mixer, 0);

    if (mode < 3) {
        i32 cnt;
        if (!V8(c, 46400) && (i32)V32(c, 32976) > 0) {
            cnt = (i32)V32(c, 32976);
            for (v6 = 0; v6 < cnt; v6++)
                if (c->m32980[v6])
                    model_a_predict(c, c->m32980[v6], prevctx, c->mixer, bitpos);
        }
        cnt = (i32)V32(c, 33012);
        if (cnt > 0) {
            for (v8 = 0; v8 < cnt; v8++)
                if (c->m33016[v8])
                    model_a_predict(c, c->m33016[v8], prevctx, c->mixer, bitpos);
        }
        v10 = (i32)V32(c, 33048) - 1;
        if (V8(c, 46400)) v10 = (i32)V32(c, 33048);
        if (v10 > 0) {
            for (v12 = 0; v12 < v10; v12++)
                if (c->m33052[v12])
                    model_a_predict(c, c->m33052[v12], prevctx, c->mixer, bitpos);
        }
    }

    if (mode < 2) {
        i32 v13 = (i32)ring_pos(c, a2);
        u32 v15 = 2 * V32(c, 46320);
        u32 v16 = 0, v17 = 0;
        if (a2 >= v15) {
            u8 b1 = hist_byte(c, v13 - (i32)v15 - 1);
            u8 b2 = hist_byte(c, v13 - (i32)v15);
            u8 b3 = hist_byte(c, v13 - (i32)v15 + 1);
            v16 = (u32)b3 | (((u32)b2 | ((u32)b1 << 8)) << 8);
        }
        {
            u32 v23 = V32(c, 46320);
            if (a2 >= v23) {
                u8 b1 = hist_byte(c, v13 - (i32)v23 - 1);
                u8 b2 = hist_byte(c, v13 - (i32)v23);
                u8 b3 = hist_byte(c, v13 - (i32)v23 + 1);
                v17 = (u32)b3 | (((u32)b2 | ((u32)b1 << 8)) << 8);
            }
        }
        if ((i32)V32(c, 46320) <= 3)
            WV32(c, 46384, 4u * (u32)V16(c, 32800) + 2u);
        else
            WV32(c, 46384, (4u * (u32)(V16(c, 32800) & 0xF))
                | ((((v17 >> (12 - (i32)V32(c, 32776))) & 0x7F) << 6))
                | ((((v16 >> (13 - (i32)V32(c, 32776))) & 0x1F) << 13)));
        mix_push(c, c->mixer, (i32)g_44F7B0[c->buf46392[V32(c, 46384)]]);
    }

    if (V8(c, 46400)) {
        i32 v28 = (i32)V32(c, 32776);
        i32 v29 = (i32)(V32(c, 32784) << (8 - v28));
        i32 v30 = 1 << (7 - v28);
        i32 v31 = (u8)v29 - (i32)V32(c, 46468);
        BitStat *bs = c->bs[V32(c, 46476)];
        i32 v32 = v30 + v31;
        i32 v47 = bitstat_range(bs, v30 + v31, v31 + 2 * v30);
        i32 v33 = bitstat_range(bs, v31, v32);
        mix_push(c, c->mixer, (i32)g_inv_squash[(v47 << 12) / (v47 + v33)]);
    }

    mix = c->mixer;
    if (mode < 2) {
        i32 v34, v35, v36;
        mix->sel[0] = (i32)(((u32)V8(c, 33813) << 10)
            | (V8(c, 33824) >> 4)
            | ((u32)(V8(c, 33826) >> 5) << 7)
            | (16u * (V8(c, 33825) >> 5)));
        v34 = (i32)V32(c, 32776);
        v35 = (i32)V32(c, 32784);
        if (v34 >= 4) v35 >>= v34 - 3;
        if (V8(c, 33813)) {
            v36 = (v35 << 6)
                | (i32)g_fpw_byte_436B70[V8(c, 33824)]
                | (16 * (i32)g_fpw_byte_436B70[V8(c, 33826)])
                | (4 * (i32)g_fpw_byte_436B70[V8(c, 33825)])
                | 0x400;
        } else {
            v36 = (16 * v35) | (V8(c, 33824) >> 6);
        }
        mix->sel[1] = v36 + mix->nCtx;
    } else {
        mix->sel[0] = (i32)(((u32)V8(c, 33813) << 7)
            | (V8(c, 33824) >> 5)
            | (8u * (V8(c, 33825) >> 6))
            | (32u * (V8(c, 33826) >> 6)));
    }
    {
        i32 v37 = mixer_predict(c, mix);
        i32 v38 = mix->count;
        if (v38 > (i32)V32(c, 46376)) WV32(c, 46376, (u32)v38);
        {
            i32 v39 = (4 * (i32)V32(c, 32784)) | (V8(c, 33824) >> 6);
            i32 v40;
            i32 v41, v42;
            u32 v43;
            WV32(c, 46280, (u32)v39);
            v40 = (i32)V16(c, 37952 + 2 * v37);
            WV32(c, 46284, (u32)v40);
            v41 = v40 >> 5;
            WV32(c, 46284, (u32)v41);
            v42 = v40 & 0x1F;
            WV32(c, 46288, (u32)v42);
            v43 = ((u32)(23 * (
                    v42 * ((i32)rd16p((u8 *)(c->hist_tables[v41 + 1]) + 2 * v39) >> 4)
                    + (32 - v42) * ((i32)rd16p((u8 *)(c->hist_tables[v41]) + 2 * v39) >> 4)))
                  + (u32)(288 * v37) + 512u) >> 11;
            {
                u32 h1 = (((v43 + (u32)(v43 == 0)) == 2048u) ? 1u : 0u);
                u32 borrow = (v43 == 0) ? 1u : 0u;
                u32 hd = h1 - v43 - borrow;
                return (i32)hd + 2048;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* update models/state after one bit (sub_40E1BE)                     */
/* ------------------------------------------------------------------ */
static void bitstat_update(i16 a1, BitStat *bs)
{
    i32 *arr = &bs->total;
    i32 result = ((i32)a1 - 256) & 0x1FF;
    i32 *v3 = &arr[result];
    i32 v4, v5;
    v3[1] += 10;
    if ((u32)(result - 1) <= 0xFEu)
        *v3 += 2;
    arr[0] += 12;
    if (arr[0] > 100000) {
        arr[0] = 0;
        v4 = 1;
        v5 = 512;
        do {
            result = (arr[v4] + 1) >> 1;
            arr[v4] = result;
            arr[0] += result;
            ++v4;
            --v5;
        } while (v5);
    }
}

static void pred_e1be(FPWCtx *c, i32 a2)
{
    i32 mode = (i32)V32(c, 32772);
    i32 prevctx = (i32)V32(c, 32780);
    i32 bitpos = (i32)V32(c, 32776);
    i32 fast = ((bitpos & 3) != 3);
    i32 v12, v14, result;
    i32 k;

    {
        u16 *p = &c->hist_tables[V32(c, 46284)][V32(c, 46280)];
        i32 old = (i32)(*p);
        i32 d = ((a2 << 16) - old) >> 6;
        *p = (u16)(old + d);
        p = &c->hist_tables[V32(c, 46284) + 1][V32(c, 46280)];
        old = (i32)(*p);
        d = ((a2 << 16) - old) >> 6;
        *p = (u16)(old + d);
    }

    mixer_update(c, c->mixer, a2);

    if (!V8(c, 32844)) {
        i32 cnt = (i32)V32(c, 32796);
        for (k = 0; k < cnt; k++) {
            ModelA *m = c->ctx_models[k];
            if (m) {
                if (fast) model_a19(c, m, prevctx, a2);
                else model_a_ac2(c, prevctx, m, a2, bitpos);
            }
        }
    }
    if (c->sv33088) save_model_update(c, c->sv33088, (i32)V32(c, 32784), a2);
    if (c->sv33084) save_model_update(c, c->sv33084, (i32)V32(c, 32784), a2);

    if (mode < 3) {
        if (!V8(c, 46400)) {
            i32 cnt = (i32)V32(c, 32976);
            for (k = 0; k < cnt; k++) {
                ModelA *m = c->m32980[k];
                if (m) {
                    if (fast) model_a19(c, m, prevctx, a2);
                    else model_a_ac2(c, prevctx, m, a2, bitpos);
                }
            }
        }
        {
            i32 cnt = (i32)V32(c, 33012);
            for (k = 0; k < cnt; k++) {
                ModelA *m = c->m33016[k];
                if (m) {
                    if (fast) model_a19(c, m, prevctx, a2);
                    else model_a_ac2(c, prevctx, m, a2, bitpos);
                }
            }
        }
        {
            i32 v10 = (i32)V32(c, 33048) - 1;
            if (V8(c, 46400)) v10 = (i32)V32(c, 33048);
            for (k = 0; k < v10; k++) {
                ModelA *m = c->m33052[k];
                if (m) {
                    if (fast) model_a19(c, m, prevctx, a2);
                    else model_a_ac2(c, prevctx, m, a2, bitpos);
                }
            }
        }
    }

    if (mode < 2) {
        u8 *p = c->buf46392 + V32(c, 46384);
        *p = g_fpw_byte_436970[2 * (*p) + a2];
    }

    v12 = a2 | (2 * (i32)V16(c, 32800));
    WV32(c, 32780, (u32)(a2 | (2 * (i32)V32(c, 32780))));
    result = a2 | (2 * (i32)V32(c, 32784));
    WV16(c, 32800, (u16)v12);
    v14 = (i32)(V32(c, 32776) + 1);
    WV32(c, 32784, (u32)result);
    WV32(c, 32776, (u32)v14);
    if (v14 == 4)
        WV32(c, 32780, 1);

    if (v14 == 8 && V8(c, 46400)) {
        i32 v15 = (u8)result;
        BitStat *bs = c->bs[V32(c, 46476)];
        bitstat_update((i16)(v15 - (i32)(i16)V16(c, 46468)), bs);
        if ((i32)V32(c, 46408) >= 2) {
            u32 idx = (u16)(V32(c, 46308) + V32(c, 46488));
            i32 a = v15 - (i32)V32(c, 46456);
            i32 b = v15 - (i32)V32(c, 46460);
            c->p46444[idx] = (u16)(a * a);
            c->p46448[idx] = (u16)(b * b);
            if ((i32)V32(c, 46408) >= 3) {
                i32 d = v15 - (i32)V32(c, 46464);
                c->p46452[idx] = (u16)(d * d);
            }
        }
        {
            u32 idx = V32(c, 46472);
            c->p46480[idx] += v15 - (i32)V32(c, 46468);
            c->p46484[idx]++;
            if (c->p46484[idx] > 0x10000) {
                c->p46484[idx] >>= 1;
                c->p46480[idx] >>= 1;
            }
        }
    }
}

/* ------------------------------------------------------------------ */
/* ring helpers (sub_40E519 / sub_40E56A / sub_40E799)                */
/* ------------------------------------------------------------------ */
static i32 sub_e519(FPWCtx *c, u32 a2)
{
    u32 base = V32(c, 46316);
    u32 hs = V32(c, 46300);
    i32 idx;
    u8 b7, b8;
    if (a2 >= base + hs) base += hs;
    idx = (i32)a2 - (i32)base;
    b7 = hist_byte(c, idx - 2);
    b8 = hist_byte(c, idx - 1);
    return (i32)b8 | (2 * ((i32)b7 & 0x40));
}

static i32 sub_e56a(FPWCtx *c, u32 a2)
{
    u8 b7 = hist_byte(c, (i32)a2 - 2);
    u8 b8 = hist_byte(c, (i32)a2 - 1);
    return (i32)b8 | (2 * ((i32)b7 & 0x40));
}

static void sub_e799(FPWCtx *c)
{
    u32 v1 = V32(c, 46300);
    u32 v2, v3;
    WV32(c, 46316, V32(c, 46316) + v1);
    v2 = V32(c, 46316);
    if ((V32(c, 46308) & 0xC0000000u) != 0 && v2 > v1) {
        i32 i, j, k;
        v3 = v2 - v1;
        {
            u32 seglen = V32(c, 46492);
            for (i = 0; i < 1024; i += 4) {
                k = i / 4;
                for (j = 0; j < (i32)seglen; j++) {
                    if (c->P1[k][j] >= v3)
                        c->P1[k][j] -= v3;
                    else
                        c->P1[k][j] = 0;
                }
                {
                    u32 v7 = c->P3[k];
                    u32 v8 = seglen;
                    if (v7 > v8) {
                        c->P2[k] += v8 - v7;
                        c->P3[k] = v8;
                    }
                }
            }
        }
        for (k = 0; k < 256; k++) {
            i32 arr;
            for (arr = 0; arr < 4; arr++) {
                u32 off = 33856 + 1024 * (u32)arr + 4 * (u32)k;
                if (V32(c, off) >= v3)
                    WV32(c, off, V32(c, off) - v3);
                else
                    WV32(c, off, 0);
            }
        }
        WV32(c, 46308, V32(c, 46308) - v3);
        WV32(c, 46312, V32(c, 46312) - v3);
        WV32(c, 46316, v1);
        WV32(c, 46488, (u32)(u16)(v3 + V32(c, 46488)));
    }
}

static void hist_set_wrap(FPWCtx *c, i32 idx, u8 val)
{
    i32 hs = (i32)V32(c, 46300);
    if (hs <= 0) return;
    idx %= hs;
    if (idx < 0) idx += hs;
    c->hist[idx] = val;
}

static i32 ar_uniform_bit(FPWCtx *c, u32 *low, u32 *high, u32 *code)
{
    u32 mid = *low + ((*high - *low) >> 1);
    i32 bit;
    if (*code > mid) {
        *low = mid + 1;
        bit = 1;
    } else {
        *high = mid;
        bit = 0;
    }
    if (((*low ^ *high) & 0xFF000000u) == 0) {
        do {
            *low <<= 8;
            *high = (*high << 8) + 255;
            *code = (*code << 8) + (u32)(u8)arith_next_byte(c);
        } while (((*low ^ *high) & 0xFF000000u) == 0);
    }
    return bit;
}

/* ------------------------------------------------------------------ */
/* main decode loop (sub_40ED21); a1=object base in raw, a2=need      */
/* ------------------------------------------------------------------ */
static u32 decode_ed21(FPWCtx *c, u32 a2)
{
    u32 result;
    u32 v59;
    i32 v73;
    i32 v28;
    i32 v20, v87;
    i32 j, k;

    if (O8(c, 48612)) {
        /* match-model variant is not used by this codec variant */
        return 0;
    }

    result = O32(c, 46312) - O32(c, 46316);
    if (result < a2) {
        do {
            v59 = (u32)sub_e519(c, O32(c, 46312));
            v73 = 1;
            while (1) {
                v20 = rc_ea8a(c, (i32)O32(c, 48604));
                v87 = v20;
                if (v20 != 4)
                    break;
                {
                    u32 low = c->ar_low;
                    u32 high = c->ar_high;
                    u32 code = c->ar_code;
                    i32 v74, v76, v78, v66, v80, v82;
                    u32 v75, v77, v81, i;
                    i32 b;

                    b = ar_uniform_bit(c, &low, &high, &code);
                    v74 = b;
                    v75 = (u32)(2 * v74);
                    b = ar_uniform_bit(c, &low, &high, &code);
                    v76 = b + (i32)v75;
                    v77 = (u32)(2 * v76);
                    b = ar_uniform_bit(c, &low, &high, &code);
                    v78 = b + (i32)v77;
                    v66 = 0;
                    for (i = 1u << (v78 + 7); i > 0; i >>= 1) {
                        i32 v67 = 2 * v66;
                        b = ar_uniform_bit(c, &low, &high, &code);
                        v66 = b | v67;
                    }
                    b = ar_uniform_bit(c, &low, &high, &code);
                    v80 = b;
                    v81 = (u32)(2 * v80);
                    b = ar_uniform_bit(c, &low, &high, &code);
                    v82 = b + (i32)v81;
                    O32(c, 46408) = (u32)v66;
                    O32(c, 46412) = (u32)v82;
                    if (!v82) O32(c, 46412) = 4;
                    c->ar_low = low;
                    c->ar_high = high;
                    c->ar_code = code;
                    O8(c, 46404) = (u8)(O32(c, 46408) > 0);
                }
            }
            if (v20) {
                if (v20 == 1) {
                    v73 = (i32)O32(c, 48596) + rc_ea68(c);
                    {
                        i32 v29 = (i32)c->P2[v59] - (i32)c->P3[v59] - rc_e985(c);
                        u32 v24;
                        if (v29 < 0) v29 += (i32)O32(c, 46496);
                        v24 = c->P1[v59][v29];
                        O32(c, 46536) = O32(c, 46532);
                        O32(c, 46532) = O32(c, 46528);
                        O32(c, 46528) = O32(c, 46524);
                        {
                            u32 v25 = O32(c, 46312);
                            u32 v26 = O32(c, 46320);
                            u32 v27 = v25 - v24;
                            i32 v28b = (i32)v24 - (i32)v26;
                            O32(c, 46524) = v27;
                            if (v28b < 0) v28b += (i32)O32(c, 46304);
                            hist_set_wrap(c, (i32)(v25 - v26), hist_byte(c, v28b));
                            v28 = v28b;
                        }
                        goto label72;
                    }
                }
                if (v20 == 2) {
                    u32 v22, v24;
                    u32 v23off;
                    v73 = (i32)O32(c, 48596) + rc_ea79(c);
                    v22 = (u32)rc_ed13(c);
                    v23off = 46524 + 4 * v22;
                    v24 = O32(c, 46312) - O32(c, v23off);
                    while (v22 > 0) {
                        O32(c, v23off) = O32(c, v23off - 4);
                        --v22;
                        v23off -= 4;
                    }
                    {
                        u32 v25 = O32(c, 46312);
                        u32 v26 = O32(c, 46320);
                        u32 v27 = v25 - v24;
                        i32 v28b = (i32)v24 - (i32)v26;
                        O32(c, 46524) = v27;
                        if (v28b < 0) v28b += (i32)O32(c, 46304);
                        hist_set_wrap(c, (i32)(v25 - v26), hist_byte(c, v28b));
                        v28 = v28b;
                    }
                    goto label72;
                }
            } else {
                u32 low, high, code;
                i32 v83 = 0;
                pred_d1ee(c, O32(c, 46312));
                low = c->ar_low;
                high = c->ar_high;
                code = c->ar_code;
                for (j = 7; j >= 0; j--) {
                    i32 prob = pred_dc74(c, O32(c, 46312));
                    u32 v34 = low + ((high - low) >> 11) * (u32)prob;
                    i32 v65;
                    if (code > v34) {
                        low = v34 + 1;
                        v65 = 1;
                    } else {
                        v65 = 0;
                        high = v34;
                    }
                    if (((low ^ high) & 0xFF000000u) == 0) {
                        do {
                            low <<= 8;
                            high = (high << 8) + 255;
                            code = (code << 8) + (u32)(u8)arith_next_byte(c);
                        } while (((low ^ high) & 0xFF000000u) == 0);
                    }
                    v83 = v65 + 2 * v83;
                    pred_e1be(c, v65);
                }
                c->ar_low = low;
                c->ar_high = high;
                c->ar_code = code;
                hist_set_wrap(c, (i32)(O32(c, 46312) - O32(c, 46320)), (u8)v83);
            }
            v28 = 0;
label72:
            {
                u32 v63 = O32(c, 46312) - O32(c, 46320);
                u32 v36;
                c->P1[v59][c->P2[v59] - c->P3[v59]] = O32(c, 46312);
                c->P2[v59]++;
                v36 = O32(c, 46496);
                if (c->P2[v59] == v36 + c->P3[v59])
                    c->P3[v59] += v36;
                if (v73 > 0) {
                    i32 v38 = (i32)v63;
                    if ((i32)v63 <= v28) v38 = v28;
                    if ((u32)(v73 + v38) > O32(c, 46304)) {
                        u32 v45off = v63 + 1;
                        u32 v71off = (u32)(v28 + 1);
                        u32 hs = O32(c, 46304);
                        if (v45off == hs) v45off = 0;
                        if (v71off == hs) v71off = 0;
                        for (k = 1; k < v73; k++) {
                            i32 v46 = sub_e56a(c, v45off);
                            u32 pos;
                            hist_set_wrap(c, (i32)v45off, hist_byte(c, (i32)v71off));
                            pos = 4u * (u32)v46;
                            {
                                u32 v62 = c->P3[v46];
                                c->P1[v46][c->P2[v46] - v62] = (u32)k + O32(c, 46312);
                                c->P2[v46]++;
                                if (c->P2[v46] == O32(c, 46496) + v62)
                                    c->P3[v46] += O32(c, 46496);
                            }
                            (void)pos;
                            v45off++;
                            if (v45off == hs) v45off = 0;
                            v71off++;
                            if (v71off == hs) v71off = 0;
                        }
                    } else {
                        i32 v40 = 1;
                        i32 v84 = 1;
                        if (v73 > 1) {
                            for (;;) {
                                i32 v41 = sub_e56a(c, (u32)((i32)v63 + v40));
                                hist_set_wrap(c, (i32)v63 + v40, hist_byte(c, v28 + v40));
                                {
                                    u32 v61 = c->P3[v41];
                                    c->P1[v41][c->P2[v41] - v61] = (u32)v40 + O32(c, 46312);
                                    c->P2[v41]++;
                                    if (c->P2[v41] == O32(c, 46496) + v61)
                                        c->P3[v41] += O32(c, 46496);
                                }
                                v40 = ++v84;
                                if (v84 >= v73) break;
                            }
                        }
                    }
                }
                {
                    i32 v88 = (v73 > 1);
                    while (v73 > 0) {
                        u8 v50;
                        --v73;
                        v50 = hist_byte(c, (i32)(O32(c, 46312) - O32(c, 46320)));
                        if (O8(c, 46404) && v88) {
                            i32 v51 = (i32)O32(c, 46412);
                            u32 v58 = O32(c, 46312);
                            i32 v52;
                            i32 v53;
                            if (v51 >= 2) {
                                if (v51 == 2) v52 = pred_c3b3(c, v58);
                                else v52 = pred_c673(c, v58);
                            } else {
                                v52 = pred_be80(c, v58);
                            }
                            v53 = ((i32)O32(c, 46412) < 2);
                            O32(c, 46472) = (u32)v52;
                            if (!v53) {
                                u16 idx = (u16)(O16(c, 46312) + O16(c, 46492));
                                i32 d;
                                d = (i32)v50 - (i32)O16(c, 46460);
                                c->p46444[idx] = (u16)(d * d);
                                d = (i32)v50 - (i32)O16(c, 46464);
                                c->p46448[idx] = (u16)(d * d);
                                if ((i32)O32(c, 46412) >= 3) {
                                    d = (i32)v50 - (i32)O16(c, 46468);
                                    c->p46452[idx] = (u16)(d * d);
                                }
                            }
                            {
                                u32 idx = O32(c, 46476);
                                c->p46480[idx] += v50 - (i32)O32(c, 46472);
                                c->p46484[idx]++;
                                if (c->p46484[idx] > 0x10000) {
                                    c->p46484[idx] >>= 1;
                                    c->p46480[idx] >>= 1;
                                }
                            }
                        }
                        {
                            u32 v57 = O32(c, 46304);
                            O32(c, 46312) = O32(c, 46312) + 1;
                            if (O32(c, 46312) >= O32(c, 46320) + v57)
                                sub_e799(c);
                        }
                        ctx_update(c, (i32)v50, O32(c, 46312));
                    }
                }
                O32(c, 48604) = (u32)((v87 | (u8)(4 * O32(c, 48604))) & 0xF);
                result = O32(c, 46312) - O32(c, 46316);
            }
        } while (result < a2);
    }
    return result;
}

/* ------------------------------------------------------------------ */
/* constructor helpers                                                */
/* ------------------------------------------------------------------ */
static void build_log_table(FPWCtx *c)
{
    i32 i;
    for (i = 0; i < 4096; i++) {
        double v = log(((double)i + 0.5) / (4095.5 - (double)i)) * 64.0 + 512.0;
        i32 iv = (i32)v;
        if (iv > 1023) iv = 1023;
        if (iv < 0) iv = 0;
        WV16(c, 37952 + 2 * i, (u16)iv);
    }
    WV16(c, 37952 + 0x2000, V16(c, 37952 + 8190));
}

static void init_rng(FPWCtx *c)
{
    u32 seed = 1234;
    i32 i;
    WV32(c, 0, seed);
    for (i = 0; i < 32 * 256; i++) {
        seed = 1664525u * seed + 1013904223u;
        WV32(c, 0, seed);
        WV32(c, 4 + 4 * i, seed);
    }
}

static void free_ctx_fields(FPWCtx *c)
{
    int i;
    if (c->P1) {
        for (i = 0; i < 256; i++) free(c->P1[i]);
        free(c->P1);
    }
    free(c->P2); free(c->P3);
    for (i = 0; i < 33; i++) free(c->hist_tables[i]);
    for (i = 0; i < 8; i++) free(c->bs[i]);
    for (i = 0; i < 16; i++) free(c->ctx_models[i]);
    for (i = 0; i < 8; i++) { free(c->m32980[i]); free(c->m33016[i]); free(c->m33052[i]); }
    free(c->sv33084); free(c->sv33088);
    free(c->p32804); free(c->p32808);
    statemap_free(c->sm32812); statemap_free(c->sm32820);
    statemap_free(c->sm32824); statemap_free(c->sm32828);
    statemap_free(c->sm32832);
    free(c->p46444); free(c->p46448); free(c->p46452);
    free(c->p46480); free(c->p46484);
    free(c->p46496); free(c->p46500); free(c->p46504);
    free(c->p46512); free(c->p46516);
    free(c->hist);
    free(c->buf46392);
    mixer_free(c->mixer);
}

static int fpw_construct(FPWCtx *c, u32 memsize, i32 mode)
{
    static const i16 hist_init[33] = {
        632, 598, 614, 641, 672, 788, 999, 1437, 2023, 3150, 4687,
        7020, 9826, 11724, 17942, 23854, 30631, -26383, -18814,
        -12808, -8610, -5888, -3806, -2650, -1695, -1301, -988,
        -900, -836, -870, -873, -897, -954
    };
    i32 budget = (i32)memsize;
    i32 v101;
    i32 v13;
    i32 i, j;
    i32 v11;

    init_rng(c);
    build_log_table(c);
    WV32(c, 32772, (u32)mode);
    WV8(c, 48608, 0);
    if (mode == 1) {
        WV32(c, 32788, 8);
        WV32(c, 46380, 14);
        WV32(c, 48592, 30);
        goto label9;
    }
    if (mode == 2) {
        v101 = 6;
        WV32(c, 48592, 20);
    } else if (mode == 0) {
        v101 = 8;
        WV32(c, 48592, 36);
    } else {
        v101 = 4;
        WV32(c, 48592, 10);
    }
    WV32(c, 32788, (u32)v101);
    WV32(c, 46380, (u32)v101);
label9:
    memset(RAWB(c) + 4 + 32912, 0, 0x40);
    memset(RAWB(c) + 4 + 32848, 0, 0x40);
    memset(RAWB(c) + 4 + 32980, 0, 0x20);
    memset(RAWB(c) + 4 + 33016, 0, 0x20);
    memset(RAWB(c) + 4 + 33052, 0, 0x20);
    memset(RAWB(c) + 4 + 46148, 0, 0x84);
    memset(RAWB(c) + 4 + 46412, 0, 0x20);

    budget -= 133376;
    if (mode < 2) budget -= 0x40000;
    budget -= 409600;
    if (V8(c, 48608)) {
        budget -= 0x400000;
    } else {
        budget += budget / -11;
    }
    if (budget < 0x400000) budget = 0x400000;
    WV8(c, 32844, 0);
    {
        double db = (double)budget;
        i32 t = (i32)(db * 0.1);
        v13 = t & ~0xF;
    }
    WV32(c, 46300, (u32)v13);
    if (v13 < 0x100000) {
        budget = budget + v13 - 0x100000;
        WV32(c, 46300, 0x100000);
    }

    v11 = mode;
    if (v11 < 3) {
        c->sm32812 = statemap_new(c, (mode > 0), (u32)((double)budget * 0.78));
    } else {
        c->sm32812 = statemap_new(c, (mode > 0), (u32)((double)budget * 0.9));
    }
    if (!c->sm32812) return 0;
    if (mode < 3) {
        c->sm32820 = statemap_new(c, (mode > 0), (u32)((double)budget * 0.06));
        c->sm32824 = statemap_new(c, (mode > 0), (u32)((double)budget * 0.06));
        if (!c->sm32820 || !c->sm32824) return 0;
    }

    c->hist = (u8 *)calloc((size_t)V32(c, 46300), 1);
    if (!c->hist) return 0;
    WV32(c, 46312, 0);
    WV32(c, 46308, 0);
    WV32(c, 46316, 0);
    c->p32804 = (u8 *)calloc(256, 1);
    c->p32808 = (u8 *)calloc(0x10000, 1);
    if (!c->p32804 || !c->p32808) return 0;
    c->sv33084 = save_model_new(c);
    c->sv33088 = save_model_new(c);
    if (!c->sv33084 || !c->sv33088) return 0;

    if (mode < 2) {
        i = 0;
        for (j = 2; j <= (i32)V32(c, 32788) && j <= 8; j++) {
            c->ctx_models[i] = model_a_new(c, c->sm32812);
            if (!c->ctx_models[i]) return 0;
            i++;
        }
        for (j = 12; j <= (i32)V32(c, 32788); j += 4) {
            c->ctx_models[i] = model_a_new(c, c->sm32812);
            if (!c->ctx_models[i]) return 0;
            i++;
        }
        WV32(c, 32796, (u32)i);
    } else {
        WV32(c, 32796, 3);
        for (i = 0; i < 3; i++) {
            c->ctx_models[i] = model_a_new(c, c->sm32812);
            if (!c->ctx_models[i]) return 0;
        }
        if (mode == 2) {
            c->ctx_models[3] = model_a_new(c, c->sm32812);
            if (!c->ctx_models[3]) return 0;
            WV32(c, 32796, 4);
        }
    }

    if (mode) {
        WV32(c, 32976, 2);
        if (mode == 1) {
            WV32(c, 33012, 4);
            WV32(c, 33048, 4);
        } else {
            WV32(c, 33012, 2);
            WV32(c, 33048, 1);
        }
    } else {
        WV32(c, 33012, 8);
        WV32(c, 32976, 6);
        WV32(c, 33048, 7);
        c->sm32828 = statemap_new(c, (mode > 0), 0xBB8);
        if (!c->sm32828) return 0;
        c->m33016[6] = model_a_new(c, c->sm32828);
        if (!c->m33016[6]) return 0;
        c->sm32832 = statemap_new(c, (mode > 0), 0x2710);
        if (!c->sm32832) return 0;
        c->m33016[7] = model_a_new(c, c->sm32832);
        if (!c->m33016[7]) return 0;
    }
    WV32(c, 33048, V32(c, 33048) + 1);

    if (mode < 3) {
        for (j = 0; j < (i32)V32(c, 32976); j++) {
            c->m32980[j] = model_a_new(c, c->sm32812);
            if (!c->m32980[j]) return 0;
        }
        for (j = 0; j < (i32)V32(c, 33012) && j < 6; j++) {
            c->m33016[j] = model_a_new(c, c->sm32824);
            if (!c->m33016[j]) return 0;
        }
        for (j = 0; j < (i32)V32(c, 33048); j++) {
            c->m33052[j] = model_a_new(c, c->sm32820);
            if (!c->m33052[j]) return 0;
        }
    }

    memset(RAWB(c) + 4 + 33092, 0, 0x100);
    memset(RAWB(c) + 4 + 33348, 0, 0x100);
    WV32(c, 32776, 0);
    WV32(c, 32780, 1);
    WV32(c, 32784, 1);

    if (mode == 1) {
        c->mixer = mixer_new(c, 32, 2048, 2);
    } else if ((u32)(mode - 2) > 1u) {
        c->mixer = mixer_new(c, 40, 2048, 2);
    } else {
        c->mixer = mixer_new(c, 16, 256, 1);
    }
    if (!c->mixer) return 0;
    WV32(c, 32792, 0);
    memset(RAWB(c) + 4 + 33824, 0, 0x20);

    for (i = 0; i <= 32; i++) {
        c->hist_tables[i] = (u16 *)calloc(2048, 1);
        if (!c->hist_tables[i]) return 0;
        for (j = 0; j < 1024; j++)
            c->hist_tables[i][j] = (u16)hist_init[i];
    }
    WV16(c, 32800, 0);
    memset(RAWB(c) + 4 + 33604, 0, 0x18);
    memset(RAWB(c) + 4 + 33628, 0, 0x18);
    memset(RAWB(c) + 4 + 33652, 0, 0x18);
    memset(RAWB(c) + 4 + 33676, 0, 0x18);
    memset(RAWB(c) + 4 + 33700, 0, 0x18);
    memset(RAWB(c) + 4 + 33724, 0, 0x18);
    WV8(c, 33812, 0);
    WV32(c, 33816, 0);
    WV32(c, 33820, 0);
    for (j = 0; j < 16; j++) {
        u32 v76 = 1664525u * V32(c, 0) + 1013904223u;
        WV32(c, 0, v76);
        WV32(c, 33748 + 4 * j, v76);
    }
    memset(RAWB(c) + 4 + 33856, 0, 4096);
    WV32(c, 46296, 0);
    WV32(c, 46324, 3);
    WV32(c, 46320, 3);
    WV8(c, 33813, 0);
    WV32(c, 46332, 0);
    WV32(c, 46328, 0);
    WV32(c, 46336, 0);
    memset(RAWB(c) + 4 + 46340, 0, 0x24);
    WV32(c, 46392, 0);
    if (mode < 2) {
        c->buf46392 = (u8 *)calloc(0x40000, 1);
        if (!c->buf46392) return 0;
    }
    WV32(c, 46388, 0);
    WV32(c, 46384, 0);
    WV32(c, 46376, 0);
    c->p46444 = (u16 *)calloc(0x20000, 1);
    c->p46448 = (u16 *)calloc(0x20000, 1);
    c->p46452 = (u16 *)calloc(0x20000, 1);
    if (!c->p46444 || !c->p46448 || !c->p46452) return 0;
    WV32(c, 46464, 128);
    WV32(c, 46460, 128);
    WV32(c, 46456, 128);
    WV32(c, 46468, 128);
    WV32(c, 46404, 0);
    WV32(c, 46408, 0);
    WV32(c, 46472, 0);
    WV32(c, 46476, 0);
    WV8(c, 46400, 0);
    c->p46480 = (i32 *)calloc(0x2000, 1);
    c->p46484 = (i32 *)calloc(0x2000, 1);
    if (!c->p46480 || !c->p46484) return 0;
    for (i = 0; i < 8; i++) {
        c->bs[i] = (BitStat *)calloc(1, sizeof(BitStat));
        if (!c->bs[i]) return 0;
        c->bs[i]->total = 512;
        for (j = 0; j < 512; j++) c->bs[i]->freq[j] = 1;
    }
    WV32(c, 46488, 0);
    WV32(c, 46492, (u32)((i32)V32(c, 46300) >> 10));
    c->p46496 = (u16 *)calloc(2048, 1);
    if (!c->p46496) return 0;
    for (i = 0; i < 1024; i++) c->p46496[i] = 1024;
    c->p46500 = (u16 *)calloc(2048, 1);
    if (!c->p46500) return 0;
    for (i = 0; i < 1024; i++) c->p46500[i] = 1024;
    c->p46504 = (u16 *)calloc(512, 1);
    if (!c->p46504) return 0;
    for (i = 0; i < 256; i++) c->p46504[i] = 1;
    c->p46512 = (u16 *)calloc(2048, 1);
    if (!c->p46512) return 0;
    for (i = 0; i < 1024; i++) c->p46512[i] = 1024;
    c->p46516 = (u16 *)calloc(32, 1);
    if (!c->p46516) return 0;
    for (i = 0; i < 16; i++) c->p46516[i] = 1024;

    if ((i32)V32(c, 46492) > 1) {
        i32 v91 = 0;
        i32 v92 = 1;
        i32 v93 = 1;
        for (;;) {
            if (v91 >= 255 || (u32)v93 >= V32(c, 46492)) {
                i32 v94 = v91 - 1;
                WV32(c, 4 * v91 + 47560, V32(c, 46492));
                while (1) {
                    u32 val = V32(c, 4 * v94 + 47560) + (1u << V32(c, 4 * v94 + 46536));
                    if (val >= V32(c, 46492)) break;
                    WV32(c, 4 * v94 + 46536, V32(c, 4 * v94 + 46536) + 1);
                }
                while (1) {
                    i32 v97 = (i32)V32(c, 4 * v94 + 46536);
                    if (!v97 || (V32(c, 4 * v94 + 47560) + (1u << (v97 - 1))) < V32(c, 46492))
                        break;
                    WV32(c, 4 * v94 + 46536, (u32)(v97 - 1));
                }
                WV32(c, 48584, (u32)(v94 + 2));
                WV32(c, 48588, 1);
                while (1) {
                    i32 v99 = 2 * (i32)V32(c, 48588);
                    if (v99 >= (i32)V32(c, 48584)) break;
                    WV32(c, 48588, (u32)v99);
                }
                break;
            }
            WV32(c, 4 * v91 + 47560, (u32)v93);
            WV32(c, 4 * v91 + 46536, (u32)v92);
            v93 += 1 << v92;
            if (v92 < 11) {
                if (v91 >= 128) {
                    if ((v91 & 7) == 0) v92++;
                } else if ((v91 & 0xF) == 0) {
                    v92++;
                }
            }
            v91++;
        }
    }
    WV32(c, 48596, V32(c, 48592) + 1023);
    WV32(c, 46520, 0);
    WV32(c, 46524, 0);
    WV32(c, 46528, 0);
    WV32(c, 46532, 0);
    WV32(c, 48600, 0);
    WV32(c, 48604, 0);
    return 1;
}

static int fpw_alloc_ptr_tables(FPWCtx *c)
{
    i32 i;
    c->P1 = (u32 **)calloc(256, sizeof(u32 *));
    if (!c->P1) return 0;
    for (i = 0; i < 256; i++) {
        c->P1[i] = (u32 *)calloc((size_t)(4u * V32(c, 46492)), 1);
        if (!c->P1[i]) return 0;
    }
    c->P2 = (u32 *)calloc(256, sizeof(u32));
    c->P3 = (u32 *)calloc(256, sizeof(u32));
    if (!c->P2 || !c->P3) return 0;
    return 1;
}

static int fpw_after_construct(FPWCtx *c)
{
    int b0, b1, b2, b3;
    c->ar_low = 0;
    c->ar_high = 0xFFFFFFFFu;
    b0 = arith_next_byte(c);
    b1 = arith_next_byte(c);
    b2 = arith_next_byte(c);
    b3 = arith_next_byte(c);
    c->ar_code = ((u32)b0 << 24) | ((u32)b1 << 16) | ((u32)b2 << 8) | (u32)b3;
    if (!fpw_alloc_ptr_tables(c)) return 0;
    WV32(c, 48608, 0);
    return 1;
}

/* ------------------------------------------------------------------ */
/* public API                                                         */
/* ------------------------------------------------------------------ */
int fpw_decompress(const unsigned char *payload, unsigned int len,
                   unsigned char *out, unsigned int outlen)
{
    FPWCtx *c;
    u32 memsize;
    i32 method, mode;
    int ok = 0;

    if (!payload || len < 7 || !out)
        return 0;
    if (payload[0] != 1 || payload[1] != 0)
        return 0;
    method = payload[2];
    if (method < 6 || method > 9)
        return 0;
    mode = method - 6;
    memsize = (u32)payload[3] | ((u32)payload[4] << 8)
            | ((u32)payload[5] << 16) | ((u32)payload[6] << 24);

    init_tables();
    c = (FPWCtx *)calloc(1, sizeof(FPWCtx));
    if (!c) return 0;
    c->in = payload + 7;
    c->inlen = len - 7;
    c->inpos = 0;
    c->err = 0;

    if (!fpw_construct(c, memsize, mode)) goto done;
    if (!fpw_after_construct(c)) goto done;

    if (outlen > 0) {
        /* decode all requested bytes, then copy from history via the
           same output loop used by sub_40F587 */
        u32 done = 0;
        while (done < outlen) {
            u32 want = outlen - done;
            u32 avail;
            i32 produced, start;
            if (want > 0x10000u) want = 0x10000u;
            decode_ed21(c, want);
            if (c->err) goto done;
            produced = (i32)O32(c, 46316); /* produced count */
            avail = O32(c, 46312) - (u32)produced;
            if (avail > want) avail = want;
            if (avail == 0) goto done;
            start = produced - (i32)O32(c, 46320);
            if (start < 0) start += (i32)O32(c, 46304);
            {
                u32 hs = O32(c, 46304);
                u32 first = hs - (u32)start;
                if (first > avail) first = avail;
                memcpy(out + done, c->hist + start, first);
                if (avail > first)
                    memcpy(out + done + first, c->hist, avail - first);
            }
            O32(c, 46316) = (u32)produced + avail;
            done += avail;
        }
        if (done == outlen && !c->err)
            ok = 1;
    } else {
        ok = 1;
    }
done:
    free_ctx_fields(c);
    free(c);
    return ok;
}


/* ------------------------------------------------------------------ */
/* FPW encoder (methods 6..9, WinRK cost-based optimal parser)         */
/* ------------------------------------------------------------------ */
typedef struct FPWMatchEntry {
    u32 c0;
    u32 c1;
    u32 pos;
} FPWMatchEntry;

typedef struct FPWDPNode {
    i32 type;
    u32 state;
    u32 lit;
    i32 len;
    u32 age;
    u32 offset;
    i32 cost;
    i32 next;
    i32 slot;
    u32 dcache[4];
} FPWDPNode;

typedef struct FPWOpt {
    u32 pos;
    u32 val;
    u32 mode;
} FPWOpt;

typedef struct FPWEnc {
    u32 mf_buf_len;
    u32 mf_max_dist;
    u32 mf_hash_size;
    u32 mf_ring_len;
    u32 *mf_hash[256];
    FPWMatchEntry *mf_ring[256];
    u32 mf_base[256];
    u32 mf_next[256];

    FPWDPNode *nodes;
    u32 nodes_cap;
    i32 low_cost[2048];
    i32 high_cost[2048];
    i32 len1_cost[2048];
    i32 len2_cost[2048];
    u32 match_age[2048];
    i32 slot_cost[4];
    i32 tok_cost[3];
    u8 *snapshot;

    FPWOpt *opts;
    u32 opt_count;
    u32 opt_cap;
} FPWEnc;

static int enc_reserve(FPWCtx *c, u32 need)
{
    u32 cap;
    u8 *nb;
    if (need <= c->enc_cap) return 1;
    cap = c->enc_cap ? c->enc_cap : 256u;
    while (cap < need) {
        if (cap > 0x40000000u) {
            cap = need;
            break;
        }
        cap <<= 1;
    }
    nb = (u8 *)realloc(c->enc_buf, (size_t)cap);
    if (!nb) {
        c->enc_err = 1;
        return 0;
    }
    c->enc_buf = nb;
    c->enc_cap = cap;
    return 1;
}

static void enc_put_byte(FPWCtx *c, u8 b)
{
    if (c->enc_err) return;
    if (!enc_reserve(c, c->enc_pos + 1u)) return;
    c->enc_buf[c->enc_pos++] = b;
}

static void enc_renorm(FPWCtx *c)
{
    while (((c->enc_low ^ c->enc_high) & 0xFF000000u) == 0) {
        enc_put_byte(c, (u8)(c->enc_low >> 24));
        c->enc_low <<= 8;
        c->enc_high = (c->enc_high << 8) | 0xFFu;
    }
}

static void enc_split_bit(FPWCtx *c, u32 prob, i32 bit)
{
    u32 mid = c->enc_low + ((c->enc_high - c->enc_low) >> 11) * prob;
    if (bit)
        c->enc_low = mid + 1u;
    else
        c->enc_high = mid;
    enc_renorm(c);
}

static void enc_uniform_bit(FPWCtx *c, i32 bit)
{
    u32 mid = c->enc_low + ((c->enc_high - c->enc_low) >> 1);
    if (bit)
        c->enc_low = mid + 1u;
    else
        c->enc_high = mid;
    enc_renorm(c);
}

static void enc_tree_mask(FPWCtx *c, u16 *tbl, u32 value, u32 mask)
{
    u32 v13 = 1u;
    while (mask > 0) {
        u32 prob = (u32)tbl[v13];
        i32 bit = (value & mask) ? 1 : 0;
        enc_split_bit(c, prob, bit);
        if (bit) {
            tbl[v13] = (u16)(prob - (prob >> 5));
            v13 = 2u * v13 + 1u;
        } else {
            tbl[v13] = (u16)(prob + ((2048u - prob) >> 5));
            v13 = 2u * v13;
        }
        mask >>= 1;
    }
}

static void enc_rc_symbol(FPWCtx *c, i32 sym)
{
    u16 *v4 = c->p46504 + 4 * ((i32)O32(c, 48604) & 3);
    i32 v6 = (i32)v4[0];
    i32 v5 = (i32)v4[1];
    u32 v7;
    u32 v8;
    if (v6 + v5 > 2000) {
        v4[0] = (u16)((v6 + 1) >> 1);
        v4[1] = (u16)((v5 + 1) >> 1);
    }
    v7 = (u32)v4[0] + (u32)v4[1];
    v8 = c->enc_low + (u32)v4[0] * ((c->enc_high - c->enc_low) / v7);
    if (sym == 0) {
        c->enc_high = v8;
        v4[0] = (u16)(v4[0] + 4);
        enc_renorm(c);
        return;
    }
    c->enc_low = v8 + 1u;
    enc_renorm(c);
    {
        i32 v9 = (i32)v4[3];
        i32 v10 = (i32)v4[2];
        i32 v11;
        u32 v12;
        v4[1] = (u16)(v4[1] + 4);
        if (v10 + v9 > 2000) {
            v4[2] = (u16)((v10 + 1) >> 1);
            v4[3] = (u16)((v9 + 1) >> 1);
        }
        v11 = (i32)v4[2];
        v12 = c->enc_low + (u32)v11
            * ((c->enc_high - c->enc_low) / ((u32)v11 + (u32)v4[3]));
        if (sym == 1) {
            c->enc_high = c->enc_low + (u32)v11
                * ((c->enc_high - c->enc_low) / ((u32)v11 + (u32)v4[3]));
            v4[2] = (u16)(v11 + 1);
            enc_renorm(c);
            return;
        }
        c->enc_low = v12 + 1u;
        v4[3] = (u16)(v4[3] + 1);
        enc_renorm(c);
        {
            u32 v13 = c->enc_low + ((c->enc_high - c->enc_low) >> 11);
            if (sym == 2) {
                c->enc_low = v13 + 1u;
            } else {
                c->enc_high = v13;
            }
            enc_renorm(c);
        }
    }
}

static int enc_index_e985(FPWCtx *c, i32 index)
{
    i32 tree_code = 0;
    i32 extra = 0;
    i32 bits = 0;
    if (index < 1) return 0;
    if (index > 1) {
        i32 off = index - 1;
        i32 k;
        int found = 0;
        for (k = 0; k < 255; k++) {
            i32 base = (i32)V32(c, 47560 + 4 * k);
            i32 bw = (i32)V32(c, 46536 + 4 * k);
            u32 span;
            if (bw < 0 || bw > 30) return 0;
            span = 1u << bw;
            if (off >= base && (u32)off < (u32)base + span) {
                extra = off - base;
                bits = bw;
                tree_code = k + 1;
                found = 1;
                break;
            }
            if (base > off) break;
        }
        if (!found) return 0;
    }
    enc_tree_mask(c, c->p46512, (u32)tree_code, (u32)V32(c, 48588));
    if (index > 1) {
        i32 i;
        for (i = 0; i < bits; i++)
            enc_uniform_bit(c, (extra >> i) & 1);
    }
    return 1;
}

static i32 enc_log2_11(i32 a1)
{
    i32 i = 0;
    while (a1 >= 512) {
        a1 >>= 2;
        i += 4096;
    }
    return i + (i32)g_fpw_word_68B910[a1];
}

static i32 enc_cost_tree(FPWCtx *c, const u16 *tbl, u32 mask, u32 value)
{
    i32 result = 0;
    u32 idx = 1u;
    while (mask > 0) {
        u32 prob = (u32)tbl[idx];
        if ((value & mask) != 0) {
            result += c->enc->high_cost[prob];
            idx = 2u * idx + 1u;
        } else {
            result += c->enc->low_cost[prob];
            idx = 2u * idx;
        }
        mask >>= 1;
    }
    return result;
}

static i32 enc_cost_token(FPWCtx *c, i32 sym)
{
    u16 *p = c->p46504;
    i32 v13;
    if (sym == 0)
        return enc_log2_11((i32)p[0] + (i32)p[1]) - enc_log2_11((i32)p[0]);
    v13 = enc_log2_11((i32)p[0] + (i32)p[1]) - enc_log2_11((i32)p[1]);
    if (sym == 1)
        return v13 + enc_log2_11((i32)p[2] + (i32)p[3])
                   - enc_log2_11((i32)p[2]);
    return v13 + enc_log2_11((i32)p[2] + (i32)p[3])
               - enc_log2_11((i32)p[3]);
}

static i32 enc_cost_index(FPWCtx *c, i32 index)
{
    i32 v3 = index - 1;
    i32 k;
    if (v3 == 0)
        return enc_cost_tree(c, c->p46512, (u32)V32(c, 48588), 0);
    for (k = 0; k < 255; k++) {
        i32 base = (i32)V32(c, 47560 + 4 * k);
        i32 width = (i32)V32(c, 46536 + 4 * k);
        u32 span;
        if (width < 0 || width > 30) break;
        span = 1u << width;
        if (v3 >= base && (u32)v3 < (u32)base + span)
            return (width << 11)
                 + enc_cost_tree(c, c->p46512, (u32)V32(c, 48588),
                                 (u32)(k + 1));
        if (base > v3) break;
    }
    return 0;
}

static void enc_cost_update_model(FPWCtx *c, ModelA *m, i32 bit,
                                  i32 prevctx, i32 bitpos)
{
    if ((prevctx & 8) != 0)
        m->f4 = bit | (2 * prevctx);
    if (bitpos == 3) {
        u8 b4 = (u8)m->f4;
        u8 b536 = (u8)m->f536;
        u8 b540 = (u8)m->f540;
        i32 n536 = m->f536 ^ rng_pair(c, 0, b4, b536);
        i32 n540 = m->f540 ^ rng_pair(c, 1, b4, b540);
        model_set_cache(c, m, n536, n540);
    }
}

static void enc_cost_update_bit(FPWCtx *c, i32 bit)
{
    i32 prevctx = (i32)V32(c, 32780);
    i32 bitpos = (i32)V32(c, 32776);
    i32 cnt, i;
    Mixer *m;
    if (c->mixer) {
        c->mixer->count = 0;
        for (m = c->mixer->next; m; m = m->next)
            m->count = 0;
    }
    if (!V8(c, 32844)) {
        cnt = (i32)V32(c, 32796);
        for (i = 0; i < cnt; i++)
            if (c->ctx_models[i])
                enc_cost_update_model(c, c->ctx_models[i], bit, prevctx, bitpos);
    }
    if ((i32)V32(c, 32772) < 3) {
        if (!V8(c, 46400)) {
            cnt = (i32)V32(c, 32976);
            for (i = 0; i < cnt; i++)
                if (c->m32980[i])
                    enc_cost_update_model(c, c->m32980[i], bit, prevctx, bitpos);
        }
        cnt = (i32)V32(c, 33012);
        for (i = 0; i < cnt; i++)
            if (c->m33016[i])
                enc_cost_update_model(c, c->m33016[i], bit, prevctx, bitpos);
        cnt = (i32)V32(c, 33048) - 1;
        if (V8(c, 46400)) cnt = (i32)V32(c, 33048);
        for (i = 0; i < cnt; i++)
            if (c->m33052[i])
                enc_cost_update_model(c, c->m33052[i], bit, prevctx, bitpos);
    }
    {
        i32 v25 = (i32)V32(c, 32784);
        WV32(c, 32780, (u32)(bit | (2 * prevctx)));
        WV16(c, 32800, (u16)(bit | (2 * (i32)V16(c, 32800))));
        WV32(c, 32776, (u32)(bitpos + 1));
        WV32(c, 32784, (u32)(bit | (2 * v25)));
        if ((i32)V32(c, 32776) == 4)
            WV32(c, 32780, 1);
    }
}

static i32 enc_cost_literal(FPWCtx *c, i32 byte, u32 pos)
{
    i32 total = 0;
    i32 bit;
    pred_d1ee(c, pos);
    for (bit = 7; bit >= 0; bit--) {
        i32 p = pred_dc74(c, pos);
        i32 b = (byte >> bit) & 1;
        if (b)
            total += c->enc->high_cost[p];
        else
            total += c->enc->low_cost[p];
        enc_cost_update_bit(c, b);
    }
    return total;
}

/* ------------------------------------------------------------------ */
/* ROLZ match finder (WinRK sub_58D840 / sub_58DB20)                  */
/* ------------------------------------------------------------------ */
static void enc_mf_free(FPWEnc *e)
{
    int i;
    if (!e) return;
    for (i = 0; i < 256; i++) {
        if (e->mf_hash[i]) free(e->mf_hash[i]);
        if (e->mf_ring[i]) free(e->mf_ring[i]);
    }
}

static int enc_mf_init(FPWEnc *e, FPWCtx *c)
{
    int i;
    u32 hs = V32(c, 46300);
    e->mf_buf_len = hs;
    e->mf_max_dist = 0x10000u;
    e->mf_hash_size = 0x4000u;
    e->mf_ring_len = V32(c, 46492);
    if (e->mf_ring_len == 0) e->mf_ring_len = 1;
    for (i = 0; i < 256; i++) {
        e->mf_hash[i] = (u32 *)calloc((size_t)e->mf_hash_size, sizeof(u32));
        e->mf_ring[i] = (FPWMatchEntry *)calloc((size_t)e->mf_ring_len,
                                                sizeof(FPWMatchEntry));
        if (!e->mf_hash[i] || !e->mf_ring[i]) return 0;
        e->mf_base[i] = 0;
        e->mf_next[i] = 1;
    }
    return 1;
}

/* actual compare (needs history buffer pointer) */
static i32 enc_mf_compare_buf(const u8 *buf, u32 hs, u32 p1, u32 p2,
                              u32 start, u32 maxlen, u32 *outlen)
{
    u32 i = start;
    i32 diff;
    for (;;) {
        u32 i1 = p1 + i;
        u32 i2 = p2 + i;
        if (i1 >= hs) i1 -= hs;
        if (i2 >= hs) i2 -= hs;
        diff = (i32)buf[i1] - (i32)buf[i2];
        if (diff != 0) break;
        if (i >= maxlen) break;
        i++;
    }
    *outlen = i;
    return diff;
}

static i32 enc_mf_compare_pos(FPWEnc *e, const u8 *buf, u32 ring_base,
                              u32 pos1, u32 pos2, u32 maxlen)
{
    u32 hs = e->mf_buf_len;
    i32 v5 = (i32)(pos1 - ring_base);
    i32 v6 = (i32)(pos2 - ring_base);
    u32 len;
    if (v5 < 0) v5 += (i32)hs;
    if (v6 < 0) v6 += (i32)hs;
    if ((u32)v5 >= hs) v5 -= (i32)hs;
    if ((u32)v6 >= hs) v6 -= (i32)hs;
    enc_mf_compare_buf(buf, hs, (u32)v5, (u32)v6, 0, maxlen, &len);
    return (i32)len;
}

static u32 enc_mf_find(FPWEnc *e, const u8 *buf, u32 ring_base,
                       u32 ctx, u32 cur_pos, u32 maxlen, u32 *out)
{
    u32 hs = e->mf_buf_len;
    u32 v6, v53;
    u32 b0, b1, b2, hash;
    u32 *hash_tbl;
    FPWMatchEntry *ring;
    FPWMatchEntry *ecur;
    FPWMatchEntry *ecand;
    u32 *p43, *p44;
    u32 v20, v22, v23, v24, v51, v52;
    u32 v27, v28, v30, v32, v33, v34, v35, v36, v37, v38;
    u32 v41, v42, v45, v46, v47, v49, v50;
    u32 len, diff;
    u32 rl;
    u32 i0, i1, i2;

    v6 = ring_base;
    if (cur_pos >= hs + ring_base) {
        ring_base += hs;
        v6 = hs + v6;
    }
    v53 = cur_pos - v6;
    i0 = v53;
    i1 = i0 + 1u; if (i1 >= hs) i1 -= hs;
    i2 = i1 + 1u; if (i2 >= hs) i2 -= hs;
    b0 = buf[i0]; b1 = buf[i1]; b2 = buf[i2];
    hash = (e->mf_hash_size - 1u)
         & (g_fpw_dword_6875E0[b0]
            ^ ((g_fpw_dword_6875E0[b1]
                ^ (g_fpw_dword_6875E0[b2] >> 6)) >> 7));
    hash_tbl = e->mf_hash[ctx];
    ring = e->mf_ring[ctx];
    rl = e->mf_ring_len;
    v20 = hash_tbl[hash];
    v22 = e->mf_base[ctx];
    v23 = e->mf_next[ctx];
    hash_tbl[hash] = v23;
    v52 = v22;
    v51 = v23;
    v24 = v23 - v22;
    ecur = &ring[v24];
    ecur->pos = cur_pos;
    e->mf_next[ctx]++;
    if (e->mf_next[ctx] == v52 + rl)
        e->mf_base[ctx] += rl;
    p43 = &ecur->c0;
    p44 = &ecur->c1;
    if (!v20 || v20 + rl <= v23) {
        ecur->c0 = 0;
        ecur->c1 = 0;
        return 0;
    }
    v28 = v20;
    v41 = v20;
    v27 = 0;
    v42 = 0;
    v45 = 0;
    v46 = 0;
    v50 = 256;
    for (;;) {
        if (!v28) goto mf_fail;
        if (v28 + rl <= v23) goto mf_fail;
        v30 = v28 - v52;
        if (v28 < v52) v30 += rl;
        v32 = v30;
        ecand = &ring[v32];
        v33 = ecand->pos;
        v34 = hs - e->mf_max_dist;
        if (v33 + v34 < cur_pos) goto mf_fail;
        v35 = v33 - ring_base;
        if ((i32)v35 < 0) v35 += hs;
        v36 = enc_mf_compare_buf(buf, hs, v35, v53, v42, maxlen, &v47);
        len = v47;
        diff = (u32)v36;
        v49 = diff;
        if (v47 > 0x100u) {
            len = --v47;
            v49 = 0;
        }
        v37 = len;
        if (v37 > v27) {
            if (out) {
                v38 = v51 - v41;
                v27++;
                if (v27 < v37) {
                    u32 j;
                    for (j = v27; j < v37; j++)
                        out[j] = v38;
                    v27 = v37;
                }
                out[v27] = v38;
            } else {
                v27 = v37;
            }
        }
        if (!v49) {
            *p44 = ecand->c1;
            *p43 = ecand->c0;
            return v27;
        }
        if ((i32)v49 < 0) {
            *p43 = v41;
            p43 = &ecand->c1;
            v41 = *p43;
            if (v37 <= v46) goto mf_next;
            v46 = v37;
            if (v37 >= v45) {
                v42 = v45;
                goto mf_next;
            }
            v42 = v37;
            goto mf_next;
        } else {
            *p44 = v41;
            p44 = &ecand->c0;
            v41 = *p44;
            if (v37 > v45) {
                v45 = v37;
                v42 = v46;
                if (v46 >= v37) {
                    v42 = v37;
                    goto mf_next;
                }
            }
        }
mf_next:
        if (--v50 == 0) goto mf_fail;
        v28 = v41;
    }
mf_fail:
    *p43 = 0;
    *p44 = 0;
    return v27;
}

static u32 enc_mf_get_pos(FPWEnc *e, u32 ctx, u32 age)
{
    i32 v3 = (i32)e->mf_next[ctx] - (i32)e->mf_base[ctx]
           - (i32)age - 1;
    u32 rl = e->mf_ring_len;
    if (v3 < 0) v3 += (i32)rl;
    if ((u32)v3 >= rl) v3 %= (i32)rl;
    return e->mf_ring[ctx][v3].pos;
}

/* ------------------------------------------------------------------ */
/* encoder model helpers                                              */
/* ------------------------------------------------------------------ */
static void enc_literal_token(FPWCtx *c, u8 ch, u32 pos)
{
    i32 j;
    pred_d1ee(c, pos);
    for (j = 7; ; j--) {
        u32 prob = (u32)pred_dc74(c, pos);
        i32 b = (i32)((ch >> j) & 1u);
        enc_split_bit(c, prob, b);
        pred_e1be(c, b);
        if (j == 0) break;
    }
}

static void enc_match_predictor_update(FPWCtx *c, u8 v50, u32 pos)
{
    i32 v51 = (i32)O32(c, 46412);
    i32 v52;
    i32 v53;
    if (v51 >= 2) {
        if (v51 == 2)
            v52 = pred_c3b3(c, pos);
        else
            v52 = pred_c673(c, pos);
    } else {
        v52 = pred_be80(c, pos);
    }
    v53 = (v51 < 2);
    O32(c, 46472) = (u32)v52;
    if (!v53) {
        u16 idx = (u16)(O16(c, 46312) + O16(c, 46492));
        i32 d;
        d = (i32)v50 - (i32)O16(c, 46460);
        c->p46444[idx] = (u16)(d * d);
        d = (i32)v50 - (i32)O16(c, 46464);
        c->p46448[idx] = (u16)(d * d);
        if (v51 >= 3) {
            d = (i32)v50 - (i32)O16(c, 46468);
            c->p46452[idx] = (u16)(d * d);
        }
    }
    {
        u32 idx = O32(c, 46476);
        c->p46480[idx] += (i32)v50 - (i32)O32(c, 46472);
        c->p46484[idx]++;
        if (c->p46484[idx] > 0x10000) {
            c->p46484[idx] >>= 1;
            c->p46480[idx] >>= 1;
        }
    }
}

static void enc_emit_option(FPWCtx *c, u32 value, u32 mode)
{
    u32 v = value;
    u32 v13 = 256u;
    u32 v15 = 8u;
    u32 i;
    u32 emode = (mode == 0u || mode == 4u) ? 4u : mode;
    if (v > 32760u) {
        v >>= 1;
        if (v > 32760u) v = 32760u;
    }
    O32(c, 46408) = v;
    O32(c, 46412) = emode;
    if (v >= 256u) {
        do {
            v15++;
            v13 = (v13 << 1) | (v13 >> 31);
        } while (v13 <= v);
        if (v15 > 16u) v15 = 16u;
    }
    enc_uniform_bit(c, (i32)((v15 - 8u) & 4u));
    enc_uniform_bit(c, (i32)((v15 - 8u) & 2u));
    enc_uniform_bit(c, (i32)((v15 - 8u) & 1u));
    for (i = 1u << (v15 - 1u); i > 0u; i >>= 1)
        enc_uniform_bit(c, (v & i) ? 1 : 0);
    if (emode == 4u) mode = 0u; else mode = emode;
    enc_uniform_bit(c, (i32)((mode >> 1) & 1u));
    enc_uniform_bit(c, (i32)(mode & 1u));
}

static void enc_emit_match_bytes(FPWCtx *c, i32 len, u32 hs)
{
    i32 k;
    for (k = 0; k < len; k++) {
        u32 v115 = O32(c, 46312);
        u32 v116 = (u32)hist_byte(c, (i32)(v115 - O32(c, 46320)));
        u32 cbase;
        if (O8(c, 46404))
            enc_match_predictor_update(c, (u8)v116, v115);
        O32(c, 46312) = v115 + 1u;
        cbase = O32(c, 46320);
        if (O32(c, 46312) >= cbase + hs)
            sub_e799(c);
        ctx_update(c, (i32)v116, O32(c, 46312));
    }
}

static void enc_run_parser(FPWCtx *c, u32 margin)
{
    FPWEnc *e = c->enc;
    u32 A, B, C, hs, minlen, maxlen, maxopt, startA;
    i32 v9, v187, v177, v188;
    i32 v150, v192, v141, v190, v142, v105, v100, v104, v102, v103;
    u32 v149, v154, v155, v156, v159, v160, v161, v162, v167;
    u32 v169, v172, v176, v179, v182, v184;
    u32 v186, v189, v191;
    u32 v45, v50, v52, v53, v58, v63, v68, v70, v71, v73;
    u32 v77, v78, v149a;
    FPWDPNode *cur, *dst;
    i32 i, s;
    int snap_taken;
    u8 *hist;

    A = O32(c, 46312);
    B = O32(c, 46316);
    C = O32(c, 46320);
    hs = V32(c, 46300);
    hist = c->hist;
    minlen = (u32)O32(c, 48596);
    maxlen = (u32)O32(c, 48600);
    maxopt = 256u;
    if (maxopt < minlen + 4u) maxopt = minlen + 4u;
    startA = A;
    v177 = (i32)minlen;
    v188 = (i32)minlen;
    for (s = 0; s < 4; s++)
        e->slot_cost[s] = enc_cost_tree(c, c->p46516, 2u, (u32)s);
    if (margin + A >= B)
        return;
    for (;;) {
        A = O32(c, 46312);
        B = O32(c, 46316);
        C = O32(c, 46320);
        v9 = (i32)(B - A - margin);
        v187 = v9;
        if (margin != 0 && v9 < 0x1000)
            return;
        if (v9 > 0x1000) {
            v9 = 4096;
            v187 = 4096;
        }
        if (A < 0x2000u && v9 > 0x800) {
            v9 = 2048;
            v187 = 2048;
        }
        while (e->opt_count > 0) {
            FPWOpt *op = &e->opts[0];
            if (O32(c, 46312) < op->pos)
                break;
            enc_rc_symbol(c, 4);
            enc_emit_option(c, op->val, op->mode);
            if (e->opt_count > 1) {
                memmove(&e->opts[0], &e->opts[1],
                        (size_t)(e->opt_count - 1u) * sizeof(FPWOpt));
            }
            e->opt_count--;
            O8(c, 46404) = (u8)(O32(c, 46408) > 0);
        }
        if ((u32)(O32(c, 46312) - startA) > 0x80u) {
            for (s = 0; s < 4; s++)
                e->slot_cost[s] = enc_cost_tree(c, c->p46516, 2u, (u32)s);
            v177 = (i32)minlen;
            v188 = (i32)minlen;
        }
        memset(&e->nodes[0], 0, sizeof(FPWDPNode) * 2u);
        e->nodes[0].dcache[0] = O32(c, 46524);
        e->nodes[0].dcache[1] = O32(c, 46528);
        e->nodes[0].dcache[2] = O32(c, 46532);
        e->nodes[0].dcache[3] = O32(c, 46536);
        e->nodes[0].state = O32(c, 48604);
        e->nodes[1].cost = 0x7FFFFFFF;
        e->tok_cost[0] = enc_cost_token(c, 0);
        e->tok_cost[1] = enc_cost_token(c, 1);
        e->tok_cost[2] = enc_cost_token(c, 2);
        v150 = 1;
        v192 = 0;
        v141 = 0;
        snap_taken = 0;
        if (v9 == 0)
            goto label180;
        for (;;) {
            if (v141 >= v150)
                goto label180;
            cur = &e->nodes[v141];
            v191 = (u32)cur->cost;
            v169 = (u32)v141 + O32(c, 46312);
            v45 = v169;
            v182 = cur->state;
            v176 = (u32)sub_e519(c, v45);
            v159 = 0;
            for (v159 = 0; v159 < 4; v159++) {
                u32 v49 = cur->dcache[v159];
                if (!v49 || v49 >= hs - 0x10000u)
                    continue;
                v50 = (u32)enc_mf_compare_pos(e, hist, O32(c, 46320),
                                              v45, v45 - v49, maxlen);
                if (v50 > B - v45)
                    v50 = B - v45;
                if ((i32)v50 < (i32)minlen)
                    continue;
                if ((i32)v50 > (i32)maxopt && (i32)(v50 + (u32)v141) > v150) {
                    v150 = (i32)(v50 + (u32)v141);
                    dst = &e->nodes[v150];
                    dst->type = 2;
                    dst->len = (i32)v50;
                    dst->state = (2u | (4u * v182)) & 0xFu;
                    dst->dcache[0] = cur->dcache[0];
                    dst->dcache[1] = cur->dcache[1];
                    dst->dcache[2] = cur->dcache[2];
                    dst->dcache[3] = cur->dcache[3];
                    if (v159 > 0) {
                        u32 tmp = dst->dcache[v159];
                        for (s = (i32)v159; s > 0; s--)
                            dst->dcache[s] = dst->dcache[s - 1];
                        dst->dcache[0] = tmp;
                    }
                    dst->slot = (i32)v159;
                    (void)enc_mf_find(e, hist, C, v176, v45, maxlen,
                                      (u32 *)0);
                    v141++;
                    goto label180;
                }
                if (minlen > 2u) {
                    for (i = 2; i < (i32)minlen; i++) {
                        if ((u32)i + (u32)v141 > (u32)v150)
                            e->nodes[v141 + i].cost = 0x7FFFFFFF;
                    }
                }
                v179 = v191 + (u32)e->tok_cost[2] + (u32)e->slot_cost[v159];
                v52 = minlen;
                v155 = minlen;
                if ((i32)v52 <= (i32)v50) {
                    v53 = (u32)v141 + v52;
                    v189 = v53;
                    for (;;) {
                        dst = &e->nodes[v53];
                        if ((i32)v53 > v150 || (i32)v179 <= dst->cost) {
                            if ((i32)v188 <= (i32)v52) {
                                i32 v147 = v188 - (i32)minlen;
                                do {
                                    i32 cst = enc_cost_tree(c, c->p46500, 512u,
                                                            (u32)v147);
                                    v147++;
                                    e->len2_cost[v188] = cst;
                                    v52 = v155;
                                    v188++;
                                } while (v188 <= (i32)v155);
                            }
                            v58 = (u32)(v179 + (u32)e->len1_cost[v52]);
                            if ((i32)v53 > v150) {
                                v150 = (i32)v53;
                                dst->type = 2;
                                dst->len = (i32)v52;
                                dst->cost = (i32)v58;
                                dst->state = (2u | (4u * v182)) & 0xFu;
                                dst->dcache[0] = cur->dcache[0];
                                dst->dcache[1] = cur->dcache[1];
                                dst->dcache[2] = cur->dcache[2];
                                dst->dcache[3] = cur->dcache[3];
                                if (v159 > 0) {
                                    u32 tmp = dst->dcache[v159];
                                    for (s = (i32)v159; s > 0; s--)
                                        dst->dcache[s] = dst->dcache[s - 1];
                                    dst->dcache[0] = tmp;
                                }
                                dst->slot = (i32)v159;
                            } else if ((i32)v58 < dst->cost) {
                                dst->type = 2;
                                dst->len = (i32)v52;
                                dst->cost = (i32)v58;
                                dst->state = (2u | (4u * v182)) & 0xFu;
                                dst->dcache[0] = cur->dcache[0];
                                dst->dcache[1] = cur->dcache[1];
                                dst->dcache[2] = cur->dcache[2];
                                dst->dcache[3] = cur->dcache[3];
                                if (v159 > 0) {
                                    u32 tmp = dst->dcache[v159];
                                    for (s = (i32)v159; s > 0; s--)
                                        dst->dcache[s] = dst->dcache[s - 1];
                                    dst->dcache[0] = tmp;
                                }
                                dst->slot = (i32)v159;
                            }
                        }
                        v52++;
                        v53 = v189 + 1u;
                        v155 = v52;
                        v189 = v53;
                        if ((i32)v52 > (i32)v50)
                            break;
                    }
                }
            }
            v160 = 0;
            if (B > v45 + minlen) {
                v160 = enc_mf_find(e, hist, C, v176, v45, maxlen,
                                   e->match_age);
            }
            if ((i32)v160 >= (i32)minlen) {
                if (v141 != 0) {
                    if (v141 == 1) {
                        memcpy(e->snapshot, RAWB(c), 48640);
                        snap_taken = 1;
                    }
                    ctx_update(c, v192, v169 - 1u);
                }
            } else {
                if (v141 != 0) {
                    if (v141 == 1) {
                        memcpy(e->snapshot, RAWB(c), 48640);
                        snap_taken = 1;
                    }
                    ctx_update(c, v192, v169 - 1u);
                } else if (v150 == 1) {
                    dst = &e->nodes[1];
                    dst->type = 0;
                    dst->lit = (u32)hist_byte(c, (i32)(v45 - C));
                    v141 = 1;
                    goto label180;
                }
            }
            v192 = (i32)hist_byte(c, (i32)(v45 - C));
            v63 = (u32)((i32)v191 + e->tok_cost[0]
                        + enc_cost_literal(c, v192, v45));
            v190 = v141 + 1;
            if (v190 > v150)
                v150 = v190;
            dst = &e->nodes[v190];
            if ((i32)v63 < dst->cost) {
                dst->type = 0;
                dst->lit = (u32)v192;
                dst->cost = (i32)v63;
                dst->state = (0u | (4u * v182)) & 0xFu;
                dst->dcache[0] = cur->dcache[0];
                dst->dcache[1] = cur->dcache[1];
                dst->dcache[2] = cur->dcache[2];
                dst->dcache[3] = cur->dcache[3];
            }
            if ((i32)v160 >= (i32)minlen) {
                v68 = v160;
                if ((i32)v160 > (i32)(B - v169)) {
                    v68 = B - v169;
                    v160 = v68;
                }
                if ((i32)v68 > (i32)maxopt
                    && (i32)(v68 + (u32)v141) > v150) {
                    v150 = (i32)(v68 + (u32)v141);
                    dst = &e->nodes[v150];
                    dst->type = 1;
                    dst->len = (i32)v68;
                    dst->state = (1u | (4u * v182)) & 0xFu;
                    dst->dcache[0] = cur->dcache[0];
                    dst->dcache[1] = cur->dcache[1];
                    dst->dcache[2] = cur->dcache[2];
                    dst->dcache[3] = cur->dcache[3];
                    v149 = e->match_age[v68];
                    dst->age = v149;
                    dst->offset = v169 - enc_mf_get_pos(e, v176, v149);
                    dst->dcache[3] = dst->dcache[2];
                    dst->dcache[2] = dst->dcache[1];
                    dst->dcache[1] = dst->dcache[0];
                    dst->dcache[0] = dst->offset;
                    v141++;
                    goto label180;
                }
                if (minlen > 2u) {
                    for (i = 2; i < (i32)minlen; i++) {
                        if ((u32)i + (u32)v141 > (u32)v150)
                            e->nodes[v141 + i].cost = 0x7FFFFFFF;
                    }
                }
                v167 = 0;
                v186 = 0;
                v70 = minlen;
                v156 = minlen;
                if ((i32)v70 <= (i32)v68) {
                    v71 = minlen;
                    for (;;) {
                        v184 = v71 + (u32)v141;
                        v149a = e->match_age[v71];
                        if ((i32)v149a >= (i32)V32(c, 46492)) {
                            v149a = 0;
                        }
                        v73 = (u32)((i32)v191 + e->tok_cost[1]);
                        v161 = v73;
                        if ((i32)v177 <= (i32)v71) {
                            v172 = (u32)(v177 - (i32)minlen);
                            do {
                                v154 = (u32)enc_cost_tree(c, c->p46496, 512u,
                                                          v172);
                                v172++;
                                e->len1_cost[v177] = (i32)v154;
                                v71 = v156;
                                v177++;
                            } while ((i32)v177 <= (i32)v156);
                            v73 = v161;
                        }
                        v77 = (u32)(e->len1_cost[v71] + (i32)v73);
                        v162 = v77;
                        if ((i32)v184 <= v150
                            && (i32)v77 > e->nodes[v184].cost)
                            goto label171;
                        if (v149a != v167) {
                            v186 = (u32)enc_cost_index(c, (i32)v149a);
                            v167 = v149a;
                            v77 = v162;
                        }
                        v78 = v186 + v77;
                        if ((i32)v184 > v150) {
                            v150 = (i32)v184;
                            goto label170;
                        }
                        if ((i32)v78 < e->nodes[v184].cost) {
label170:
                            dst = &e->nodes[v184];
                            dst->type = 1;
                            dst->len = (i32)v156;
                            dst->cost = (i32)v78;
                            dst->state = (1u | (4u * v182)) & 0xFu;
                            dst->dcache[0] = cur->dcache[0];
                            dst->dcache[1] = cur->dcache[1];
                            dst->dcache[2] = cur->dcache[2];
                            dst->dcache[3] = cur->dcache[3];
                            dst->age = v149a;
                            dst->offset = v169
                                        - enc_mf_get_pos(e, v176, v149a);
                            dst->dcache[3] = dst->dcache[2];
                            dst->dcache[2] = dst->dcache[1];
                            dst->dcache[1] = dst->dcache[0];
                            dst->dcache[0] = dst->offset;
                        }
label171:
                        v71 = v156 + 1u;
                        v156++;
                        if ((i32)v156 > (i32)v160)
                            goto label172;
                    }
                }
            }
label172:
            v141++;
            if (v190 >= v187)
                goto label180;
        }
label180:
        if (snap_taken)
            memcpy(RAWB(c), e->snapshot, 48640);
        WV16(c, 32800, (u16)((u32)V8(c, 33824)
                              | ((u32)V8(c, 33825) << 8)));
        WV32(c, 32780, 1);
        WV32(c, 32784, 1);
        WV32(c, 32776, 0);
        for (i = v141; i < v150; i++) {
            u32 v138 = O32(c, 46312) + (u32)i;
            u32 v99 = (u32)sub_e519(c, v138);
            (void)enc_mf_find(e, hist, C, v99, v138, maxlen, (u32 *)0);
        }
        v100 = v150;
        do {
            v102 = e->nodes[v100].type;
            if (!v102 || v102 == 3)
                v103 = 1;
            else
                v103 = e->nodes[v100].len;
            v104 = v100 - v103;
            e->nodes[v104].next = v100;
            v100 = v104;
        } while (v104 != 0);
        v105 = 0;
        while (v105 < v150) {
            v142 = e->nodes[v105].next;
            dst = &e->nodes[v142];
            enc_rc_symbol(c, dst->type);
            if (dst->type == 0) {
                u8 ch = (u8)dst->lit;
                enc_literal_token(c, ch, O32(c, 46312));
                A = O32(c, 46312) + 1u;
                O32(c, 46312) = A;
                if (A >= O32(c, 46320) + hs)
                    sub_e799(c);
                ctx_update(c, (i32)ch, O32(c, 46312));
            } else if (dst->type == 1) {
                i32 lenv = dst->len - (i32)minlen;
                enc_tree_mask(c, c->p46496, (u32)lenv, 512u);
                if (!enc_index_e985(c, (i32)dst->age))
                    goto label180_done;
                O32(c, 46536) = O32(c, 46532);
                O32(c, 46532) = O32(c, 46528);
                O32(c, 46528) = O32(c, 46524);
                O32(c, 46524) = dst->offset;
                enc_emit_match_bytes(c, dst->len, hs);
            } else if (dst->type == 2) {
                i32 lenv = dst->len - (i32)minlen;
                u32 slot = (u32)dst->slot;
                u32 dist;
                enc_tree_mask(c, c->p46500, (u32)lenv, 512u);
                enc_tree_mask(c, c->p46516, slot, 2u);
                dist = O32(c, 46524 + 4u * slot);
                for (s = (i32)slot; s > 0; s--)
                    O32(c, 46524 + 4u * (u32)s)
                        = O32(c, 46524 + 4u * (u32)(s - 1));
                O32(c, 46524) = dist;
                enc_emit_match_bytes(c, dst->len, hs);
            } else if (dst->type == 3) {
                u8 ch = hist_byte(c, (i32)(O32(c, 46312) - O32(c, 46320)));
                enc_literal_token(c, ch, O32(c, 46312));
                A = O32(c, 46312) + 1u;
                O32(c, 46312) = A;
                if (A >= O32(c, 46320) + hs)
                    sub_e799(c);
                ctx_update(c, (i32)ch, O32(c, 46312));
            }
            O32(c, 48604) = (u32)(((u32)dst->type
                                   | (4u * O32(c, 48604))) & 0xFu);
            v105 = v142;
        }
label180_done:
        if ((i32)(margin + O32(c, 46312)) >= (i32)O32(c, 46316))
            return;
    }
}

static int enc_init(FPWCtx *c, FPWEnc **out)
{
    FPWEnc *e;
    i32 i;
    e = (FPWEnc *)calloc(1, sizeof(FPWEnc));
    if (!e) return 0;
    e->nodes_cap = V32(c, 48596) + 4097u;
    e->nodes = (FPWDPNode *)calloc((size_t)e->nodes_cap, sizeof(FPWDPNode));
    e->snapshot = (u8 *)malloc(48640);
    if (!e->nodes || !e->snapshot || !enc_mf_init(e, c)) {
        enc_mf_free(e);
        free(e->nodes);
        free(e->snapshot);
        free(e);
        return 0;
    }
    for (i = 1; i < 2048; i++) {
        i32 v = 22528 - enc_log2_11(i);
        e->high_cost[2048 - i] = v;
        e->low_cost[i] = v;
    }
    *out = e;
    return 1;
}

static void enc_free(FPWEnc *e)
{
    if (!e) return;
    enc_mf_free(e);
    free(e->nodes);
    free(e->snapshot);
    free(e->opts);
    free(e);
}

unsigned char *fpw_compress(int method, const unsigned char *in,
                            unsigned int inlen, unsigned int *outlen)
{
    FPWCtx *c;
    FPWEnc *e = NULL;
    u32 memsize = 0x01000000u;
    i32 mode;
    u32 fed, hs, maxlen;
    unsigned char *res = NULL;

    if (!outlen) return NULL;
    *outlen = 0;
    if (method < 6 || method > 9) return NULL;
    if (!in && inlen != 0) return NULL;
    mode = method - 6;

    init_tables();
    c = (FPWCtx *)calloc(1, sizeof(FPWCtx));
    if (!c) return NULL;
    if (!fpw_construct(c, memsize, mode)) goto done;
    if (!fpw_alloc_ptr_tables(c)) goto done;
    if (!enc_init(c, &e)) goto done;
    c->enc = e;

    c->enc_low = 0;
    c->enc_high = 0xFFFFFFFFu;
    c->enc_pos = 0;
    c->enc_err = 0;
    enc_put_byte(c, 0x01);
    enc_put_byte(c, 0x00);
    enc_put_byte(c, (u8)method);
    enc_put_byte(c, (u8)(memsize & 0xFFu));
    enc_put_byte(c, (u8)((memsize >> 8) & 0xFFu));
    enc_put_byte(c, (u8)((memsize >> 16) & 0xFFu));
    enc_put_byte(c, (u8)((memsize >> 24) & 0xFFu));
    O32(c, 48604) = 0;
    O8(c, 46404) = 0;

    hs = V32(c, 46300);
    maxlen = V32(c, 48596);
    fed = 0;
    while (fed < inlen) {
        u32 A = O32(c, 46312);
        u32 B = O32(c, 46316);
        u32 C = O32(c, 46320);
        u32 rem = (u32)inlen - fed;
        u32 room = 0x10000u - (B - A);
        u32 off;
        if (rem > room) rem = room;
        if (rem == 0) {
            enc_run_parser(c, maxlen);
            continue;
        }
        off = B - C;
        if (off >= hs) off -= hs;
        if (off + rem <= hs) {
            memcpy(c->hist + off, in + fed, rem);
        } else {
            u32 first = hs - off;
            memcpy(c->hist + off, in + fed, first);
            memcpy(c->hist, in + fed + first, rem - first);
        }
        O32(c, 46316) = B + rem;
        fed += rem;
        enc_run_parser(c, maxlen);
    }
    enc_run_parser(c, 0);

    if (!c->enc_err) {
        enc_put_byte(c, (u8)(c->enc_low >> 24));
        enc_put_byte(c, (u8)(c->enc_low >> 16));
        enc_put_byte(c, (u8)(c->enc_low >> 8));
        enc_put_byte(c, (u8)c->enc_low);
    }
    if (!c->enc_err && c->enc_buf) {
        *outlen = c->enc_pos;
        res = c->enc_buf;
        c->enc_buf = NULL;
    }

done:
    if (!res) {
        free(c->enc_buf);
        c->enc_buf = NULL;
    }
    enc_free(e);
    free_ctx_fields(c);
    free(c);
    return res;
}
