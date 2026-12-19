/*
 * Legacy WinRK 1.x BitStream decoder (inner compression methods 3 and 4).
 *
 * Ported from WinRK 1.14 BitStreamBase.cpp / ArithmeticCoder / the
 * BitStreamDecompressor wrapper (sub_4A9B40/sub_4A9BE0 in WinRK114.exe).
 *
 * Method 3 (bitstream_lsb): bits are coded/decoded least significant first.
 * Method 4 (bitstream_msb): bits are coded/decoded most significant first.
 * The "order" byte in the stream header (WinRK default 20) controls the
 * adaptive context tree (contexts of order 0..order-1).
 *
 * C89 / MSVC6 compatible.
 */

#include <stdlib.h>
#include <string.h>

#include "bslegdec.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef signed int i32;

#define BS_MAX_ORDER 24
#define BS_MATCH_BUF_LEN 0x100000u
#define BS_HASH_SLOTS 65536u
#define BS_BITS 12
#define BS_TOTAL 4096

struct bsleg_dec {
    const u8 *src;
    u32 src_len;
    u32 src_pos;
    int failed;
    int eof;

    int order;
    int lsb;

    /* Arithmetic decoder state. */
    u32 low;
    u32 range;
    u32 code;

    /* Adaptive bit context model (BitStreamBase fields). */
    u8 *p1;          /* 2 bytes per context, indexed by 2 * context */
    u8 **p2;         /* order tables of 4-byte entries, indices 0..order-1 */
    u8 *p3;          /* 256 match-context entries, 4 bytes each */
    u32 context;     /* B+16 */
    i32 max_context; /* B+20: 255 */
    i32 *weights;    /* B+24: (order + 1) * 4 signed ints */
    u16 *p7;         /* B+28: 32 entries of two u16 each */
    u16 *p8;         /* B+32: 32 entries of two u16 each */
    i32 w36, w40, w44, w48;

    u8 *match_buf;   /* B+60: 1 MiB history buffer */
    u32 match_len_pos; /* B+56: current buffer fill, initial 8 */
    u32 *hash_tab;   /* B+64: 65536 u32 positions */
    i32 match_index; /* B+68: -1 if none */
    i32 match_len;   /* B+72: matched bytes */
    i32 match_bit;   /* B+76: predicted bit for current match */
    i32 match_context; /* B+80: bit position + 8 * min(match_len, 31) */
};

#include "bsleg_tables.h"

static i32 bs_get_s16(const u8 *p)
{
    u32 v;
    v = (u32)p[0] | ((u32)p[1] << 8);
    if (v >= 0x8000u)
        return (i32)v - 0x10000;
    return (i32)v;
}

static void bs_set_s16(u8 *p, i32 v)
{
    u32 u;
    u = (u32)v & 0xFFFFu;
    p[0] = (u8)(u & 0xFFu);
    p[1] = (u8)((u >> 8) & 0xFFu);
}

static i32 bs_arshift(i32 v, int n)
{
    if (v >= 0)
        return v >> n;
    return -((i32)(((u32)(-v) + ((1u << n) - 1u)) >> n));
}

/* sub_498EA0: L(x) = log2(x) scaled by 2048, using word_581178. */
static i32 bs_log2_2048(i32 v)
{
    i32 acc = 0;
    while (v >= 512) {
        v >>= 2;
        acc += 4096;
    }
    return acc + (i32)tab_log512[v];
}

/* sub_4FC1C0: log-domain combination helper using dword_5889C0 table. */
static i32 bs_lc(i32 a1, i32 a2)
{
    i32 idx;
    if (a1 < a2) {
        idx = (a2 - a1 + 2) >> 2;
        if (idx >= 6415)
            return a2;
        if (idx >= 5604)
            return a2 + 1;
        return a2 + (i32)tab_logcomb[idx];
    } else {
        idx = (a1 - a2 + 2) >> 2;
        if (idx >= 6415)
            return a1;
        if (idx >= 5604)
            return a1 + 1;
        return a1 + (i32)tab_logcomb[idx];
    }
}

static int bs_level_used(int level)
{
    if (!(level <= 6 || (level & 1) == 0))
        return 0;
    if (!(level <= 20 || (level & 3) == 0))
        return 0;
    return 1;
}

/* sub_4FC530: compute log-domain pair contributions. */
static void bs_pair(bsleg_dec *d, int a2, int a3, i32 *out4, i32 *out5)
{
    if (a2 != 0 && a3 != 0) {
        i32 base = bs_log2_2048(a2 + a3 + 3) + 2048;
        *out4 = bs_log2_2048(2 * a2 + 3) - base;
        *out5 = bs_log2_2048(2 * a3 + 3) - base;
    } else if (a2 != 0) {
        int idx = a2 > 31 ? 31 : a2;
        i32 w0 = (i32)d->p8[idx * 2];
        i32 w1 = (i32)d->p8[idx * 2 + 1];
        i32 base = bs_log2_2048(w0 + w1);
        *out4 = bs_log2_2048(w0) - base;
        *out5 = bs_log2_2048(w1) - base;
    } else {
        int idx = a3 > 31 ? 31 : a3;
        i32 w0 = (i32)d->p7[idx * 2];
        i32 w1 = (i32)d->p7[idx * 2 + 1];
        i32 base = bs_log2_2048(w0 + w1);
        *out4 = bs_log2_2048(w0) - base;
        *out5 = bs_log2_2048(w1) - base;
    }
}

static void bs_decay_pair(u16 *tbl, int idx, int which)
{
    u16 *p = tbl + idx * 2;
    if (which) {
        p[1] = (u16)((p[1] >> 1) + 1u);
        p[0] = (u16)(((u32)p[0] + 1u) >> 1);
    } else {
        p[0] = (u16)((p[0] >> 1) + 1u);
        p[1] = (u16)(((u32)p[1] + 1u) >> 1);
    }
}

/* sub_4FC690: update an entry's two byte counters and its p7/p8 counters. */
static void bs_update_entry(bsleg_dec *d, u8 *a2, u8 *a3, int bit)
{
    u8 v = *a2;
    int idx;
    u16 *tbl;

    if (bit) {
        if (v == 0) {
            idx = (int)(*a3);
            if (idx > 31)
                idx = 31;
            tbl = d->p7;
            if (tbl[idx * 2 + 1] >= 0x800u)
                bs_decay_pair(tbl, idx, 1);
            else
                tbl[idx * 2 + 1] = (u16)(tbl[idx * 2 + 1] + 2u);
        } else if (*a3 == 0) {
            idx = (int)v;
            if (idx > 31)
                idx = 31;
            tbl = d->p8;
            if (tbl[idx * 2 + 1] >= 0x800u)
                bs_decay_pair(tbl, idx, 1);
            else
                tbl[idx * 2 + 1] = (u16)(tbl[idx * 2 + 1] + 2u);
        }
        {
            u8 c = *a3;
            if ((i32)c < d->max_context) {
                *a3 = (u8)(c + 1);
            } else {
                *a3 = (u8)((c >> 1) + 1);
                *a2 = (u8)(((u32)*a2 + 1u) >> 1);
            }
        }
    } else {
        if (v == 0) {
            idx = (int)(*a3);
            if (idx > 31)
                idx = 31;
            tbl = d->p7;
            if (tbl[idx * 2] >= 0x800u)
                bs_decay_pair(tbl, idx, 0);
            else
                tbl[idx * 2] = (u16)(tbl[idx * 2] + 2u);
        } else if (*a3 == 0) {
            idx = (int)v;
            if (idx > 31)
                idx = 31;
            tbl = d->p8;
            if (tbl[idx * 2] >= 0x800u)
                bs_decay_pair(tbl, idx, 0);
            else
                tbl[idx * 2] = (u16)(tbl[idx * 2] + 2u);
        }
        {
            u8 c = *a2;
            if ((i32)c < d->max_context) {
                *a2 = (u8)(c + 1);
            } else {
                *a2 = (u8)((c >> 1) + 1);
                *a3 = (u8)(((u32)*a3 + 1u) >> 1);
            }
        }
    }
}

/* sub_4FC820: model update after one decoded bit. */
static void bs_update_bits(bsleg_dec *d, int bit, int bitpos)
{
    int level;
    i32 delta, val;
    u8 *e;
    u8 *root;

    (void)bitpos;
    root = d->p1 + 2u * d->context;
    bs_update_entry(d, root, root + 1, bit);

    for (level = d->order - 1; level >= 0; --level) {
        if (!bs_level_used(level))
            continue;
        e = d->p2[level] + 4u * (d->context & ((1u << level) - 1u));
        bs_update_entry(d, e, e + 1, bit);
        if (bit)
            delta = d->weights[level * 4 + 1] - d->weights[level * 4 + 3];
        else
            delta = d->weights[level * 4] - d->weights[level * 4 + 2];
        val = bs_get_s16(e + 2) + delta;
        if (level > 8)
            val -= bs_arshift(val, 8);
        if (val > 16383)
            val = 16383;
        else if (val < -16383)
            val = -16383;
        bs_set_s16(e + 2, val);
    }

    {
        int mc = d->match_context;
        if (mc < 0 || mc >= 256) {
            d->failed = 1;
            d->eof = 1;
            return;
        }
        e = d->p3 + 4u * (u32)mc;
        if (d->match_bit)
            bs_update_entry(d, e, e + 1, bit);
        else
            bs_update_entry(d, e + 1, e, bit);
        if (bit)
            delta = d->w48 - d->w40;
        else
            delta = d->w44 - d->w36;
        val = bs_get_s16(e + 2) + delta;
        if (val > 16383)
            val = 16383;
        else if (val < -16383)
            val = -16383;
        bs_set_s16(e + 2, val);
        if (bit != d->match_bit)
            d->match_index = -1;
    }

    d->context = ((u32)bit | (d->context << 1))
                 & (((u32)1u << d->order) - 1u);
}

/* sub_4FCA10: calculate the 12-bit probability/frequency for one bit. */
static i32 bs_calc_prob(bsleg_dec *d, int bitpos)
{
    i32 v6, v10, v11, v22, v23, v24, v25;
    int level;
    int mc;
    u8 *e;
    i32 *wl;
    i32 *wroot;
    i32 f;

    wroot = d->weights + d->order * 4;
    wroot[2] = 0;
    wroot[3] = 0;
    e = d->p1 + 2u * d->context;
    bs_pair(d, e[0], e[1], &wroot[0], &wroot[1]);
    v6 = wroot[0] - wroot[1];

    for (level = d->order - 1; level >= 0; --level) {
        i32 c0;
        if (!bs_level_used(level))
            continue;
        c0 = bs_lc(v6, 0);
        wl = d->weights + level * 4;
        wl[2] = v6 - c0;
        wl[3] = -c0;
        e = d->p2[level] + 4u * (d->context & ((1u << level) - 1u));
        bs_pair(d, e[0], e[1], &wl[0], &wl[1]);
        v10 = bs_get_s16(e + 2);
        v11 = bs_lc(v10 + wl[1], wl[3] + 200);
        v6 = bs_lc(v10 + wl[0], wl[2] + 200) - v11;
    }

    d->w36 = v6 - bs_lc(v6, 0);
    d->w40 = -bs_lc(v6, 0);

    if (d->match_index == -1) {
        d->match_bit = 1;
        d->match_context = bitpos;
    } else {
        int ml;
        d->match_bit = (d->match_buf[d->match_index] >> bitpos) & 1;
        ml = d->match_len;
        if (ml >= 31)
            ml = 31;
        d->match_context = bitpos | (8 * ml);
    }

    mc = d->match_context;
    if (mc < 0 || mc >= 256) {
        d->failed = 1;
        d->eof = 1;
        return -1;
    }
    e = d->p3 + 4u * (u32)mc;
    bs_pair(d, e[0], e[1], &d->w44, &d->w48);
    if (d->match_bit == 0) {
        i32 tmp = d->w44;
        d->w44 = d->w48;
        d->w48 = tmp;
    }
    v22 = bs_get_s16(e + 2);
    v23 = bs_lc(v22 + d->w44, d->w36 + 1000);
    v24 = v23 - bs_lc(v22 + d->w48, d->w40 + 1000);
    v25 = v24 - bs_lc(v24, 0);
    {
        u32 sh = 0;
        u32 idx;
        if (v25 <= -2049) {
            u32 diff = (u32)(-2049 - v25);
            sh = (diff >> 11) + 1u;
            v25 += (i32)(sh << 11);
        }
        idx = (u32)(-v25);
        if (idx > 2048u) {
            d->failed = 1;
            d->eof = 1;
            return -1;
        }
        if (sh >= 32u)
            f = 0;
        else
            f = (i32)((u32)tab_exp2_12[idx] >> sh);
        if (f <= 0 || f >= 4096) {
            d->failed = 1;
            d->eof = 1;
            return -1;
        }
    }
    return f;
}

/* sub_4FC460: look up a new match candidate from the hash table. */
static void bs_find_match(bsleg_dec *d)
{
    u32 pos = d->match_len_pos;
    u32 key;
    u32 res;

    key = (u32)d->match_buf[pos - 4]
          | ((u32)d->match_buf[pos - 3] << 8);
    res = d->hash_tab[key];
    if (res >= BS_MATCH_BUF_LEN) {
        d->failed = 1;
        d->eof = 1;
        d->match_index = -1;
        return;
    }
    if (res < 8u
        || d->match_buf[res - 2] != d->match_buf[pos - 2]
        || d->match_buf[res - 1] != d->match_buf[pos - 1]) {
        d->match_index = -1;
    } else {
        d->match_index = (i32)res;
        d->match_len = 2;
    }
}

/* sub_4FC2E0: append decoded byte and maintain match/hash state. */
static void bs_append_byte(bsleg_dec *d, u8 ch)
{
    i32 mi = d->match_index;
    u32 pos;
    u32 key;
    u32 i;
    u32 shift;
    u32 threshold;

    if (mi == -1 || d->match_buf[mi] != ch) {
        d->match_index = -1;
    } else {
        ++d->match_len;
        d->match_index = mi + 1;
    }

    pos = d->match_len_pos;
    key = (u32)d->match_buf[pos - 4]
          | ((u32)d->match_buf[pos - 3] << 8);
    d->hash_tab[key] = pos;

    if (pos == BS_MATCH_BUF_LEN) {
        shift = BS_MATCH_BUF_LEN >> 3;
        memmove(d->match_buf, d->match_buf + shift,
                (size_t)(BS_MATCH_BUF_LEN - shift));
        d->match_len_pos = BS_MATCH_BUF_LEN - shift;
        threshold = shift + 8u;
        for (i = 0; i < BS_HASH_SLOTS; ++i) {
            u32 v = d->hash_tab[i];
            if (v >= threshold)
                d->hash_tab[i] = v - shift;
            else
                d->hash_tab[i] = 0;
        }
        if (d->match_index >= 0 && (u32)d->match_index >= threshold)
            d->match_index -= (i32)shift;
        else
            d->match_index = -1;
    }

    d->match_buf[d->match_len_pos++] = ch;
}

static int bs_read_byte(bsleg_dec *d)
{
    if (d->src_pos >= d->src_len) {
        d->failed = 1;
        d->eof = 1;
        return -1;
    }
    return (int)d->src[d->src_pos++];
}

/* sub_4366F0: decode one arithmetic-coded bit with a 12-bit probability. */
static int bs_decode_bit(bsleg_dec *d, int prob)
{
    u32 r;
    u32 v5;
    u32 low;
    u32 code;
    int result;

    d->range >>= BS_BITS;
    r = d->range;
    v5 = (u32)prob * r;
    low = d->low;
    code = d->code;

    if ((u32)(code - low) >= v5) {
        d->low = low + v5;
        d->range = r * (u32)(BS_TOTAL - prob);
        result = 1;
    } else {
        d->range = v5;
        result = 0;
    }

    for (;;) {
        low = d->low;
        r = d->range;
        if (((low ^ (low + r)) & 0xFFFFFFFFu) >= 0x1000000u) {
            if (r >= 0x10000u)
                return result;
            d->range = (0u - low) & 0xFFFFu;
        }
        {
            int b = bs_read_byte(d);
            if (b < 0)
                return -1;
            d->code = (d->code << 8) | (u32)b;
            d->range <<= 8;
            d->low <<= 8;
        }
    }
}

int bsleg_decode_byte(bsleg_dec *d)
{
    int val = 0;
    int bitpos;
    int step;

    if (!d || d->failed)
        return -1;

    if (d->match_index == -1) {
        bs_find_match(d);
        if (d->failed)
            return -1;
    }

    if (d->lsb) {
        for (step = 0; step < 8; ++step) {
            int bit;
            i32 prob;
            bitpos = step;
            prob = bs_calc_prob(d, bitpos);
            if (prob < 0)
                return -1;
            bit = bs_decode_bit(d, (int)prob);
            if (bit < 0)
                return -1;
            bs_update_bits(d, bit, bitpos);
            if (d->failed)
                return -1;
            val |= bit << bitpos;
        }
    } else {
        for (step = 0; step < 8; ++step) {
            int bit;
            i32 prob;
            bitpos = 7 - step;
            prob = bs_calc_prob(d, bitpos);
            if (prob < 0)
                return -1;
            bit = bs_decode_bit(d, (int)prob);
            if (bit < 0)
                return -1;
            bs_update_bits(d, bit, bitpos);
            if (d->failed)
                return -1;
            val |= bit << bitpos;
        }
    }

    bs_append_byte(d, (u8)val);
    return val;
}

bsleg_dec *bsleg_open(const unsigned char *src, unsigned int len,
                      int order, int lsb)
{
    bsleg_dec *d;
    int i;
    int k;

    if (!src || order < 1 || order > BS_MAX_ORDER)
        return NULL;

    d = (bsleg_dec *)calloc(1, sizeof(bsleg_dec));
    if (!d)
        return NULL;

    d->src = src;
    d->src_len = len;
    d->src_pos = 0;
    d->order = order;
    d->lsb = lsb ? 1 : 0;
    d->low = 0;
    d->range = 0xFFFFFFFFu;
    d->code = 0;
    d->context = 0;
    d->max_context = 255;
    d->match_len_pos = 8;
    d->match_index = -1;
    d->match_len = 0;
    d->match_bit = 1;
    d->match_context = 0;

    d->p1 = (u8 *)calloc((size_t)2u * ((size_t)1u << order), 1);
    d->p2 = (u8 **)calloc((size_t)order, sizeof(u8 *));
    d->p3 = (u8 *)calloc(1024u, 1);
    d->weights = (i32 *)calloc((size_t)(order + 1) * 4u, sizeof(i32));
    d->p7 = (u16 *)calloc(64u, sizeof(u16));
    d->p8 = (u16 *)calloc(64u, sizeof(u16));
    d->match_buf = (u8 *)calloc((size_t)BS_MATCH_BUF_LEN, 1);
    d->hash_tab = (u32 *)calloc((size_t)BS_HASH_SLOTS, sizeof(u32));

    if (!d->p1 || !d->p2 || !d->p3 || !d->weights || !d->p7
        || !d->p8 || !d->match_buf || !d->hash_tab) {
        bsleg_close(d);
        return NULL;
    }

    for (i = 0; i < order; ++i) {
        if (bs_level_used(i)) {
            size_t count = (size_t)4u * ((size_t)1u << i);
            d->p2[i] = (u8 *)calloc(count, 1);
            if (!d->p2[i]) {
                bsleg_close(d);
                return NULL;
            }
        }
    }

    for (i = 0; i < 32; ++i) {
        d->p8[i * 2] = (u16)(2 * i + 1);
        d->p7[i * 2 + 1] = (u16)(2 * i + 1);
        d->p8[i * 2 + 1] = 2;
        d->p7[i * 2] = 2;
    }

    for (k = 0; k < 4; ++k) {
        int b = bs_read_byte(d);
        if (b < 0) {
            bsleg_close(d);
            return NULL;
        }
        d->code = (d->code << 8) | (u32)b;
    }
    return d;
}


unsigned int bsleg_consumed(const bsleg_dec *d)
{
    if (!d)
        return 0;
    return d->src_pos;
}

int bsleg_eof(const bsleg_dec *d)
{
    if (!d)
        return 1;
    return d->eof;
}

void bsleg_close(bsleg_dec *d)
{
    int i;
    if (!d)
        return;
    if (d->p2) {
        for (i = 0; i < d->order; ++i) {
            if (d->p2[i])
                free(d->p2[i]);
        }
        free(d->p2);
    }
    if (d->p1) free(d->p1);
    if (d->p3) free(d->p3);
    if (d->weights) free(d->weights);
    if (d->p7) free(d->p7);
    if (d->p8) free(d->p8);
    if (d->match_buf) free(d->match_buf);
    if (d->hash_tab) free(d->hash_tab);
    free(d);
}
