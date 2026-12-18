/*
 * rolzlegdec.c - Legacy WinRK 1.14 ROLZ decompressor (C89 port)
 *
 * Reconstructed from WinRK114 ROLZDecompressor.cpp / ROLZCompressor.cpp
 * (sub_498390, sub_498460, sub_498410, sub_4F43D0, sub_4F4540, sub_4F4950,
 *  sub_4F49A0, sub_4F4B70, sub_4AE920, sub_4366F0, sub_43DDE0, sub_43FCC0).
 */
#include <stdlib.h>
#include <string.h>
#include "rolzlegdec.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

#define BIT_PROB_BITS   12
#define BIT_PROB_TOTAL  4096u
#define BIT_PROB_INIT   2048u
#define BIT_PROB_SHIFT  5

#define LEN_TABLE_SIZE  256u
#define LIT_CONTEXTS    2048u
#define HASH_CONTEXTS   256u

/* ------------------------------------------------------------------ */
/* Arithmetic decoder (ArithmeticDecoder.cpp / ArithmeticCoding.h)     */
/* ------------------------------------------------------------------ */

typedef struct {
    const u8 *src;
    u32 len;
    u32 pos;        /* input bytes consumed */
    u32 low;
    u32 range;
    u32 code;
    int err;
} RangeDec;

static u32 rd_byte(RangeDec *r)
{
    if (r->pos >= r->len) {
        r->err = 1;
        return 0u;
    }
    return (u32)r->src[r->pos++];
}

static void rd_normalize(RangeDec *r)
{
    while (!r->err) {
        u32 low = r->low;
        u32 rng = r->range;
        if ((low ^ (low + rng)) >= 0x01000000u) {
            if (rng >= 0x00010000u)
                return;
            rng = (0u - low) & 0xFFFFu;
            r->range = rng;
        }
        {
            u32 b = rd_byte(r);
            r->code = (r->code << 8) | b;
            r->low = low << 8;
            r->range = rng << 8;
        }
    }
}

/* sub_4366F0: decode binary decision with probability prob / 2^bits.
 * Returns 1 for the upper interval, 0 for the lower interval. */
static int rd_decode_bit_raw(RangeDec *r, u32 prob, int bits)
{
    u32 unit;
    u32 by;
    u32 diff;

    r->range >>= bits;
    unit = r->range;
    by = prob * unit;
    diff = r->code - r->low;
    if (diff >= by) {
        r->low += by;
        r->range = unit * ((1u << bits) - prob);
        rd_normalize(r);
        return 1;
    }
    r->range = by;
    rd_normalize(r);
    return 0;
}

/* sub_43FCC0: decode binary decision with weights f0/f1 (total=f0+f1).
 * Returns 1 for the upper interval (weight f1), 0 for lower (weight f0). */
static int rd_decode_bit_split(RangeDec *r, u32 f0, u32 f1)
{
    u32 total = f0 + f1;
    u32 unit;
    u32 by;
    u32 v7;

    if (total == 0u) {
        r->err = 1;
        return 0;
    }
    unit = r->range / total;
    if (unit == 0u) {
        r->err = 1;
        return 0;
    }
    by = f0 * unit;
    v7 = r->code - r->low;
    if (v7 >= by) {
        r->low += by;
        r->range = f1 * unit;
        rd_normalize(r);
        return 1;
    }
    r->range = by;
    rd_normalize(r);
    return 0;
}

/* sub_43DDE0: divide range by total and return scaled code offset. */
static u32 rd_get_value(RangeDec *r, u32 total)
{
    if (total == 0u) {
        r->err = 1;
        return 0u;
    }
    r->range /= total;
    if (r->range == 0u) {
        r->err = 1;
        return 0u;
    }
    return (r->code - r->low) / r->range;
}

/* sub_4AE740: advance interval for a known cumulative frequency/size.
 * The range must already have been divided by the total (via rd_get_value). */
static void rd_update(RangeDec *r, u32 cum, u32 size)
{
    r->low += cum * r->range;
    r->range = size * r->range;
    rd_normalize(r);
}

/* ------------------------------------------------------------------ */
/* Adaptive binary bit model (sub_4367D0)                              */
/* ------------------------------------------------------------------ */

typedef struct {
    u16 prob;
    u8 bits;
    u8 shift;
} BitModel;

static void bit_init(BitModel *m)
{
    m->prob = (u16)BIT_PROB_INIT;
    m->bits = (u8)BIT_PROB_BITS;
    m->shift = (u8)BIT_PROB_SHIFT;
}

static int bit_decode(BitModel *m, RangeDec *rd)
{
    int r = rd_decode_bit_raw(rd, (u32)m->prob, (int)m->bits);
    if (r) {
        m->prob = (u16)(m->prob - (m->prob >> m->shift));
    } else {
        m->prob = (u16)(m->prob + ((BIT_PROB_TOTAL - m->prob) >> m->shift));
    }
    return r;
}

/* ------------------------------------------------------------------ */
/* Adaptive multi-symbol frequency model (sub_4F47E0 / 4F4950)         */
/* ------------------------------------------------------------------ */

typedef struct {
    u32 nsymbols;
    u16 *freq;
    u32 total;          /* sum of frequencies, field +8 */
    u16 esc;            /* escape/unseen count, field +10 */
    u16 threshold;      /* next rescale threshold, field +14 */
    u16 max_threshold;  /* field +16 */
    u16 step;           /* field +18 */
    u32 cache_sym;
    u32 cache_cum;
    u32 cache_flag;
} SymModel;

static int sym_init(SymModel *m, u32 nsymbols)
{
    memset(m, 0, sizeof(*m));
    if (nsymbols == 0u)
        return 0;
    m->nsymbols = nsymbols;
    m->freq = (u16 *)calloc((size_t)nsymbols, sizeof(u16));
    if (!m->freq)
        return 0;
    m->threshold = 2000u;
    m->max_threshold = 8000u;
    m->step = 200u;
    return 1;
}

static void sym_free(SymModel *m)
{
    if (m->freq) {
        free(m->freq);
        m->freq = 0;
    }
}

/* sub_4F46F0: halve frequencies and adapt escape weight/threshold. */
static void sym_rescale(SymModel *m)
{
    u32 i;
    u32 sum = 0u;

    for (i = 0u; i < m->nsymbols; ++i) {
        u32 f = ((u32)m->freq[i] + 1u) >> 1;
        m->freq[i] = (u16)f;
        sum += f;
    }
    m->total = sum;
    if (m->threshold < m->max_threshold)
        m->threshold = (u16)(m->threshold + m->step);
    m->esc = (u16)(((u32)m->esc + 1u) >> 1);
    m->cache_sym = 0u;
    m->cache_cum = 0u;
}

/* sub_4F49A0: returns symbol id, or -1 when the escape symbol is coded. */
static int sym_decode_raw(SymModel *m, RangeDec *rd)
{
    u32 esc = (u32)m->esc;

    if (esc != 0u) {
        if (esc != m->nsymbols) {
            if (rd_decode_bit_split(rd, m->total, esc) != 0) {
                m->esc = (u16)(esc + 1u);
                m->cache_sym = 0u;
                m->cache_cum = 0u;
                return -1;
            }
        }
        {
            u32 target;
            u32 cum;
            u32 i;
            u32 f;
            int sym = -1;

            if (m->total == 0u) {
                rd->err = 1;
                return -1;
            }
            target = rd_get_value(rd, m->total);
            if (target >= m->total) {
                rd->err = 1;
                return -1;
            }
            cum = 0u;
            f = 0u;
            for (i = 0u; i < m->nsymbols; ++i) {
                f = (u32)m->freq[i];
                if (target < cum + f) {
                    sym = (int)i;
                    break;
                }
                cum += f;
            }
            if (sym < 0) {
                rd->err = 1;
                return -1;
            }
            rd_update(rd, cum, f);
            m->cache_sym = (u32)sym;
            m->cache_cum = cum;
            return sym;
        }
    }

    /* First use (or no symbol seen yet): automatic escape, no coded bit. */
    m->esc = (u16)(esc + 1u);
    m->cache_sym = 0u;
    m->cache_cum = 0u;
    return -1;
}

/* sub_4F4B70: decode symbol with uniform escape fallback and update model. */
static int sym_decode(SymModel *m, RangeDec *rd)
{
    int sym = sym_decode_raw(m, rd);

    if (sym < 0) {
        u32 target;
        if (m->nsymbols == 0u) {
            rd->err = 1;
            return -1;
        }
        target = rd_get_value(rd, m->nsymbols);
        if (target >= m->nsymbols) {
            rd->err = 1;
            return -1;
        }
        sym = (int)target;
        rd_update(rd, (u32)sym, 1u);
    }

    if ((u32)sym < m->nsymbols / 2u)
        ++m->cache_flag;
    m->freq[sym] = (u16)((u32)m->freq[sym] + 1u);
    ++m->total;
    if ((u32)m->threshold <= m->total)
        sym_rescale(m);
    return sym;
}

/* ------------------------------------------------------------------ */
/* BinaryTreeOrder1Decompressor (sub_4F43D0 / sub_4F4540)              */
/* ------------------------------------------------------------------ */

typedef struct {
    u16 prob;
    u8 cnt;
    u8 shift;
} TreeNode;

typedef struct {
    u32 nbits;        /* 8 */
    u32 ncontexts;    /* 2048 for literals */
    TreeNode *big;    /* ncontexts << nbits nodes */
    TreeNode *small;  /* 1 << nbits nodes */
} TreeModel;

static int tree_init(TreeModel *t, u32 ncontexts)
{
    u32 i;
    u32 nnodes;

    memset(t, 0, sizeof(*t));
    t->nbits = 8u;
    t->ncontexts = ncontexts;
    nnodes = ncontexts << t->nbits;
    t->big = (TreeNode *)calloc((size_t)nnodes, sizeof(TreeNode));
    t->small = (TreeNode *)calloc((size_t)(1u << t->nbits), sizeof(TreeNode));
    if (!t->big || !t->small) {
        if (t->big) {
            free(t->big);
            t->big = 0;
        }
        if (t->small) {
            free(t->small);
            t->small = 0;
        }
        return 0;
    }
    for (i = 0u; i < nnodes; ++i) {
        t->big[i].prob = 0u;
        t->big[i].cnt = 2u;
        t->big[i].shift = 2u;
    }
    for (i = 0u; i < (1u << t->nbits); ++i) {
        t->small[i].prob = (u16)BIT_PROB_INIT;
        t->small[i].cnt = 2u;
        t->small[i].shift = 2u;
    }
    return 1;
}

static void tree_free(TreeModel *t)
{
    if (t->big) {
        free(t->big);
        t->big = 0;
    }
    if (t->small) {
        free(t->small);
        t->small = 0;
    }
}

static void tree_node_update(TreeNode *node, int bit)
{
    u32 prob = (u32)node->prob;
    u8 shift = node->shift;

    if (bit == 0) {
        node->prob = (u16)(prob + ((BIT_PROB_TOTAL - prob) >> shift));
    } else {
        node->prob = (u16)(prob - (prob >> shift));
    }
    if (shift < 6u) {
        u8 oldcnt = node->cnt;
        node->cnt = (u8)(oldcnt - 1u);
        if (oldcnt == 1u) {
            if (shift == 2u) {
                node->shift = 3u;
                node->cnt = 10u;
            } else {
                node->shift = (u8)(shift + 1u);
                node->cnt = (u8)(3u << shift);
            }
        }
    }
}

static u32 tree_decode(TreeModel *t, RangeDec *rd, u32 ctx)
{
    u32 base = ctx << t->nbits;
    int bits_left = (int)t->nbits - 1;
    u32 node_idx = 1u;

    for (;;) {
        TreeNode *node = &t->big[base | node_idx];
        u32 prob = (u32)node->prob;
        int bit;

        if (prob == 0u)
            break;
        bit = rd_decode_bit_raw(rd, prob, BIT_PROB_BITS);
        tree_node_update(node, bit);
        node_idx = (u32)bit | (node_idx << 1);
        --bits_left;
        if (bits_left < 0)
            return node_idx & ((1u << t->nbits) - 1u);
    }

    if (bits_left >= 0) {
        int remaining = bits_left + 1;
        while (remaining > 0) {
            TreeNode *sm = &t->small[node_idx];
            u32 prob = (u32)sm->prob;
            int bit = rd_decode_bit_raw(rd, prob, BIT_PROB_BITS);
            tree_node_update(sm, bit);
            t->big[base | node_idx].prob = sm->prob;
            node_idx = (u32)bit | (node_idx << 1);
            --remaining;
        }
    }
    return node_idx & ((1u << t->nbits) - 1u);
}

/* ------------------------------------------------------------------ */
/* ROLZ decoder state                                                  */
/* ------------------------------------------------------------------ */

struct RolzLegDec {
    RangeDec rd;

    u32 table_size;
    u32 buf_size;
    u32 shift_amount;
    u32 write_pos;      /* obj+24: next output position in window */
    u32 read_pos;       /* obj+20: next byte to return to caller */
    u32 base;           /* obj+28: absolute-position bias for hash table */
    u8 *buf;            /* obj+40: circular/shifting output window */

    BitModel is_match[36];      /* obj+52 */
    BitModel match_flag[9];     /* obj+196 */
    BitModel rep_flag[9];       /* obj+232 */
    BitModel single[3];         /* obj+268, +272, +276 */

    u32 len_bits[LEN_TABLE_SIZE];
    u32 len_base[LEN_TABLE_SIZE];

    SymModel m284;      /* obj+284: 3-symbol match kind */
    SymModel m288;      /* obj+288: 1023-symbol length slot */
    SymModel m292;      /* obj+292: obj+300 symbol extra-bits model */
    SymModel m296;      /* obj+296: 3-symbol extra for slot 0 */

    TreeModel lit_tree; /* obj+280: BinaryTreeOrder1Decompressor, 2048 ctx */

    u32 *hash;          /* 256 * table_size stored absolute positions */
    u32 hash_count[HASH_CONTEXTS];

    u32 state;          /* obj+48 */
    u32 repdist[3];     /* obj+2352..2360 */
    u32 replen[3];      /* obj+2364..2372 */

    int err;
};

static const u8 STATE_LITERAL[9] = { 0, 3, 6, 0, 3, 6, 0, 3, 6 };
static const u8 STATE_MATCH[9]   = { 1, 4, 7, 1, 4, 7, 1, 4, 7 };
static const u8 STATE_REP[9]     = { 1, 4, 7, 1, 4, 7, 1, 4, 7 };
static const u8 STATE_SHORT[9]   = { 2, 5, 8, 2, 5, 8, 2, 5, 8 };

/* Build the slot -> extra bits/base tables exactly as ROLZDecompressor.cpp
 * constructor sub_497B00 does for the given table_size. */
static void build_len_tables(u32 table_size, u32 *bits, u32 *base, u32 *nsyms_out)
{
    u32 v31 = 1u, v43 = 1u, v32 = 1u, v33 = 1u, v34 = 3u;
    u32 idx = 1u;
    int i;

    memset(bits, 0, LEN_TABLE_SIZE * sizeof(u32));
    memset(base, 0, LEN_TABLE_SIZE * sizeof(u32));

    while (v33 < table_size && idx < LEN_TABLE_SIZE) {
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!(v31 & 0xFu) && v32 < 10u)
            ++v32;
        if (v33 >= table_size) {
            ++v31;
            break;
        }

        ++idx;
        if (idx >= LEN_TABLE_SIZE)
            break;
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!((v34 - 1u) & 0xFu) && v32 < 10u)
            ++v32;
        if (v33 >= table_size) {
            v31 = v43 + 2u;
            break;
        }

        ++idx;
        if (idx >= LEN_TABLE_SIZE)
            break;
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!(v34 & 0xFu) && v32 < 10u)
            ++v32;
        if (v33 >= table_size) {
            v31 = v43 + 3u;
            break;
        }

        ++idx;
        if (idx >= LEN_TABLE_SIZE)
            break;
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!((v34 + 1u) & 0xFu) && v32 < 10u)
            ++v32;
        if (v33 >= table_size) {
            v31 = v43 + 1u;
            break;
        }

        ++idx;
        if (idx >= LEN_TABLE_SIZE)
            break;
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!((v34 + 2u) & 0xFu) && v32 < 10u)
            ++v32;

        v31 = v43 + 5u;
        v34 += 5u;
        ++idx;
        v43 += 5u;
        if (v34 >= 258u)
            break;
    }

    i = (int)v31 - 1;
    while (i >= 0 && bits[i] > 0u &&
           base[i] + (1u << (bits[i] - 1u)) >= table_size) {
        --bits[i];
    }
    if (i < 0)
        i = 0;
    {
        u32 nsyms = (u32)i + 2u;
        if (nsyms > LEN_TABLE_SIZE)
            nsyms = LEN_TABLE_SIZE;
        *nsyms_out = nsyms;
    }
}

static void insert_hash(RolzLegDec *d, u32 ctx, u32 pos)
{
    u32 *bucket = d->hash + (size_t)ctx * (size_t)d->table_size;
    u32 c = d->hash_count[ctx];

    bucket[c] = pos + d->base;
    ++c;
    if (c == d->table_size)
        c = 0u;
    d->hash_count[ctx] = c;
}

/* sub_498410: decode the extra offset (0..table_size-1) using model m292. */
static u32 decode_extra_292(RolzLegDec *d)
{
    int sym;
    u32 nb;
    u32 base;

    if (d->rd.err)
        return 0u;
    sym = sym_decode(&d->m292, &d->rd);
    if (sym < 0 || (u32)sym >= LEN_TABLE_SIZE) {
        d->err = 1;
        return 0u;
    }
    nb = d->len_bits[sym];
    base = d->len_base[sym];
    if (nb > 0u) {
        u32 value;
        if (nb >= 32u) {
            d->err = 1;
            return 0u;
        }
        d->rd.range >>= nb;
        if (d->rd.range == 0u) {
            d->err = 1;
            return 0u;
        }
        value = (d->rd.code - d->rd.low) / d->rd.range;
        d->rd.low += value * d->rd.range;
        rd_normalize(&d->rd);
        return base + value;
    }
    return base;
}

/* sub_498460: decode one literal or match token; returns output length. */
static int decode_token(RolzLegDec *d)
{
    u32 pos;
    u32 prev2;
    u32 prev1;
    u32 ctx_index;
    u32 ctx_hash;
    int is_match;

    if (d->rd.err) {
        d->err = 1;
        return -1;
    }

    if (d->write_pos >= d->buf_size - 1024u) {
        u32 sh = d->shift_amount;
        if (sh >= d->buf_size) {
            d->err = 1;
            return -1;
        }
        memmove(d->buf, d->buf + sh, (size_t)(d->buf_size - sh));
        d->read_pos -= sh;
        d->write_pos -= sh;
        d->base += sh;
    }

    pos = d->write_pos;
    prev2 = (pos >= 2u) ? (u32)d->buf[pos - 2u] : 0u;
    prev1 = (pos >= 1u) ? (u32)d->buf[pos - 1u] : 0u;
    ctx_index = 4u * d->state + (pos & 3u);
    if (ctx_index >= 36u) {
        d->err = 1;
        return -1;
    }
    ctx_hash = prev1 | (2u * (prev2 & 0x40u));

    is_match = bit_decode(&d->is_match[ctx_index], &d->rd);
    if (is_match != 0) {
        int kind = bit_decode(&d->match_flag[d->state], &d->rd);
        u32 length = 0u;
        u32 src = 0u;

        if (kind == 0) {
            int slot = sym_decode(&d->m288, &d->rd);
            u32 extra;
            long idx;

            if (slot < 0) {
                d->err = 1;
                return -1;
            }
            length = (u32)slot + 2u;
            if (slot == 0) {
                int ex = sym_decode(&d->m296, &d->rd);
                if (ex < 0) {
                    d->err = 1;
                    return -1;
                }
                extra = (u32)ex;
            } else {
                extra = decode_extra_292(d);
                if (d->err)
                    return -1;
            }

            idx = (long)d->hash_count[ctx_hash] - (long)extra - 1L;
            if (idx < 0L)
                idx += (long)d->table_size;
            if (idx < 0L || idx >= (long)d->table_size) {
                d->err = 1;
                return -1;
            }
            {
                u32 stored = d->hash[(size_t)ctx_hash * (size_t)d->table_size
                                     + (size_t)idx];
                src = stored - d->base;
            }
            if (src >= pos) {
                d->err = 1;
                return -1;
            }

            d->repdist[2] = d->repdist[1];
            d->repdist[1] = d->repdist[0];
            d->repdist[0] = pos - src;
            d->replen[2] = d->replen[1];
            d->replen[1] = d->replen[0];
            d->replen[0] = length;
            d->state = STATE_MATCH[d->state];
        } else {
            int rep = bit_decode(&d->rep_flag[d->state], &d->rd);
            if (rep == 0) {
                int ridx = sym_decode(&d->m284, &d->rd);
                u32 dist;

                if (ridx < 0 || ridx > 2) {
                    d->err = 1;
                    return -1;
                }
                if (bit_decode(&d->single[0], &d->rd) != 0) {
                    length = d->replen[ridx];
                } else {
                    int slot = sym_decode(&d->m288, &d->rd);
                    if (slot < 0) {
                        d->err = 1;
                        return -1;
                    }
                    length = (u32)slot + 2u;
                }
                dist = d->repdist[ridx];
                src = pos - dist;
                if (src >= pos) {
                    d->err = 1;
                    return -1;
                }
                if (ridx != 0) {
                    d->repdist[ridx] = d->repdist[0];
                    d->repdist[0] = dist;
                    d->replen[ridx] = d->replen[0];
                }
                d->replen[0] = length;
                d->state = STATE_REP[d->state];
            } else {
                u32 dist = d->repdist[0];
                src = pos - dist;
                if (src >= pos) {
                    d->err = 1;
                    return -1;
                }
                length = 1u;
                d->state = STATE_SHORT[d->state];
            }
        }

        if (length > d->buf_size - pos) {
            d->err = 1;
            return -1;
        }
        {
            u32 k;
            for (k = 0u; k < length; ++k) {
                u32 dest = pos + k;
                u32 p1;
                u32 p2;
                u32 c;
                d->buf[dest] = d->buf[src + k];
                p1 = (dest >= 1u) ? (u32)d->buf[dest - 1u] : 0u;
                p2 = (dest >= 2u) ? (u32)d->buf[dest - 2u] : 0u;
                c = p1 | (2u * (p2 & 0x40u));
                insert_hash(d, c, dest);
            }
        }
        if (d->rd.err) {
            d->err = 1;
            return -1;
        }
        return (int)length;
    }

    /* Literal */
    {
        u32 lit_ctx = ((8u * (prev2 & 0xE0u)) ^ prev1) & 0x7FFu;
        u32 lit = tree_decode(&d->lit_tree, &d->rd, lit_ctx);
        d->buf[pos] = (u8)lit;
        insert_hash(d, ctx_hash, pos);
        d->state = STATE_LITERAL[d->state];
        if (d->rd.err) {
            d->err = 1;
            return -1;
        }
        return 1;
    }
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

RolzLegDec *rolzleg_open(const unsigned char *src, unsigned int srclen,
                         unsigned int model_size)
{
    RolzLegDec *d;
    u32 i;
    u32 n292 = 0u;
    u32 shift_amount;
    u32 buf_size;
    u32 table_size;

    if (!src || srclen < 4u)
        return 0;

    if (model_size == 0u)
        model_size = ROLZLEG_DEFAULT_MODEL_SIZE;

    table_size = model_size >> 11;
    if (table_size < 2u)
        return 0;
    shift_amount = model_size >> 4;
    if (shift_amount > 200000u)
        shift_amount = 200000u;
    buf_size = (model_size >> 1) + shift_amount;
    if (buf_size <= shift_amount || buf_size < 2048u)
        return 0;

    d = (RolzLegDec *)calloc(1u, sizeof(RolzLegDec));
    if (!d)
        return 0;

    d->table_size = table_size;
    d->shift_amount = shift_amount;
    d->buf_size = buf_size;

    d->rd.src = src;
    d->rd.len = srclen;
    d->rd.pos = 0u;
    d->rd.low = 0u;
    d->rd.range = 0xFFFFFFFFu;
    d->rd.code = 0u;
    d->rd.err = 0;
    for (i = 0u; i < 4u; ++i) {
        if (d->rd.pos >= d->rd.len) {
            rolzleg_close(d);
            return 0;
        }
        d->rd.code = (d->rd.code << 8) | (u32)d->rd.src[d->rd.pos++];
    }

    d->buf = (u8 *)calloc((size_t)buf_size, 1u);
    d->hash = (u32 *)calloc((size_t)HASH_CONTEXTS * (size_t)table_size,
                            sizeof(u32));
    if (!d->buf || !d->hash) {
        rolzleg_close(d);
        return 0;
    }

    for (i = 0u; i < 36u; ++i)
        bit_init(&d->is_match[i]);
    for (i = 0u; i < 9u; ++i) {
        bit_init(&d->match_flag[i]);
        bit_init(&d->rep_flag[i]);
    }
    for (i = 0u; i < 3u; ++i)
        bit_init(&d->single[i]);

    build_len_tables(table_size, d->len_bits, d->len_base, &n292);

    if (!sym_init(&d->m284, 3u) ||
        !sym_init(&d->m288, 1023u) ||
        !sym_init(&d->m292, n292) ||
        !sym_init(&d->m296, 3u) ||
        !tree_init(&d->lit_tree, LIT_CONTEXTS)) {
        rolzleg_close(d);
        return 0;
    }

    d->state = 0u;
    d->repdist[0] = 1u;
    d->repdist[1] = 1u;
    d->repdist[2] = 1u;
    d->replen[0] = 0u;
    d->replen[1] = 0u;
    d->replen[2] = 0u;
    d->read_pos = 4u;
    d->write_pos = 4u;
    d->base = 0u;
    d->err = 0;

    return d;
}

int rolzleg_decode_byte(RolzLegDec *d)
{
    u8 b;

    if (!d || d->err || d->rd.err)
        return -1;

    if (d->read_pos == d->write_pos) {
        int n = decode_token(d);
        if (n <= 0) {
            d->err = 1;
            return -1;
        }
        d->write_pos += (u32)n;
    }
    if (d->read_pos >= d->write_pos || d->read_pos >= d->buf_size) {
        d->err = 1;
        return -1;
    }
    b = d->buf[d->read_pos++];
    return (int)b;
}

int rolzleg_decode(RolzLegDec *d, unsigned char *out, unsigned int outlen)
{
    unsigned int i;

    if (!d)
        return 0;
    if (outlen == 0u)
        return 1;
    if (!out)
        return 0;
    for (i = 0u; i < outlen; ++i) {
        int c = rolzleg_decode_byte(d);
        if (c < 0)
            return 0;
        out[i] = (unsigned char)c;
    }
    return 1;
}

unsigned int rolzleg_input_consumed(const RolzLegDec *d)
{
    return d ? d->rd.pos : 0u;
}

void rolzleg_close(RolzLegDec *d)
{
    if (!d)
        return;
    if (d->buf) {
        free(d->buf);
        d->buf = 0;
    }
    if (d->hash) {
        free(d->hash);
        d->hash = 0;
    }
    sym_free(&d->m284);
    sym_free(&d->m288);
    sym_free(&d->m292);
    sym_free(&d->m296);
    tree_free(&d->lit_tree);
    free(d);
}

int rolzleg_decompress(const unsigned char *src, unsigned int srclen,
                       unsigned char *dst, unsigned int dstlen,
                       unsigned int model_size,
                       unsigned int *src_consumed)
{
    RolzLegDec *d;
    int ok;

    if (src_consumed)
        *src_consumed = 0u;
    if (!src)
        return 0;
    if (dstlen == 0u)
        return 1;
    if (!dst)
        return 0;

    d = rolzleg_open(src, srclen, model_size);
    if (!d)
        return 0;
    ok = rolzleg_decode(d, dst, dstlen);
    if (src_consumed)
        *src_consumed = d->rd.pos;
    rolzleg_close(d);
    return ok;
}
