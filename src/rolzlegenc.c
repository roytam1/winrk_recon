/*
 * rolzlegenc.c - legacy WinRK 1.14 ROLZ stream encoder
 *
 * Inverse of the legacy ROLZ token decoder in rolzlegdec.c.  The encoder
 * uses the same arithmetic coder, adaptive binary models, literal tree,
 * match/rep models and rolling hash table so its stream can be decoded by
 * original WinRK 1.14.  Matches are found with the same rolling hash table
 * layout and emitted as hash-match, rep-match and short-rep tokens.
 */
#include <stdlib.h>
#include <string.h>
#include "rolzlegenc.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

#define BIT_PROB_BITS   12
#define BIT_PROB_TOTAL  4096u
#define BIT_PROB_INIT   2048u
#define BIT_PROB_SHIFT  5
#define LIT_CONTEXTS    2048u
#define LEN_TABLE_SIZE  256u
#define HASH_CONTEXTS   256u

typedef struct {
    u32 low, range;
    u8 *out;
    u32 len, cap;
    int err;
} RangeEnc;

static void re_put(RangeEnc *e, u8 b)
{
    if (e->err) return;
    if (e->len == e->cap) {
        u32 nc = e->cap ? e->cap * 2u : 256u;
        u8 *nb = (u8 *)realloc(e->out, (size_t)nc);
        if (!nb) { e->err = 1; return; }
        e->out = nb;
        e->cap = nc;
    }
    e->out[e->len++] = b;
}

static void re_normalize(RangeEnc *e)
{
    for (;;) {
        u32 low = e->low;
        u32 rng = e->range;
        if (e->err) return;
        if ((low ^ (low + rng)) >= 0x01000000u) {
            if (rng >= 0x00010000u) return;
            rng = (0u - low) & 0xFFFFu;
            e->range = rng;
        }
        re_put(e, (u8)(low >> 24));
        e->low = low << 8;
        e->range = rng << 8;
    }
}

static void re_bit_raw(RangeEnc *e, u32 prob, int bits, int bit)
{
    u32 unit, by;
    if (e->err) return;
    e->range >>= bits;
    unit = e->range;
    by = prob * unit;
    if (bit) {
        e->low += by;
        e->range = unit * ((1u << bits) - prob);
    } else {
        e->range = by;
    }
    re_normalize(e);
}

static void re_bit_split(RangeEnc *e, u32 f0, u32 f1, int bit)
{
    u32 total = f0 + f1;
    u32 unit;
    if (e->err) return;
    if (total == 0u) { e->err = 1; return; }
    unit = e->range / total;
    if (unit == 0u) { e->err = 1; return; }
    if (bit) {
        e->low += f0 * unit;
        e->range = f1 * unit;
    } else {
        e->range = f0 * unit;
    }
    re_normalize(e);
}

static void re_value_update(RangeEnc *e, u32 total, u32 cum, u32 size)
{
    if (e->err) return;
    if (total == 0u) { e->err = 1; return; }
    e->range /= total;
    if (e->range == 0u) { e->err = 1; return; }
    e->low += cum * e->range;
    e->range *= size;
    re_normalize(e);
}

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

static void bit_encode(BitModel *m, RangeEnc *e, int bit)
{
    re_bit_raw(e, (u32)m->prob, (int)m->bits, bit);
    if (bit) {
        m->prob = (u16)(m->prob - (m->prob >> m->shift));
    } else {
        m->prob = (u16)(m->prob + ((BIT_PROB_TOTAL - m->prob) >> m->shift));
    }
}

typedef struct {
    u32 nsymbols;
    u16 *freq;
    u32 total;
    u16 esc;
    u16 threshold;
    u16 max_threshold;
    u16 step;
    u32 cache_sym;
    u32 cache_cum;
    u32 cache_flag;
} SymModel;

static int sym_init(SymModel *m, u32 nsymbols)
{
    memset(m, 0, sizeof(*m));
    if (nsymbols == 0u) return 0;
    m->nsymbols = nsymbols;
    m->freq = (u16 *)calloc((size_t)nsymbols, sizeof(u16));
    if (!m->freq) return 0;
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

static void sym_encode(SymModel *m, RangeEnc *e, u32 sym)
{
    u32 nsym = m->nsymbols;
    u32 esc = (u32)m->esc;
    int escaped = 0;

    if (e->err) return;
    if (sym >= nsym) { e->err = 1; return; }

    if (esc != 0u) {
        if (esc != nsym) {
            if (m->freq[sym] != 0u && m->total != 0u) {
                re_bit_split(e, m->total, esc, 0);
            } else {
                re_bit_split(e, m->total, esc, 1);
                m->esc = (u16)(esc + 1u);
                m->cache_sym = 0u;
                m->cache_cum = 0u;
                escaped = 1;
            }
        }
    } else {
        m->esc = 1u;
        m->cache_sym = 0u;
        m->cache_cum = 0u;
        escaped = 1;
    }

    if (escaped) {
        /* Uniform fallback over all symbols (mirrors sym_decode). */
        re_value_update(e, nsym, sym, 1u);
    } else {
        u32 cum = 0u;
        u32 i;
        u32 f = 0u;
        for (i = 0u; i < nsym; ++i) {
            f = (u32)m->freq[i];
            if (i == sym) break;
            cum += f;
        }
        if (i != sym || f == 0u) { e->err = 1; return; }
        re_value_update(e, m->total, cum, f);
        m->cache_sym = sym;
        m->cache_cum = cum;
    }

    if (sym < nsym / 2u)
        ++m->cache_flag;
    m->freq[sym] = (u16)((u32)m->freq[sym] + 1u);
    ++m->total;
    if ((u32)m->threshold <= m->total)
        sym_rescale(m);
}

typedef struct {
    u16 prob;
    u8 cnt;
    u8 shift;
} TreeNode;

typedef struct {
    u32 nbits;
    u32 ncontexts;
    TreeNode *big;
    TreeNode *small;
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
        if (t->big) free(t->big);
        if (t->small) free(t->small);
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
    if (t->big) { free(t->big); t->big = 0; }
    if (t->small) { free(t->small); t->small = 0; }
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

static void tree_encode(TreeModel *t, RangeEnc *e, u32 ctx, u32 sym)
{
    u32 base = ctx << t->nbits;
    int bits_left = (int)t->nbits - 1;
    int bitpos = (int)t->nbits - 1;
    u32 node_idx = 1u;
    for (;;) {
        TreeNode *node = &t->big[base | node_idx];
        u32 prob = (u32)node->prob;
        int bit;
        if (prob == 0u) break;
        bit = (int)((sym >> bitpos) & 1u);
        re_bit_raw(e, prob, BIT_PROB_BITS, bit);
        tree_node_update(node, bit);
        node_idx = (u32)bit | (node_idx << 1);
        --bits_left;
        --bitpos;
        if (bits_left < 0) return;
    }
    if (bits_left >= 0) {
        int remaining = bits_left + 1;
        while (remaining > 0) {
            TreeNode *sm = &t->small[node_idx];
            u32 prob = (u32)sm->prob;
            int bit = (int)((sym >> bitpos) & 1u);
            re_bit_raw(e, prob, BIT_PROB_BITS, bit);
            tree_node_update(sm, bit);
            t->big[base | node_idx].prob = sm->prob;
            node_idx = (u32)bit | (node_idx << 1);
            --remaining;
            --bitpos;
        }
    }
}

static const u8 STATE_LITERAL[9] = { 0, 3, 6, 0, 3, 6, 0, 3, 6 };
static const u8 STATE_MATCH[9]   = { 1, 4, 7, 1, 4, 7, 1, 4, 7 };
static const u8 STATE_REP[9]     = { 1, 4, 7, 1, 4, 7, 1, 4, 7 };
static const u8 STATE_SHORT[9]   = { 2, 5, 8, 2, 5, 8, 2, 5, 8 };

/* Build the slot -> extra bits/base tables exactly as the decoder. */
static void build_len_tables(u32 table_size, u32 *bits, u32 *base, u32 *n292)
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
        if (!(v31 & 0xFu) && v32 < 10u) ++v32;
        if (v33 >= table_size) { ++v31; break; }
        ++idx;
        if (idx >= LEN_TABLE_SIZE) break;
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!((v34 - 1u) & 0xFu) && v32 < 10u) ++v32;
        if (v33 >= table_size) { v31 = v43 + 2u; break; }
        ++idx;
        if (idx >= LEN_TABLE_SIZE) break;
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!(v34 & 0xFu) && v32 < 10u) ++v32;
        if (v33 >= table_size) { v31 = v43 + 3u; break; }
        ++idx;
        if (idx >= LEN_TABLE_SIZE) break;
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!((v34 + 1u) & 0xFu) && v32 < 10u) ++v32;
        if (v33 >= table_size) { v31 = v43 + 1u; break; }
        ++idx;
        if (idx >= LEN_TABLE_SIZE) break;
        base[idx] = v33;
        bits[idx] = v32;
        v33 += 1u << v32;
        if (!((v34 + 2u) & 0xFu) && v32 < 10u) ++v32;
        v31 = v43 + 5u;
        v34 += 5u;
        ++idx;
        v43 += 5u;
        if (v34 >= 258u) break;
    }
    i = (int)v31 - 1;
    while (i >= 0 && bits[i] > 0u &&
           base[i] + (1u << (bits[i] - 1u)) >= table_size) {
        --bits[i];
    }
    if (i < 0) i = 0;
    {
        u32 nsyms = (u32)i + 2u;
        if (nsyms > LEN_TABLE_SIZE) nsyms = LEN_TABLE_SIZE;
        *n292 = nsyms;
    }
}

typedef struct {
    RangeEnc e;
    u32 table_size;
    u32 buf_size;
    u32 shift_amount;
    u32 write_pos;
    u32 base;
    u8 *buf;
    BitModel is_match[36];
    BitModel match_flag[9];
    BitModel rep_flag[9];
    BitModel single[3];
    u32 len_bits[LEN_TABLE_SIZE];
    u32 len_base[LEN_TABLE_SIZE];
    SymModel m284;
    SymModel m288;
    SymModel m292;
    SymModel m296;
    TreeModel lit_tree;
    u32 *hash;
    u32 hash_count[HASH_CONTEXTS];
    u32 state;
    u32 repdist[3];
    u32 replen[3];
} RolzLegEnc;

static void insert_hash_enc(RolzLegEnc *z, u32 ctx, u32 pos)
{
    u32 *bucket = z->hash + (size_t)ctx * (size_t)z->table_size;
    u32 c = z->hash_count[ctx];
    bucket[c] = pos + z->base;
    ++c;
    if (c == z->table_size) c = 0u;
    z->hash_count[ctx] = c;
}

static int find_len_symbol(const RolzLegEnc *z, u32 extra, u32 n292)
{
    u32 i;
    for (i = 0u; i < n292; ++i) {
        u32 b = z->len_bits[i];
        u32 base = z->len_base[i];
        if (b == 0u) {
            if (extra == base) return (int)i;
        } else if (extra >= base && extra - base < (1u << b)) {
            return (int)i;
        }
    }
    return -1;
}

static int encode_extra_292(RolzLegEnc *z, u32 extra, u32 n292)
{
    int sym = find_len_symbol(z, extra, n292);
    u32 nb, base, value;
    if (sym < 0) { z->e.err = 1; return 0; }
    sym_encode(&z->m292, &z->e, (u32)sym);
    nb = z->len_bits[sym];
    base = z->len_base[sym];
    value = extra - base;
    if (nb > 0u) {
        if (nb >= 32u) { z->e.err = 1; return 0; }
        z->e.range >>= nb;
        if (z->e.range == 0u) { z->e.err = 1; return 0; }
        z->e.low += value * z->e.range;
        re_normalize(&z->e);
    }
    return !z->e.err;
}

/* Find the best recent match for the context at the current position. */
static int find_match(RolzLegEnc *z, const u8 *in, u32 inlen, u32 in_idx,
                      u32 ctx_hash, u32 *out_len, u32 *out_extra)
{
    u32 *bucket = z->hash + (size_t)ctx_hash * (size_t)z->table_size;
    u32 cnt = z->hash_count[ctx_hash];
    u32 max_len = inlen - in_idx;
    u32 try_n, k;
    u32 best_len = 0u;
    u32 best_extra = 0u;

    *out_len = 0u;
    *out_extra = 0u;
    if (max_len > 1024u) max_len = 1024u;
    if (max_len < 2u) return 0;
    try_n = z->table_size;
    if (try_n > 64u) try_n = 64u;
    if (try_n > cnt) try_n = cnt;

    for (k = 0u; k < try_n; ++k) {
        u32 idx;
        u32 stored;
        u32 src;
        u32 l;
        idx = (cnt - 1u - k) % z->table_size;
        stored = bucket[idx];
        if (stored < 4u || stored < z->base) continue;
        src = stored - 4u;
        if (src >= in_idx) continue;
        l = 0u;
        while (l < max_len && in[src + l] == in[in_idx + l]) ++l;
        if (l >= 2u && (l >= 3u || k <= 2u)) {
            if (l > best_len) {
                best_len = l;
                best_extra = k;
                if (best_len == max_len) break;
            }
        }
    }
    if (best_len < 2u) return 0;
    *out_len = best_len;
    *out_extra = best_extra;
    return 1;
}

static void write_token_bytes(RolzLegEnc *z, const u8 *in, u32 in_idx,
                              u32 pos, u32 length)
{
    u32 i;
    for (i = 0u; i < length; ++i) {
        u32 dest = pos + i;
        u32 p1, p2, c;
        z->buf[dest] = in[in_idx + i];
        p1 = (dest >= 1u) ? (u32)z->buf[dest - 1u] : 0u;
        p2 = (dest >= 2u) ? (u32)z->buf[dest - 2u] : 0u;
        c = p1 | (2u * (p2 & 0x40u));
        insert_hash_enc(z, c, dest);
    }
}

unsigned char *rolzleg_compress(const unsigned char *in, unsigned int inlen,
                                unsigned int model_size,
                                unsigned int *outlen)
{
    RolzLegEnc z;
    u32 table_size, shift_amount, buf_size, n292;
    u32 in_idx = 0u, i;
    int ok = 0;

    if (outlen) *outlen = 0;
    if (!in && inlen) return 0;
    if (model_size == 0u) model_size = 0x200000u;
    table_size = model_size >> 11;
    shift_amount = model_size >> 4;
    if (shift_amount > 200000u) shift_amount = 200000u;
    buf_size = (model_size >> 1) + shift_amount;
    if (table_size < 2u || buf_size < 2048u) return 0;
    if (table_size > 32768u) table_size = 32768u;

    memset(&z, 0, sizeof(z));
    z.e.low = 0u;
    z.e.range = 0xFFFFFFFFu;
    z.table_size = table_size;
    z.shift_amount = shift_amount;
    z.buf_size = buf_size;
    n292 = 0u;

    for (i = 0u; i < 36u; ++i) bit_init(&z.is_match[i]);
    for (i = 0u; i < 9u; ++i) {
        bit_init(&z.match_flag[i]);
        bit_init(&z.rep_flag[i]);
    }
    for (i = 0u; i < 3u; ++i) bit_init(&z.single[i]);
    build_len_tables(table_size, z.len_bits, z.len_base, &n292);

    z.buf = (u8 *)calloc((size_t)buf_size, 1u);
    z.hash = (u32 *)calloc((size_t)HASH_CONTEXTS * (size_t)table_size,
                           sizeof(u32));
    if (!z.buf || !z.hash) goto done;
    if (!sym_init(&z.m284, 3u) ||
        !sym_init(&z.m288, 1023u) ||
        !sym_init(&z.m292, n292) ||
        !sym_init(&z.m296, 3u) ||
        !tree_init(&z.lit_tree, LIT_CONTEXTS)) goto done;

    z.write_pos = 4u;
    z.base = 0u;
    z.state = 0u;
    z.repdist[0] = z.repdist[1] = z.repdist[2] = 1u;

    while (in_idx < inlen) {
        u32 pos, prev2, prev1, ctx_hash, ctx_index, lit_ctx;
        u32 match_len = 0u, match_extra = 0u;
        u32 rep_len = 0u, rep_idx = 0u, rep_dist = 0u;
        u32 ridx, max_len;
        int have_match, have_rep, short_rep;

        if (z.write_pos >= z.buf_size - 1024u) {
            u32 sh = z.shift_amount;
            if (sh >= z.buf_size) { z.e.err = 1; break; }
            memmove(z.buf, z.buf + sh, (size_t)(z.buf_size - sh));
            z.write_pos -= sh;
            z.base += sh;
        }
        pos = z.write_pos;
        prev2 = (pos >= 2u) ? (u32)z.buf[pos - 2u] : 0u;
        prev1 = (pos >= 1u) ? (u32)z.buf[pos - 1u] : 0u;
        ctx_hash = prev1 | (2u * (prev2 & 0x40u));
        ctx_index = 4u * z.state + (pos & 3u);
        if (ctx_index >= 36u) { z.e.err = 1; break; }

        match_extra = 0u;
        have_match = find_match(&z, in, inlen, in_idx, ctx_hash,
                                &match_len, &match_extra);
        if (have_match) {
            u32 slot = match_len - 2u;
            if (slot >= 1023u || (slot == 0u && match_extra > 2u))
                have_match = 0;
        }

        max_len = inlen - in_idx;
        if (max_len > 1024u) max_len = 1024u;
        for (ridx = 0u; ridx < 3u; ++ridx) {
            u32 d = z.repdist[ridx];
            u32 l;
            if (d == 0u || d > pos || d > in_idx) continue;
            l = 0u;
            while (l < max_len && in[in_idx - d + l] == in[in_idx + l]) ++l;
            if (l >= 2u && l > rep_len) {
                rep_len = l;
                rep_idx = ridx;
                rep_dist = d;
            }
        }
        have_rep = (rep_len >= 2u);
        short_rep = 0;
        if (!have_rep && !have_match) {
            u32 d = z.repdist[0];
            if (d != 0u && d <= pos && d <= in_idx &&
                in[in_idx] == in[in_idx - d]) short_rep = 1;
        }

        if (have_rep && (!have_match || rep_len >= match_len)) {
            u32 length = rep_len;
            u32 reuse = (length == z.replen[rep_idx]) ? 1u : 0u;

            bit_encode(&z.is_match[ctx_index], &z.e, 1);
            bit_encode(&z.match_flag[z.state], &z.e, 1);
            bit_encode(&z.rep_flag[z.state], &z.e, 0);
            sym_encode(&z.m284, &z.e, rep_idx);
            bit_encode(&z.single[0], &z.e, (int)reuse);
            if (!reuse)
                sym_encode(&z.m288, &z.e, length - 2u);
            if (rep_idx != 0u) {
                z.repdist[rep_idx] = z.repdist[0];
                z.repdist[0] = rep_dist;
                z.replen[rep_idx] = z.replen[0];
            }
            z.replen[0] = length;
            z.state = STATE_REP[z.state];
            write_token_bytes(&z, in, in_idx, pos, length);
            z.write_pos += length;
            in_idx += length;
        } else if (have_match) {
            u32 length = match_len;
            u32 extra = match_extra;
            u32 slot = length - 2u;
            u32 bucket_idx, stored, src, dist;

            bit_encode(&z.is_match[ctx_index], &z.e, 1);
            bit_encode(&z.match_flag[z.state], &z.e, 0);
            sym_encode(&z.m288, &z.e, slot);
            if (slot == 0u) {
                sym_encode(&z.m296, &z.e, extra);
            } else if (!encode_extra_292(&z, extra, n292)) {
                break;
            }
            bucket_idx = (z.hash_count[ctx_hash] - 1u - extra) %
                         z.table_size;
            stored = z.hash[(size_t)ctx_hash * z.table_size + bucket_idx];
            src = stored - 4u;
            dist = in_idx - src;
            z.repdist[2] = z.repdist[1];
            z.repdist[1] = z.repdist[0];
            z.repdist[0] = dist;
            z.replen[2] = z.replen[1];
            z.replen[1] = z.replen[0];
            z.replen[0] = length;
            z.state = STATE_MATCH[z.state];
            write_token_bytes(&z, in, in_idx, pos, length);
            z.write_pos += length;
            in_idx += length;
        } else if (short_rep) {
            bit_encode(&z.is_match[ctx_index], &z.e, 1);
            bit_encode(&z.match_flag[z.state], &z.e, 1);
            bit_encode(&z.rep_flag[z.state], &z.e, 1);
            z.state = STATE_SHORT[z.state];
            write_token_bytes(&z, in, in_idx, pos, 1u);
            z.write_pos++;
            in_idx++;
        } else {
            u32 lit = (u32)in[in_idx];
            bit_encode(&z.is_match[ctx_index], &z.e, 0);
            lit_ctx = ((8u * (prev2 & 0xE0u)) ^ prev1) & 0x7FFu;
            tree_encode(&z.lit_tree, &z.e, lit_ctx, lit);
            write_token_bytes(&z, in, in_idx, pos, 1u);
            z.state = STATE_LITERAL[z.state];
            z.write_pos++;
            in_idx++;
        }
    }

    if (!z.e.err) {
        for (i = 0u; i < 4u; ++i) {
            re_put(&z.e, (u8)(z.e.low >> 24));
            z.e.low <<= 8;
        }
        ok = !z.e.err;
    }

done:
    if (z.buf) free(z.buf);
    if (z.hash) free(z.hash);
    sym_free(&z.m284);
    sym_free(&z.m288);
    sym_free(&z.m292);
    sym_free(&z.m296);
    tree_free(&z.lit_tree);
    if (!ok) {
        if (z.e.out) free(z.e.out);
        return 0;
    }
    if (!z.e.out) {
        z.e.out = (u8 *)malloc(1);
        if (!z.e.out) return 0;
    }
    if (outlen) *outlen = z.e.len;
    return z.e.out;
}
