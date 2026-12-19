/*
 * rolzlegenc.c - literal-only legacy WinRK 1.14 ROLZ stream encoder
 *
 * This is the inverse of the literal token path in rolzlegdec.c: the same
 * arithmetic coder, adaptive binary models and binary literal tree are used.
 * It intentionally emits only literal tokens, which is sufficient for
 * compressing the small legacy metadata sections when creating archives.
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

unsigned char *rolzleg_compress_literals(const unsigned char *in,
                                         unsigned int inlen,
                                         unsigned int model_size,
                                         unsigned int *outlen)
{
    RangeEnc e;
    BitModel is_match[36];
    TreeModel lit_tree;
    u32 table_size, shift_amount, buf_size, write_pos;
    u8 *buf = 0;
    u32 i, state = 0;
    if (outlen) *outlen = 0;
    if (!in && inlen) return 0;
    if (model_size == 0u) model_size = 0x200000u;
    table_size = model_size >> 11;
    shift_amount = model_size >> 4;
    if (shift_amount > 200000u) shift_amount = 200000u;
    buf_size = (model_size >> 1) + shift_amount;
    if (table_size < 2u || buf_size < 2048u) return 0;
    memset(&e, 0, sizeof(e));
    e.low = 0;
    e.range = 0xFFFFFFFFu;
    for (i = 0u; i < 36u; ++i) bit_init(&is_match[i]);
    if (!tree_init(&lit_tree, LIT_CONTEXTS)) return 0;
    buf = (u8 *)calloc((size_t)buf_size, 1u);
    if (!buf) { tree_free(&lit_tree); return 0; }
    write_pos = 4u;
    for (i = 0u; i < inlen; ++i) {
        u32 pos = write_pos;
        u32 prev2, prev1, ctx_index, lit_ctx;
        if (pos >= buf_size - 1024u) {
            if (shift_amount >= buf_size) { e.err = 1; break; }
            memmove(buf, buf + shift_amount, (size_t)(buf_size - shift_amount));
            write_pos -= shift_amount;
            pos -= shift_amount;
        }
        prev2 = (pos >= 2u) ? (u32)buf[pos - 2u] : 0u;
        prev1 = (pos >= 1u) ? (u32)buf[pos - 1u] : 0u;
        ctx_index = 4u * state + (pos & 3u);
        if (ctx_index >= 36u) { e.err = 1; break; }
        bit_encode(&is_match[ctx_index], &e, 0);
        lit_ctx = ((8u * (prev2 & 0xE0u)) ^ prev1) & 0x7FFu;
        tree_encode(&lit_tree, &e, lit_ctx, (u32)in[i]);
        buf[pos] = in[i];
        write_pos++;
        state = STATE_LITERAL[state];
        if (e.err) break;
    }
    if (!e.err) {
        for (i = 0u; i < 4u; ++i) {
            re_put(&e, (u8)(e.low >> 24));
            e.low <<= 8;
        }
    }
    free(buf);
    tree_free(&lit_tree);
    if (e.err) {
        if (e.out) free(e.out);
        return 0;
    }
    if (!e.out) {
        e.out = (u8 *)malloc(1);
        if (!e.out) return 0;
    }
    if (outlen) *outlen = e.len;
    return e.out;
}
