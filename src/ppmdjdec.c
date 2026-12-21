#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include "textfmt.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef signed int i32;

static u16 r16(const u8 *p) { return (u16)(p[0] | ((u16)p[1] << 8)); }
static u32 r32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static void w16(u8 *p, u16 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }
static void w32(u8 *p, u32 v) {
    p[0] = (u8)v; p[1] = (u8)(v >> 8);
    p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

#include "ppmd_dict_blob.h"

static const signed char g_see[12] = {
    16, -10, 1, 51, 14, 89, 23, 35, 64, 26, -42, 43
};
static const u8 g_tab42FB24[24] = {
    25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2, 0, 0, 0, 0, 8, 0, 0, 0
};

typedef struct {
    u8 *ar;
    u32 ar_size;
    u8 M[0x1DE8]; /* model raw, M offsets */
    u32 p184, p188, p192, p196, p200; /* actual pointers stored as 1-based arena offsets */
    u32 root; /* M+7596 */
    u32 cur;  /* M+1032 */
    const u8 *src;
    u32 src_len;
    u32 src_pos;
    int eof;
    int (*raw_get)(void *ctx);
    void *raw_ctx;
} Ppm;

static u8 *AT(Ppm *s, u32 off) { return s->ar + off - 1; }

/* ---- bucket helpers ---- */
static u32 pop_bucket(Ppm *s, u32 bb)
{
    u32 cnt = r32(s->M + bb);
    u32 head = r32(s->M + bb + 4);
    u8 *blk;
    if (!head) return 0;
    blk = AT(s, head);
    w32(s->M + bb, cnt - 1);
    w32(s->M + bb + 4, r32(blk + 4));
    return head;
}

static void push_bucket(Ppm *s, u32 bb, u32 blk_off, u32 sz)
{
    u8 *blk = AT(s, blk_off);
    u32 oldhead = r32(s->M + bb + 4);
    w32(blk + 4, oldhead);
    w32(s->M + bb + 4, blk_off);
    w32(blk, 0xFFFFFFFFu);
    w32(blk + 8, sz);
    w32(s->M + bb, r32(s->M + bb) + 1);
}

static void swap_rec(Ppm *s, u32 a, u32 b)
{
    u8 *pa = AT(s, a), *pb = AT(s, b);
    u8 t[6];
    memcpy(t, pa, 6);
    memcpy(pa, pb, 6);
    memcpy(pb, t, 6);
}

static void copy_nodes(Ppm *s, u32 dst, u32 src, u32 count)
{
    if (count) memcpy(AT(s, dst), AT(s, src), (size_t)count * 12u);
}

/* 1EBEC */
static void split_block(Ppm *s, u32 blk, int a3b, int a4b)
{
    u8 *m = s->M;
    int v5 = m[a4b];
    int v6 = m[a3b] - v5;
    u32 v8 = blk + 12u * (u32)v5;
    int v7 = m[37 + v6];
    if (m[v7] != v6) {
        int v9 = m[v7 - 1];
        push_bucket(s, 204 + 8 * (u32)(v7 - 1), v8, (u32)v9);
        v8 += 12u * (u32)v9;
        v6 -= v9;
    }
    push_bucket(s, 204 + 8 * (u32)m[37 + v6], v8, (u32)v6);
}

/* 1ED5C */
static void reset_alloc(Ppm *s)
{
    u8 *m = s->M;
    u32 v3, v5;
    memset(m + 204, 0, 0x138);
    v3 = r32(m + 176);
    v5 = 1u + v3 - 84u * (v3 / 0x60u);
    s->p184 = 1;
    s->p196 = v3 + 1;
    s->p188 = v5;
    s->p192 = v5;
    w32(m + 172, 0);
    w32(m + 168, 0);
}

/* 1EDC0 */
static void model_gc(Ppm *s)
{
    u8 *m = s->M;
    u32 listHead = 0, listTail = 0;
    int k;
    if (s->p192 != s->p196)
        AT(s, s->p192)[0] = 0;
    for (k = 0; k < 38; ++k) {
        u32 base = 204 + 8 * (u32)k;
        while (r32(m + base + 4) != 0) {
            u32 blk = pop_bucket(s, base);
            u8 *p = AT(s, blk);
            u32 size = r32(p + 8);
            if (size) {
                for (;;) {
                    u32 nb = blk + 12 * size;
                    u8 *np = AT(s, nb);
                    if (r32(np) != 0xFFFFFFFFu) break;
                    size += r32(np + 8);
                    w32(p + 8, size);
                    w32(np + 8, 0);
                }
                if (!listHead) listHead = blk;
                else w32(AT(s, listTail) + 4, blk);
                w32(p + 4, 0);
                listTail = blk;
            }
        }
    }
    while (listHead) {
        u32 blk = listHead;
        u32 size;
        int cls;
        listHead = r32(AT(s, blk) + 4);
        size = r32(AT(s, blk) + 8);
        if (!size) continue;
        if (size > 0x80) {
            u32 chunks = ((size - 129) >> 7) + 1;
            do {
                push_bucket(s, 500, blk, 0x80);
                size -= 128;
                blk += 1536;
            } while (--chunks);
        }
        cls = m[37 + size];
        if (m[cls] != (int)size) {
            int prev = cls - 1;
            int prevCap = m[prev];
            int tail = (int)size - prevCap;
            push_bucket(s, 196 + 8 * (u32)tail, blk + 12u * (u32)prevCap, (u32)tail);
            cls = prev;
        }
        push_bucket(s, 204 + 8 * (u32)cls, blk, (u32)m[cls]);
    }
    {
        u32 g = r32(m + 172);
        w32(m + 168, 1u << (g + 13));
        w32(m + 172, g + 1);
    }
}

/* 1F0B4 */
static u32 alloc_scan(Ppm *s, int a2)
{
    u8 *m = s->M;
    int v2 = a2;
    int v4 = a2;
    for (;;) {
        ++v4;
        if (v4 == 38) {
            u32 v5 = r32(m + 168);
            w32(m + 168, v5 - 1);
            if (v5) {
                u32 v8 = s->p188;
                u32 v9 = 12u * (u32)m[a2];
                if (v8 - s->p184 <= v9) return 0;
                s->p188 = v8 - v9;
                return s->p188;
            }
            model_gc(s);
            v4 = v2;
            if (r32(m + 208 + 8 * v2) != 0)
                return pop_bucket(s, 204 + 8 * v2);
        }
        if (r32(m + 208 + 8 * v4) != 0) {
            u32 blk = pop_bucket(s, 204 + 8 * v4);
            split_block(s, blk, v4, a2);
            return blk;
        }
    }
}

/* 1F1CC */
static u32 alloc_large(Ppm *s, u32 units)
{
    u8 *m = s->M;
    int cls = m[37 + units];
    u32 bb = 204 + 8 * (u32)cls;
    if (r32(m + bb + 4) != 0)
        return pop_bucket(s, bb);
    {
        u32 result = s->p192;
        u32 v6 = s->p196;
        u32 v7 = result + 12u * (u32)m[cls];
        s->p192 = v7;
        if (v7 > v6) {
            s->p192 = v7 - 12u * (u32)m[cls];
            result = alloc_scan(s, cls);
        }
        return result;
    }
}

/* 1F258 */
static u32 alloc_unit(Ppm *s)
{
    u32 v1 = s->p196;
    if (v1 == s->p192) {
        if (r32(s->M + 208) != 0)
            return pop_bucket(s, 204);
        return alloc_scan(s, 0);
    }
    s->p196 = v1 - 12;
    return v1 - 12;
}

/* 1F2F8 */
static u32 extend_context(Ppm *s, u32 oldblk, u32 a3)
{
    u8 *m = s->M;
    u32 v6 = m[37 + a3];
    if (v6 != m[38 + a3]) {
        u32 v7 = alloc_large(s, a3 + 1);
        u32 v8 = v7;
        if (v7) {
            copy_nodes(s, v7, oldblk, a3);
            push_bucket(s, 204 + 8 * v6, oldblk, a3);
        }
        oldblk = v8;
    }
    return oldblk;
}

/* 1F364 */
static u32 move_block(Ppm *s, u32 blk, u32 a3, u32 a4)
{
    u8 *m = s->M;
    u32 v7 = m[37 + a3];
    u32 v8 = m[37 + a4];
    if (v7 != v8) {
        u32 bb = 204 + 8 * v8;
        if (r32(m + bb + 4) != 0) {
            u32 v10 = pop_bucket(s, bb);
            copy_nodes(s, v10, blk, a4);
            push_bucket(s, 204 + 8 * v7, blk, m[v7]);
            return v10;
        }
        split_block(s, blk, (int)v7, (int)v8);
    }
    return blk;
}

/* 1F420 */
static void free_units(Ppm *s, u32 blk, u32 units)
{
    u8 *m = s->M;
    u32 cls = m[37 + units];
    push_bucket(s, 204 + 8 * cls, blk, m[cls]);
}

/* forward declarations */
static u32 ctx_create(Ppm *s, u32 a2, u32 a3, u32 a4);
static u32 ctx_link_update(Ppm *s, u32 a2, u32 a3);

/* 1EA40 */
static int model_init(Ppm *s, u32 mem_bytes, int order)
{
    u8 *m = s->M;
    u32 v6;
    int v7, v8, v9, v10, v11, i;
    int v12;
    u32 v16;
    int v17, v18, v19;

    memset(s->M, 0, sizeof(s->M));
    if (order > 16) order = 16;
    w32(m + 7616, mem_bytes);
    w32(m + 7620, (u32)order);
    m[4516] = 0;
    w32(m + 176, 0);
    v7 = 1; v8 = 4;
    do { m[v7 - 1] = (u8)v7; ++v7; --v8; } while (v8);
    v6 = 4;
    v9 = v7 + 1;
    do { m[v6++] = (u8)v9; v9 += 2; } while (v6 < 8);
    v10 = v9 + 1;
    while (v6 < 0xC) { m[v6++] = (u8)v10; v10 += 3; }
    v11 = v10 + 1;
    while (v6 < 0x26) { m[v6++] = (u8)v11; v11 += 4; }
    v12 = 0;
    for (i = 0; i < 128; ++i) {
        if (m[v12] < (u8)(i + 1)) ++v12;
        m[38 + i] = (u8)v12;
    }
    m[518] = 2; m[517] = 2; m[516] = 0;
    memset(m + 519, 4, 0x1A);
    memset(m + 545, 6, 0xE3);
    for (i = 0; i < 5; ++i) m[772 + i] = (u8)i;
    v16 = 5; v17 = 5; v18 = 1; v19 = 1;
    do {
        if (!--v19) ++v18;
        m[772 + v16] = (u8)v17;
        ++v16;
        if (!v19) { v19 = v18; ++v17; }
    } while (v16 < 0x104);
    m[7589] = 0x8F; m[7590] = 0xAF; m[7591] = 0xAC; m[7592] = 0x84;
    {
        u32 a = (mem_bytes >> 20) << 20;
        if (!a) a = mem_bytes;
        if (s->ar) free(s->ar);
        s->ar = (u8 *)calloc(1, a ? a : 1);
        if (!s->ar) return 0;
        s->ar_size = a;
        s->p184 = s->p188 = s->p192 = s->p196 = s->p200 = 0;
        s->root = 0;
        s->cur = 0;
        w32(m + 176, a);
    }
    return 1;
}

/* 20330 */
static void model_start(Ppm *s)
{
    u8 *m = s->M;
    int order = (int)r32(m + 7620);
    memset(m + 1056, 0, 0x100);
    m[1315] = 1;
    m[1314] = 1;
    w32(m + 1044, (u32)order);
    if (order >= 2) {
        int v7, v8;
        u32 v9, v11, v15;
        int v14, i, r;
        int run[25];
        u8 *p;
        reset_alloc(s);
        v7 = order; if (v7 >= 13) v7 = 13;
        v8 = -1 - v7;
        w32(m + 1052, (u32)v8);
        w32(m + 1048, (u32)v8);
        v9 = alloc_unit(s);
        s->root = v9;
        p = AT(s, v9);
        p[8] = p[9] = p[10] = p[11] = 0;
        p[0] = 0xFF;
        p[2] = 1; p[3] = 1;
        v11 = alloc_large(s, 128);
        w32(p + 4, v11);
        v15 = v11;
        m[1313] = 0;
        for (v14 = 0; v14 < 256; ++v14) {
            u8 *pr = AT(s, v15);
            pr[0] = (u8)v14;
            pr[1] = 1;
            pr[2] = pr[3] = pr[4] = pr[5] = 0;
            v15 += 6;
        }
        {
            int v10 = m[772];
            int v11 = 0, v12 = 0;
            do {
                while (v10 == v11)
                    v10 = m[773 + v12++];
                run[v11++] = v12 + 1;
            } while (v11 < 25);
        }
        for (r = 0; r < 64; ++r) {
            int sum = 0, bit;
            for (bit = 0; bit < 6; ++bit)
                sum += g_see[2 * bit + ((r >> bit) & 1)];
            if (sum < 32) sum = 32;
            else if (sum > 224) sum = 224;
            for (i = 0; i < 25; ++i) {
                int v27 = (sum << 7) / run[i];
                w16(m + 1316 + i * 128 + r * 2, (u16)(0x4000 - v27));
            }
        }
        {
            u32 off = 4517;
            int v29 = 40;
            while (v29 < 1512) {
                int j;
                for (j = 0; j < 32; ++j) {
                    m[off] = (u8)v29;
                    m[off + 1] = (u8)(v29 >> 8);
                    m[off + 2] = 3;
                    m[off + 3] = 7;
                    off += 4;
                }
                v29 += 64;
            }
        }
    } else {
        u32 v5 = s->root;
        if (r32(AT(s, v5) + 8) != 0) {
            do {
                w32(m + 1044, r32(m + 1044) - 1);
                v5 = r32(AT(s, v5) + 8);
            } while (r32(AT(s, v5) + 8) != 0);
        }
    }
}

/* 20628 allocation-failure path (M[4516] is always zero here) */
static void model_restart(Ppm *s)
{
    model_start(s);
    s->M[1315] = 0xFF;
    s->M[1314] = 0;
}

/* 2024C: returns M offset of 4-byte prob slot */
static u32 prob_slot(Ppm *s, u32 ctx)
{
    u8 *m = s->M;
    u8 *p = AT(s, ctx);
    u32 v3 = p[0];
    u32 off;
    if (v3 == 0xFF) {
        w32(m + 7632, 1);
        return 7589;
    }
    {
        u32 link = r32(p + 8);
        u32 v4 = AT(s, link)[0] + m[1312];
        u32 v9 = (v4 > 2u * v3) ? 1u : 0u;
        u32 v8 = m[775 + v3];
        u32 aa = p[1];
        u32 bb = (r16(p + 2) > 10 * (v3 + 1)) ? 1u : 0u;
        u32 shift, val, v13, v14, v15;
        u32 idx = aa + bb + 2u * (v9 + 16u * v8);
        off = 4005u + 4u * idx;
        shift = m[off + 2];
        val = (u32)m[off] | ((u32)m[off + 1] << 8);
        v13 = val >> shift;
        v14 = val - v13;
        m[off + 1] = (u8)(v14 >> 8);
        m[off] = (u8)v14;
        v15 = (v13 == 0) ? 1u : 0u;
        w32(m + 7632, v15 + v13);
    }
    return off;
}

/* 208D0 */
static u32 ctx_link_update(Ppm *s, u32 a2, u32 a3)
{
    u8 *m = s->M;
    u32 v7 = a3;
    u32 v3 = a3;
    u32 v4 = a2;
    u32 v6 = s->cur;
    u32 v8 = s->p184;
    u8 *p6 = AT(s, v6);
    u32 v9, v10, v11;

    w32(p6 + 2, v8);
    v9 = s->cur;
    p6 = AT(s, v9);
    v10 = p6[0];
    v11 = r32(p6 + 2);
    w32(m + 1044, r32(m + 1044) + 1);
    if (a2 == 0) goto label3;
    v3 = r32(AT(s, a3) + 8);
    while (r32(AT(s, v4) + 2) == 0) {
        w32(AT(s, v4) + 2, v11);
        w32(m + 1044, r32(m + 1044) + 1);
label3:
        {
            u32 v12 = r32(AT(s, v3) + 8);
            if (!v12) return v3;
            v3 = v12;
            {
                u8 *pv3 = AT(s, v3);
                if (pv3[0]) {
                    u32 v14 = r32(pv3 + 4);
                    u32 v15 = AT(s, v14)[0];
                    u32 v16;
                    v4 = v14;
                    if (v15 != v10) {
                        do {
                            v16 = AT(s, v4)[6];
                            v4 += 6;
                        } while (v16 != v10);
                    }
                    {
                        u8 *rec = AT(s, v4);
                        u32 v17 = rec[1];
                        u32 v18 = (v17 < 0x79) ? 2u : 0u;
                        u32 v19;
                        rec[1] = (u8)(v17 + v18);
                        v19 = (u32)r16(pv3 + 2) + v18;
                        pv3[2] = (u8)v19;
                        pv3[3] = (u8)(v19 >> 8);
                    }
                } else {
                    v4 = v3 + 2;
                    pv3[3] = (u8)(pv3[3] + (pv3[3] < 0xB ? 1 : 0));
                }
            }
        }
    }
    if (r32(AT(s, v4) + 2) <= v11) {
        u32 v20 = s->cur;
        u32 v21;
        s->cur = v4;
        v21 = ctx_create(s, 0, 0, v3);
        w32(AT(s, v4) + 2, v21);
        s->cur = v20; /* note: ARM restores *(v5+1032) where v5=arg a1 (M) */
        s->cur = v20;
    }
    if (r32(m + 1044) == 1 && v7 == s->root) {
        u32 v22 = s->cur;
        u32 v23 = r32(AT(s, v4) + 2);
        w32(AT(s, v22) + 2, v23);
        s->p184 -= 1;
    }
    return r32(AT(s, v4) + 2);
}

/* 20B7C: ctx_create */
static u32 ctx_create(Ppm *s, u32 a2, u32 a3, u32 a4)
{
    u32 stk[64];
    int cnt = 0;
    u32 v4 = a4;
    u32 v5 = a3;
    u32 v8 = s->cur;
    u8 *pc = AT(s, v8);
    u32 v10 = pc[5];
    u32 v11 = (u32)pc[2] | ((u32)pc[3] << 8) | ((u32)pc[4] << 16);
    u32 v12 = pc[0];
    u32 v13 = v11 | (v10 << 24);
    if (a2 == 0) {
        if (r32(AT(s, a4) + 8) == 0) {
            cnt = 1;
            stk[0] = v8;
            goto LABEL35;
        }
        cnt = 1;
        stk[0] = v8;
    }
    if (a3 != 0) {
        v4 = r32(AT(s, a4) + 8);
        while (r32(AT(s, v5) + 2) == v13) {
            int v6 = (r32(AT(s, v4) + 8) == 0);
            stk[cnt++] = v5;
            if (v6) goto LABEL16;
            {
                u32 v15, v16, v17, v18, v19, v20, v21, v22;
                v15 = r32(AT(s, v4) + 8);
                v4 = v15;
                v16 = AT(s, v4)[0];
                if (v16) {
                    v17 = r32(AT(s, v4) + 4);
                    v18 = AT(s, v17)[0];
                    v5 = v17;
                    if (v18 != v12) {
                        do { v19 = AT(s, v5)[6]; v5 += 6; } while (v19 != v12);
                    }
                    v20 = AT(s, v5)[1];
                    v21 = (v20 < 0x7C) ? 1u : 0u;
                    AT(s, v5)[1] = (u8)(v20 + v21);
                    v22 = (u32)r16(AT(s, v4) + 2) + v21;
                    AT(s, v4)[2] = (u8)v22;
                    AT(s, v4)[3] = (u8)(v22 >> 8);
                } else {
                    v5 = v4 + 2;
                    AT(s, v4)[3] = (u8)(AT(s, v4)[3] + ((AT(s, v4)[3] < 0xB && AT(s, r32(AT(s, v4) + 8))[0] == 0) ? 1 : 0));
                }
            }
        }
        v4 = r32(AT(s, v5) + 2);
    } else {
        /* LABEL6 */
        {
            u32 v15 = r32(AT(s, v4) + 8);
            u32 v16, v17, v18, v19, v20, v21, v22;
            v4 = v15;
            v16 = AT(s, v4)[0];
            if (v16) {
                v17 = r32(AT(s, v4) + 4);
                v18 = AT(s, v17)[0];
                v5 = v17;
                if (v18 != v12) {
                    do { v19 = AT(s, v5)[6]; v5 += 6; } while (v19 != v12);
                }
                v20 = AT(s, v5)[1];
                v21 = (v20 < 0x7C) ? 1u : 0u;
                AT(s, v5)[1] = (u8)(v20 + v21);
                v22 = (u32)r16(AT(s, v4) + 2) + v21;
                AT(s, v4)[2] = (u8)v22;
                AT(s, v4)[3] = (u8)(v22 >> 8);
            } else {
                v5 = v4 + 2;
                AT(s, v4)[3] = (u8)(AT(s, v4)[3] + ((AT(s, v4)[3] < 0xB && AT(s, r32(AT(s, v4) + 8))[0] == 0) ? 1 : 0));
            }
        }
    }
LABEL16:
    if (cnt > 0) {
        u32 v39, v26;
LABEL35:
        v26 = AT(s, v13)[0];
        v39 = 0;
        v39 |= ((16u * (v12 >= 0x40) | 8u * (v26 >= 0x40))) << 8;
        v39 |= v26 << 16;
        if (AT(s, v4)[0]) {
            u32 v27 = r32(AT(s, v4) + 4);
            u32 v28 = v27;
            u32 v29 = AT(s, v28)[0];
            u32 v30, v31, v32, v33, v34;
            if (v29 != v26) {
                do { v30 = AT(s, v28)[6]; v28 += 6; } while (v30 != v26);
            }
            v31 = (u32)AT(s, v28)[1] - 1u;
            v32 = (u32)r16(AT(s, v4) + 2) - (u32)AT(s, v4)[0] - v31;
            if ((i32)v32 < (i32)(2u * v31)) {
                v33 = (v31 + 2u * v32) / v32;
            } else {
                v33 = (v32 < 12u * v31) ? 1u : 0u;
            }
            v34 = v33 + 1u;
            if (v33 + 1u >= 7u) v34 = 7u;
            v39 |= v34 << 24;
        } else {
            v39 |= (u32)AT(s, v4)[3] << 24;
        }
        while (1) {
            u32 v35 = alloc_unit(s);
            if (!v35) return 0;
            w32(AT(s, v35), v39);
            w32(AT(s, v35) + 4, v13 + 1u);
            {
                u32 v36 = stk[--cnt];
                w32(AT(s, v35) + 8, v4);
                v4 = v35;
                w32(AT(s, v36) + 2, v35);
                if (cnt == 0) return v35;
            }
        }
    } else {
        return v4;
    }
}

/* 20F2C */
static u32 update_symbol(Ppm *s, u32 ctx);

static void rescale_ctx(Ppm *s, u32 ctx);

static u32 update_symbol(Ppm *s, u32 ctx)
{
    u8 *m = s->M;
    u32 v2 = ctx;
    u32 v4 = s->cur;
    u8 *pcur = AT(s, v4);
    u32 v5 = pcur[1];
    u32 v6 = pcur[0];
    u32 v52 = v5;
    u32 v7 = r32(pcur + 2);
    u32 result = 0;
    u32 v9 = r32(AT(s, ctx) + 8);
    if (v9) {
        u32 v11 = v9;
        if (AT(s, v11)[0]) {
            u32 v12 = r32(AT(s, v11) + 4);
            u32 v13 = AT(s, v12)[0];
            result = v12;
            if (v13 != v6) {
                u32 v14;
                do {
                    v14 = AT(s, result + 6)[0];
                    result += 6;
                } while (v14 != v6);
                if (AT(s, result)[1] >= AT(s, result - 6)[1]) {
                    u32 v15 = result - 6;
                    swap_rec(s, result, result - 6);
                    result = v15;
                    v5 = v52;
                }
            }
            {
                u32 v16 = AT(s, result)[1];
                if (v16 < 0x7C) {
                    u32 v17 = (v5 < 0x20) ? 1u : 0u;
                    u32 v18;
                    AT(s, result)[1] = (u8)(v16 + v17 + 1);
                    v18 = (u32)r16(AT(s, v11) + 2) + v17 + 1u;
                    AT(s, v11)[2] = (u8)v18;
                    AT(s, v11)[3] = (u8)(v18 >> 8);
                }
            }
        } else {
            result = v11 + 2;
            AT(s, v11)[3] = (u8)(AT(s, v11)[3] + (AT(s, v11)[3] < 0xB ? 1 : 0));
        }
    }
    {
        u32 v19 = s->root;
        if (r32(m + 1044) == 0 && v7) {
            u32 v20 = ctx_create(s, 1, result, ctx);
            u32 v21 = s->cur;
            w32(AT(s, v21) + 2, v20);
            {
                u32 v22 = s->cur;
                u32 v23 = r32(AT(s, v22) + 2);
                if (v23) {
                    s->root = v23;
                    return (u32)AT(s, v22)[2];
                }
            }
            /* Deterministic model restart fallback on allocation failure. */
            do { model_restart(s); s->cur = 0; return 0u; } while (0);
        }
        AT(s, s->p184)[0] = (u8)v6;
        {
            u32 v27 = s->p184 + 1;
            u32 v28 = v27; /* offset; original = ptr - base +1 */
            s->p184 = v27;
            if (v27 >= s->p188) do { model_restart(s); s->cur = 0; return 0u; } while (0);
            if (v7) {
                if (v7 >= s->p188) goto LABEL21;
                result = ctx_create(s, 0, result, ctx);
            } else {
                result = ctx_link_update(s, result, ctx);
            }
            v7 = result;
LABEL21:
            if (v7) {
                u32 v29 = r32(m + 1044) - 1;
                w32(m + 1044, v29);
                if (!v29) {
                    v28 = v7;
                    if (s->root != v2) s->p184 -= 1;
                }
                {
                    u32 v30 = AT(s, v2)[0];
                    u32 v53 = (u32)r16(AT(s, v2) + 2) - v52;
                    if (v19 != v2) {
                        do {
                            u32 v32 = AT(s, v19)[0];
                            u32 v35;
                            if (v32) {
                                if (v32 & 1) {
                                    u32 v33 = extend_context(s, r32(AT(s, v19) + 4), (v32 + 1) >> 1);
                                    if (!v33) do { model_restart(s); s->cur = 0; return 0u; } while (0);
                                    w32(AT(s, v19) + 4, v33);
                                }
                                v35 = (u32)r16(AT(s, v19) + 2) + ((u32)m[776 + v30] >> 3);
                            } else {
                                u32 v36 = alloc_large(s, 1);
                                u32 v37, v38, v39;
                                if (!v36) do { model_restart(s); s->cur = 0; return 0u; } while (0);
                                v37 = r32(AT(s, v19) + 4);
                                w16(AT(s, v36), r16(AT(s, v19) + 2));
                                w32(AT(s, v36) + 2, v37);
                                w32(AT(s, v19) + 4, v36);
                                v38 = AT(s, v36)[1];
                                v39 = (v38 > 0x29) ? 109u : (2u * v38 - 1u);
                                AT(s, v36)[1] = (u8)v39;
                                v35 = (u32)g_tab42FB24[m[772 + (r32(m + 1036) >> 8)]] + (u32)(u8)v39 + (v30 > 1 ? 1u : 0u);
                            }
                            {
                                u32 v40 = v35 >> 8;
                                u32 v41, v42, v43, v44, v45, v46;
                                AT(s, v19)[2] = (u8)v35;
                                v41 = AT(s, v19)[2];
                                AT(s, v19)[3] = (u8)v40;
                                v42 = v41 | (v40 << 8);
                                v43 = v42 + 4u;
                                v44 = (u32)((i32)v42 + (i32)v53);
                                v45 = 2u * (v42 + 4u) * v52;
                                if (v45 > 6u * (u32)((i32)v42 + (i32)v53)) {
                                    v32 = (v45 > 8u * v44) ? 1u : 0u;
                                    v46 = (u32)(v45 > 13u * v44) + (u32)(v45 > 10u * v44) + v32 + 4u;
                                    {
                                        u16 vv = (u16)(v42 + v46);
                                        AT(s, v19)[2] = (u8)vv;
                                        AT(s, v19)[3] = (u8)(vv >> 8);
                                    }
                                } else {
                                    v32 = (v45 > v44) ? 1u : 0u;
                                    v46 = (u32)(v45 > 3u * v44) + v32 + 1u;
                                    AT(s, v19)[2] = (u8)v43;
                                    AT(s, v19)[3] = (u8)(v43 >> 8);
                                }
                                {
                                    u32 v47 = (u8)(AT(s, v19)[0] + 1);
                                    u32 v48 = r32(AT(s, v19) + 4) + 6u * v47;
                                    AT(s, v19)[0] = (u8)v47;
                                    AT(s, v48)[0] = (u8)v6;
                                    AT(s, v48)[1] = (u8)v46;
                                    w32(AT(s, v48) + 2, v28);
                                    AT(s, v19)[1] |= (u8)(8u * (v6 >= 0x40));
                                    v19 = r32(AT(s, v19) + 8);
                                }
                            }
                        } while (v19 != v2);
                    }
                    s->root = v7;
                    return result;
                }
            }
            do { model_restart(s); s->cur = 0; return 0u; } while (0);
        }
    }
}

/* 1FDE8 / x86 410C92 rescale context frequencies */
static void rescale_ctx(Ppm *s, u32 ctx)
{
    u8 *m = s->M;
    u32 v30 = (r32(m + 1044) != 0) ? 1u : 0u;
    u32 v32, v33, v34, v7, v9, v10, v11, v29, v14, v16, v19, v21;
    u32 listrec, i;
    u8 *pctx = AT(s, ctx);

    listrec = r32(pctx + 4);
    pctx[1] &= 0x14u;
    v33 = pctx[0];
    i = s->cur;
    while (i != listrec) {
        swap_rec(s, i, i - 6);
        i -= 6;
    }
    v7 = AT(s, i)[1];
    v32 = (u32)r16(pctx + 2);
    v34 = v32 - v7;
    v9 = (v7 + v30) >> 1;
    AT(s, i)[1] = (u8)v9;
    v29 = v7;
    w16(pctx + 2, (u16)v9);
    do {
        v10 = AT(s, i + 6)[1];
        v34 -= v10;
        i += 6;
        v11 = (v10 + v30) >> 1;
        AT(s, i)[1] = (u8)v11;
        w16(pctx + 2, (u16)((u32)r16(pctx + 2) + v11));
        if (AT(s, i)[1])
            pctx[1] |= (u8)(8u * (AT(s, i)[0] >= 0x40u));
        if (AT(s, i)[1] > AT(s, i - 6)[1]) {
            u16 savedWord = r16(AT(s, i));
            u32 savedLink = r32(AT(s, i) + 2);
            u32 selFreq = (u32)AT(s, i)[1];
            u32 slot = i;
            do {
                u32 prev = slot - 6;
                w16(AT(s, slot), r16(AT(s, prev)));
                w32(AT(s, slot) + 2, r32(AT(s, prev) + 2));
                slot = prev;
            } while (selFreq > AT(s, slot - 6)[1]);
            w16(AT(s, slot), savedWord);
            w32(AT(s, slot) + 2, savedLink);
        }
        --v33;
    } while (v33);
    if (AT(s, i)[1] == 0) {
        do {
            ++v33;
            i -= 6;
        } while (AT(s, i)[1] == 0);
    }
    v34 += v33;
    v14 = ((u32)pctx[0] + 2u) >> 1;
    v16 = (u32)pctx[0] - v33;
    {
        int all_zero = ((u32)pctx[0] == v33);
        pctx[0] = (u8)v16;
        if (all_zero) {
            u32 rec0 = listrec;
            u8 *pr = AT(s, rec0);
            u8 sym = pr[0];
            u32 oldfreq = pr[1];
            u32 link = r32(pr + 2);
            u32 den = v34;
            if (den == 0) den = 1;
            v19 = (den + 2u * oldfreq - 1u) / den;
            pctx[1] &= 0x18u;
            if (v19 > 0x29u) v19 = 41u;
            free_units(s, rec0, v14);
            pctx[2] = sym;
            pctx[3] = (u8)v19;
            w32(pctx + 4, link);
            s->cur = ctx + 2;
            return;
        }
    }
    w32(pctx + 4, move_block(s, listrec, v14, (v16 + 2u) >> 1));
    w16(pctx + 2, (u16)((u32)r16(pctx + 2) + ((v34 + 1u) >> 1)));
    if (r32(m + 1044) != 0 || (pctx[1] & 4u) == 0) {
        u32 rec0off = r32(pctx + 4);
        u32 freq0cur = (u32)AT(s, rec0off)[1];
        u32 totalcur = (u32)r16(pctx + 2);
        u32 den = v32 - v34 - v29;
        u32 v22 = 2;
        if (den != 0) {
            u32 num = v29 * totalcur
                    - (v32 - v34) * freq0cur
                    + v32 - v34 - v29 - 1u;
            v22 = num / den;
        }
        v21 = 2;
        if (v22 >= 2u) {
            v21 = 44u;
            if (v22 <= 0x2Cu) v21 = v22;
        }
    } else {
        v21 = 2;
    }
    {
        u32 rec0off = r32(pctx + 4);
        s->cur = rec0off;
        AT(s, rec0off)[1] = (u8)(AT(s, rec0off)[1] + v21);
        w16(pctx + 2, (u16)((u32)r16(pctx + 2) + v21));
        pctx[1] |= 4u;
    }
}

/* forward decode */
static u32 ctx_decode_list(Ppm *s, u32 ctx);
static void ctx_decode_single(Ppm *s, u32 ctx);
static u32 ctx_decode_special(Ppm *s, u32 ctx);

/* 219D4 */
static void ctx_decode_single(Ppm *s, u32 ctx)
{
    u8 *m = s->M;
    u32 v3 = ctx + 2;
    u32 link = r32(AT(s, ctx) + 8);
    u32 idx, slot, v6, v7, v9, v10, v11;
    u8 *pctx = AT(s, ctx);
    idx = (u32)m[516 + AT(s, link)[0]]
        + ((u32)m[771 + pctx[3]] << 6)
        + ((r32(m + 1048) >> 26) & 0x20u)
        + (u32)m[1313]
        + (u32)pctx[1];
    slot = 1316u + 2u * idx;
    v6 = r16(m + slot);
    v7 = r32(m + 7608) >> 14;
    w32(m + 7608, v7);
    w32(m + 1036, v6);
    v9 = (u32)((i32)v6 - (i32)((v6 + 16) >> 7));
    w16(m + slot, (u16)v9);
    v10 = r32(m + 7604);
    v11 = v6 * v7;
    if (r32(m + 7612) - v10 >= v6 * v7) {
        u32 v13 = (0x4000u - r32(m + 1036)) * r32(m + 7608);
        w32(m + 7604, v10 + v11);
        w32(m + 7608, v13);
        m[1056 + AT(s, v3)[0]] = m[1314];
        m[1313] = 0;
        m[1312] = 0;
        s->cur = 0;
    } else {
        w16(m + slot, (u16)(v9 + 128));
        w32(m + 7608, v11);
        s->cur = v3;
        AT(s, v3)[1] = (u8)(AT(s, v3)[1] + (AT(s, v3)[1] < 0xC4 ? 1 : 0));
        w32(m + 1048, r32(m + 1048) + 1);
        m[1313] = 1;
    }
}

/* x86 411984: select record in context list */
static void select_record(Ppm *s, u32 ctx, u32 rec)
{
    AT(s, rec)[1] = (u8)(AT(s, rec)[1] + 4);
    {
        u32 v = (u32)r16(AT(s, ctx) + 2) + 4;
        AT(s, ctx)[2] = (u8)v;
        AT(s, ctx)[3] = (u8)(v >> 8);
    }
    s->cur = rec;
    if (AT(s, rec)[1] > AT(s, rec - 6)[1]) {
        u32 prev = rec - 6;
        swap_rec(s, rec, prev);
        s->cur = prev;
        if (AT(s, prev)[1] > 0x7C)
            rescale_ctx(s, ctx);
    }
}

/* 21B18 / x86 411E4F */
static u32 ctx_decode_list(Ppm *s, u32 ctx)
{
    u8 *m = s->M;
    u32 rec0 = r32(AT(s, ctx) + 4);
    u32 total = (u32)r16(AT(s, ctx) + 2);
    u32 range = r32(m + 7608);
    u32 unit;
    u32 target;
    u32 freq0 = AT(s, rec0)[1];
    u32 rp;
    w32(m + 7632, total);
    unit = range / total;
    w32(m + 7608, unit);
    target = (r32(m + 7612) - r32(m + 7604)) / unit;
    if (target >= freq0) {
        u32 count = AT(s, ctx)[0];
        u32 cum = freq0;
        rp = rec0;
        m[1313] = 0;
        do {
            cum += AT(s, rp + 6)[1];
            rp += 6;
            if (cum > target) {
                w32(m + 7628, cum);
                w32(m + 7624, cum - AT(s, rp)[1]);
                select_record(s, ctx, rp);
                return target;
            }
            --count;
        } while (count);
        w32(m + 7624, cum);
        m[1056 + AT(s, rp)[0]] = m[1314];
        {
            u32 n = AT(s, ctx)[0];
            s->cur = 0;
            m[1312] = (u8)n;
            do {
                rp -= 6;
                --n;
                m[1056 + AT(s, rp)[0]] = m[1314];
            } while (n);
        }
        w32(m + 7628, r32(m + 7632));
    } else {
        w32(m + 7628, freq0);
        m[1313] = (total <= 2u * freq0) ? 1 : 0;
        s->cur = rec0;
        AT(s, rec0)[1] = (u8)(freq0 + 4);
        {
            u32 v = (u32)r16(AT(s, ctx) + 2) + 4;
            AT(s, ctx)[2] = (u8)v;
            AT(s, ctx)[3] = (u8)(v >> 8);
        }
        w32(m + 1048, r32(m + 1048) + (u32)m[1313]);
        if (freq0 + 4 > 0x7C)
            rescale_ctx(s, ctx);
        w32(m + 7624, 0);
    }
    return target;
}

/* 21D1C */
static u32 ctx_decode_special(Ppm *s, u32 ctx)
{
    u8 *m = s->M;
    u32 v2 = ctx;
    u32 v4 = prob_slot(s, ctx);
    u32 v5 = m[1312];
    u32 v6 = m[1314];
    u32 v7 = v4; /* M offset prob slot */
    u32 listoff = r32(AT(s, v2) + 4);
    u32 rec = listoff - 6;
    u32 v9 = 0;
    int v10 = (int)((i32)AT(s, v2)[0] - (i32)v5);
    u32 arr[256];
    int acnt = 0;
    u32 v14, v15, v16, result;
    do {
        u32 v12;
        do {
            v12 = AT(s, rec + 6)[0];
            rec += 6;
        } while (m[1056 + v12] == v6);
        arr[acnt++] = rec;
        v9 += AT(s, rec)[1];
        --v10;
    } while (v10);
    v14 = r32(m + 7608);
    v15 = r32(m + 7632) + v9;
    w32(m + 7632, v15);
    v16 = v14 / v15;
    w32(m + 7608, v16);
    result = (r32(m + 7612) - r32(m + 7604)) / v16;
    {
        u32 v20 = arr[0];
        int idx = 0;
        if (result >= v9) {
            u32 v32 = 0;
            u32 v33 = AT(s, v2)[0];
            u32 v34 = v33 - v5;
            int j;
            w32(m + 7624, v9);
            w32(m + 7628, v15);
            m[1312] = (u8)v33;
            for (j = 0; j < (int)v34; ++j) {
                u32 v35 = arr[j];
                m[1056 + AT(s, v35)[0]] = m[1314];
            }
            (void)v32;
            {
                u32 rlow = (u32)m[v7];
                u32 v36 = (rlow | ((u32)m[v7 + 1] << 8)) + r32(m + 7632);
                m[v7 + 1] = (u8)(v36 >> 8);
                m[v7] = (u8)v36;
                return rlow;
            }
        } else {
            u32 i = AT(s, arr[0])[1];
            while (i <= result) {
                ++idx;
                i += AT(s, arr[idx])[1];
            }
            v20 = arr[idx];
            w32(m + 7628, i);
            w32(m + 7624, i - AT(s, v20)[1]);
            if (--m[v7 + 3] == 0) {
                u32 v26;
                u32 v27;
                u32 v28;
                u32 v29;
                result = m[v7 + 2];
                v26 = (u32)m[v7] | ((u32)m[v7 + 1] << 8);
                v27 = 7u - (u32)((v26 >> result) > 0x3FC) - (u32)((v26 >> result) > 0x118) - (u32)((v26 >> result) > 0x28);
                if (v27 >= result) {
                    if (v27 > result) {
                        v28 = v26 << 1;
                        v29 = result + 1;
                    } else {
                        v28 = v26;
                        v29 = result;
                    }
                } else {
                    v28 = v26 >> 1;
                    v29 = result - 1;
                }
                m[v7 + 1] = (u8)(v28 >> 8);
                m[v7] = (u8)v28;
                m[v7 + 2] = (u8)v29;
                m[v7 + 3] = (u8)(6u << m[v7 + 2]);
            }
            s->cur = v20;
            AT(s, v20)[1] = (u8)(AT(s, v20)[1] + 4);
            {
                u32 v30 = (u32)r16(AT(s, v2) + 2) + 4;
                AT(s, v2)[2] = (u8)v30;
                AT(s, v2)[3] = (u8)(v30 >> 8);
            }
            if (AT(s, v20)[1] > 0x7C)
                rescale_ctx(s, v2);
            {
                u32 v31 = r32(m + 1052);
                m[1314] = (u8)(m[1314] + 1);
                w32(m + 1048, v31);
            }
            return result;
        }
    }
}

/* raw byte reader 21690 */
static int read_raw(Ppm *s)
{
    if (s->src_pos >= s->src_len) return -1;
    return s->src[s->src_pos++];
}

/* 21750 */
static int decode_byte(Ppm *s)
{
    u8 *m;
    u32 v2;
    int v25;
    if (s->raw_get) {
        int c = s->raw_get(s->raw_ctx);
        if (c < 0) {
            s->eof = 1;
            return -1;
        }
        return c;
    }
    m = s->M;
    v2 = s->root;
    v25 = 0;
    if (AT(s, v2)[0]) {
        ctx_decode_list(s, v2);
        {
            u32 v7 = r32(m + 7624);
            u32 v8 = r32(m + 7608);
            u32 v9 = r32(m + 7604) + v8 * v7;
            w32(m + 7608, (r32(m + 7628) - v7) * v8);
            w32(m + 7604, v9);
        }
    } else {
        ctx_decode_single(s, v2);
    }
    if (s->cur) goto LABEL12;

LABEL5:
    for (;;) {
        u32 v10 = r32(m + 7608);
        u32 v11 = r32(m + 7604);
        if (((v11 + v10) ^ v11) >= 0x1000000u) {
            if (v10 >= 0x8000) break;
            w32(m + 7608, (-(i32)v11) & 0x7FFF);
        }
        {
            int b = read_raw(s);
            if (b < 0) return -1;
            w32(m + 7612, (u32)b | (r32(m + 7612) << 8));
            w32(m + 7608, r32(m + 7608) << 8);
            w32(m + 7604, r32(m + 7604) << 8);
        }
    }
    for (;;) {
        u32 v17, v2n, v19;
        if (r32(AT(s, v2) + 8) == 0) break;
        v17 = m[1312];
        w32(m + 1044, r32(m + 1044) + 1);
        v2n = r32(AT(s, v2) + 8);
        v19 = AT(s, v2n)[0];
        v2 = v2n;
        if (v19 != v17) {
            ctx_decode_special(s, v2);
            {
                u32 v21 = r32(m + 7624);
                u32 v22 = r32(m + 7608);
                u32 v23 = r32(m + 7604);
                w32(m + 7608, (r32(m + 7628) - v21) * v22);
                w32(m + 7604, v23 + v22 * v21);
            }
            if (s->cur) goto LABEL12;
            goto LABEL5;
        }
    }
    s->eof = 1;
    return -1;

LABEL12:
    {
        u32 v24 = s->cur;
        v25 = AT(s, v24)[0];
        if (r32(m + 1044) || r32(AT(s, v24) + 2) < s->p188) {
            update_symbol(s, v2);
            if (!m[1314]) {
                m[1314] = 1;
                memset(m + 1056, 0, 0x100);
            }
        } else {
            s->root = r32(AT(s, v24) + 2);
        }
        for (;;) {
            u32 v28 = r32(m + 7608);
            u32 v29 = r32(m + 7604);
            if (((v29 + v28) ^ v29) >= 0x1000000u) {
                if (v28 >= 0x8000) return v25;
                w32(m + 7608, (-(i32)v29) & 0x7FFF);
            }
            {
                int b = read_raw(s);
                if (b < 0) return -1;
                w32(m + 7612, (u32)b | (r32(m + 7612) << 8));
                w32(m + 7608, r32(m + 7608) << 8);
                w32(m + 7604, r32(m + 7604) << 8);
            }
        }
    }
}

/* constructor 214B0 */
static int ppmd_init(Ppm *s, const u8 *src, u32 len, u32 mem_bytes, int order)
{
    int i;
    memset(s, 0, sizeof(*s));
    if (!model_init(s, mem_bytes, order)) return 0;
    s->src = src; s->src_len = len; s->src_pos = 0;
    w32(s->M + 7604, 0);
    w32(s->M + 7608, 0xFFFFFFFFu);
    w32(s->M + 7612, 0);
    for (i = 0; i < 4; ++i) {
        int b = read_raw(s);
        if (b < 0) return 0;
        w32(s->M + 7612, (u32)b | (r32(s->M + 7612) << 8));
    }
    model_start(s);
    return 1;
}

static void ppmd_free(Ppm *s)
{
    if (s->ar) { free(s->ar); s->ar = NULL; }
}

/* ===================== WinRK text dictionary (rkdict) support ===================== */

#define PPMD_DICT_COUNT 3

typedef struct DictEntry {
    u8 *word;
    u16 len;
    u8 cls;           /* 0: 0xff group (128), 1: 0xfe group (16384), 2: 0xfd */
    u32 rank;
    struct DictEntry *next;
} DictEntry;

typedef struct PpmDict {
    DictEntry *entries;
    DictEntry **sorted;
    DictEntry **hash;
    u8 *wordbuf;
    u32 count;
    int loaded;
} PpmDict;

static PpmDict g_ppmd_dicts[PPMD_DICT_COUNT];
static int g_ppmd_dict_tried[PPMD_DICT_COUNT];
static char g_ppmd_dict_dir[1024];

void ppmd_text_set_dict_dir(const char *dir)
{
    if (!dir) {
        g_ppmd_dict_dir[0] = 0;
    } else {
        strncpy(g_ppmd_dict_dir, dir, sizeof(g_ppmd_dict_dir) - 1u);
        g_ppmd_dict_dir[sizeof(g_ppmd_dict_dir) - 1u] = 0;
    }
}

static u32 dict_fnv32(const u8 *p, u32 n)
{
    u32 h = 2166136261u;
    u32 i;
    for (i = 0; i < n; ++i) {
        h ^= (u32)p[i];
        h *= 16777619u;
    }
    return h;
}

static int dict_read_file(const char *path, u8 **data, u32 *dlen)
{
    FILE *f;
    long sz;
    u8 *buf;
    f = fopen(path, "rb");
    if (!f) return 0;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
    sz = ftell(f);
    if (sz <= 8 || sz > 16L * 1024L * 1024L) { fclose(f); return 0; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return 0; }
    buf = (u8 *)malloc((size_t)sz);
    if (!buf) { fclose(f); return 0; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return 0;
    }
    fclose(f);
    *data = buf;
    *dlen = (u32)sz;
    return 1;
}

static int dict_join_try(const char *dir, const char *name, u8 **data, u32 *dlen)
{
    char path[1400];
    u32 dl, nl, i;
    if (!dir || !dir[0]) return 0;
    dl = (u32)strlen(dir);
    nl = (u32)strlen(name);
    if (dl + nl + 2u > (u32)sizeof(path)) return 0;
    memcpy(path, dir, dl);
    if (path[dl - 1] != '/' && path[dl - 1] != '\\') path[dl++] = '/';
    memcpy(path + dl, name, nl + 1u);
    for (i = 0; i < dl + nl; ++i) {
        if (path[i] == '\\') path[i] = '/';
    }
    return dict_read_file(path, data, dlen);
}

static int dict_exe_dir(char *out, u32 outcap)
{
#ifdef _WIN32
    DWORD n = GetModuleFileNameA(NULL, out, (DWORD)outcap);
    DWORD i;
    if (n == 0 || n >= outcap) return 0;
    for (i = n; i > 0; --i) {
        if (out[i - 1] == '\\' || out[i - 1] == '/') {
            out[i - 1] = 0;
            return 1;
        }
    }
#else
    (void)out; (void)outcap;
#endif
    return 0;
}

static int dict_locate_file(int lang, const char *name, u8 **data, u32 *dlen)
{
    static const char * const names[PPMD_DICT_COUNT] = {
        "english.rkdict", "german.rkdict", "russian.rkdict"
    };
    const char *env;
    char exedir[1024];
    (void)lang;
    if (g_ppmd_dict_dir[0] && dict_join_try(g_ppmd_dict_dir, name, data, dlen))
        return 1;
    env = getenv("RKARC_DICT_DIR");
    if (env && env[0] && dict_join_try(env, name, data, dlen))
        return 1;
    if (dict_read_file(name, data, dlen))
        return 1;
    if (dict_exe_dir(exedir, (u32)sizeof(exedir))) {
        if (dict_join_try(exedir, name, data, dlen))
            return 1;
    }
    /* Keep names referenced for older compilers. */
    if (names[0][0] == 0) return 0;
    return 0;
}

static int dict_hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static u8 *dict_decode_blob(const char * const *chunks, u32 nchunks, u32 clen)
{
    u8 *out;
    u32 oi = 0;
    u32 ci, si;
    int hi = -1;
    out = (u8 *)malloc((size_t)(clen ? clen : 1u));
    if (!out) return 0;
    for (ci = 0; ci < nchunks && oi < clen; ++ci) {
        const char *s = chunks[ci];
        for (si = 0; s[si]; ++si) {
            int v = dict_hexval((unsigned char)s[si]);
            if (v < 0) { free(out); return 0; }
            if (hi < 0) hi = v;
            else {
                if (oi >= clen) { free(out); return 0; }
                out[oi++] = (u8)((hi << 4) | v);
                hi = -1;
            }
        }
    }
    if (hi >= 0 || oi != clen) { free(out); return 0; }
    return out;
}

static u32 dict_hash16(const u8 *b, u32 n)
{
    u32 v4 = 0, v5 = 0, v6 = 0, v8 = 113, v9, v10;
    u32 p = 0;
    if (n >= 2u) {
        do {
            v4 = (v4 + v8 * (u32)b[p]) & 0xFFFFu;
            v9 = (2u * v8 - 1u) & 0xFFFFu;
            v10 = (v9 * (u32)b[p + 1]) & 0xFFFFu;
            p += 2u;
            v6 = (v6 + v10) & 0xFFFFu;
            v8 = (2u * v9 - 1u) & 0xFFFFu;
        } while (p < n - 1u);
    }
    if (p < n) v5 = (v8 * (u32)b[p]) & 0xFFFFu;
    return (v5 + v6 + v4) & 0xFFFFu;
}

static int dict_cmp_len_idx(DictEntry **arr, u32 a, u32 b)
{
    if (arr[a]->len < arr[b]->len) return -1;
    if (arr[a]->len > arr[b]->len) return 1;
    return 0;
}

static void dict_swap_idx(DictEntry **arr, u32 a, u32 b)
{
    DictEntry *t;
    if (a == b) return;
    t = arr[a]; arr[a] = arr[b]; arr[b] = t;
}

/* Port of the MSVC 9 qsort partitioning used by WinRK.exe.  The exact order
   of equal-length words matters because ranks are assigned in this order. */
static void dict_shortsort(DictEntry **arr, u32 base, u32 end)
{
    u32 first_plus, i, maxp;
    if (end <= base) return;
    first_plus = base + 1u;
    for (;;) {
        i = first_plus;
        maxp = base;
        if (i <= end) {
            for (;;) {
                if (dict_cmp_len_idx(arr, i, maxp) > 0) maxp = i;
                ++i;
                if (i > end) break;
            }
        }
        dict_swap_idx(arr, maxp, end);
        if (end == base) return;
        --end;
        if (end <= base) return;
    }
}

static void dict_qsort_len(DictEntry **arr, u32 n)
{
    u32 st_base[128], st_end[128];
    int sp = 0;
    u32 base, end;
    if (n < 2u) return;
    base = 0;
    end = n - 1u;
    for (;;) {
        u32 count = end - base + 1u;
        if (count <= 8u) {
            dict_shortsort(arr, base, end);
            goto L_pop;
        }
        {
            u32 pivot = base + (count >> 1);
            u32 low, high, hi_end;
            if (dict_cmp_len_idx(arr, base, pivot) > 0)
                dict_swap_idx(arr, base, pivot);
            if (dict_cmp_len_idx(arr, base, end) > 0)
                dict_swap_idx(arr, base, end);
            if (dict_cmp_len_idx(arr, pivot, end) > 0)
                dict_swap_idx(arr, pivot, end);
            low = base;
            high = end;
            hi_end = end;
L_5d2e70:
            if (pivot > low) {
                ++low;
                if (low < pivot) {
                    for (;;) {
                        if (dict_cmp_len_idx(arr, low, pivot) > 0) {
                            if (pivot > low) goto L_5d2ea4;
                            goto L_5d2e90;
                        }
                        ++low;
                        if (low >= pivot) goto L_5d2e90;
                    }
                }
            }
L_5d2e90:
            for (;;) {
                ++low;
                if (low > hi_end) goto L_5d2ea4;
                if (dict_cmp_len_idx(arr, low, pivot) <= 0) continue;
                goto L_5d2ea4;
            }
L_5d2ea4:
            --high;
            while (high > pivot && dict_cmp_len_idx(arr, high, pivot) > 0)
                --high;
            if (low > high) goto L_5d2eed;
            dict_swap_idx(arr, low, high);
            if (pivot == high) pivot = low;
            goto L_5d2e70;
L_5d2eed:
            ++high;
            if (pivot >= high) goto L_5d2f10;
L_5d2ef4:
            --high;
            if (high <= pivot) goto L_5d2f10;
            if (dict_cmp_len_idx(arr, high, pivot) == 0) goto L_5d2ef4;
            if (pivot < high) goto L_5d2f29;
L_5d2f10:
            --high;
            if (high <= base) goto L_5d2f29;
            if (dict_cmp_len_idx(arr, high, pivot) == 0) goto L_5d2f10;
L_5d2f29:
            {
                u32 old_end = end;
                u32 left_len = high - base;
                u32 right_len = old_end - low;
                if (left_len < right_len) {
                    if (low < old_end) {
                        st_base[sp] = low; st_end[sp] = old_end; ++sp;
                    }
                    if (base < high) {
                        end = high;
                        continue;
                    }
                } else {
                    if (base < high) {
                        st_base[sp] = base; st_end[sp] = high; ++sp;
                    }
                    if (low < old_end) {
                        base = low;
                        continue;
                    }
                }
            }
        }
L_pop:
        if (sp <= 0) return;
        --sp;
        base = st_base[sp];
        end = st_end[sp];
    }
}

static int dict_parse_stream(PpmDict *d, const u8 *raw, u32 rawlen, u32 count)
{
    u32 pos = 0, i, cls;
    u32 cnt[3];
    u32 off[3];
    u32 prevlen = 0;
    u8 *prevptr = 0;
    u8 *words;
    DictEntry *ents;
    DictEntry **ord;
    DictEntry **sorted;
    DictEntry **hash;

    if (count == 0 || count > 2000000u) return 0;
    {
        u32 p = 0, pl = 0, need = 0, total_sz = 0;
        for (i = 0; i < count; ++i) {
            u32 b0, L, len;
            if (p + 2u > rawlen) return 0;
            b0 = raw[p++];
            L = raw[p++];
            if (b0 < 0xFCu || b0 > 0xFFu) return 0;
            if (L > pl) return 0;
            len = L;
            while (p < rawlen && raw[p] != 32u) {
                ++p; ++len;
                if (len > 255u) return 0;
            }
            if (p >= rawlen) return 0;
            ++p;
            pl = len;
            if (need > 0x7FFFFFFFu - len - 1u) return 0;
            need += len + 1u;
            if (total_sz > 0x7FFFFFFFu - 2u) return 0;
            total_sz += 2u;
        }
        if (p != rawlen) return 0;
        ents = (DictEntry *)calloc((size_t)count, sizeof(DictEntry));
        words = (u8 *)malloc((size_t)(need ? need : 1u));
        ord = (DictEntry **)malloc((size_t)count * sizeof(DictEntry *));
        if (!ents || !words || !ord) {
            if (ents) free(ents);
            if (words) free(words);
            if (ord) free(ord);
            return 0;
        }
    }
    {
        u32 wp = 0;
        for (i = 0; i < count; ++i) {
            u32 b0, L, len;
            u8 *dst;
            if (pos + 2u > rawlen) goto parse_fail;
            b0 = raw[pos++];
            L = raw[pos++];
            if (b0 < 0xFCu || b0 > 0xFFu) goto parse_fail;
            cls = 255u - b0;
            if (cls > 2u) goto parse_fail;
            if (L > prevlen) goto parse_fail;
            dst = words + wp;
            if (L) memcpy(dst, prevptr, L);
            len = L;
            while (pos < rawlen && raw[pos] != 32u) {
                if (len >= 255u) goto parse_fail;
                dst[len++] = raw[pos++];
            }
            if (pos >= rawlen) goto parse_fail;
            ++pos; /* delimiter */
            dst[len] = 0;
            ents[i].word = dst;
            ents[i].len = (u16)len;
            ents[i].cls = (u8)cls;
            ents[i].rank = 0;
            ents[i].next = 0;
            ord[i] = &ents[i];
            prevptr = dst;
            prevlen = len;
            wp += len + 1u;
        }
        if (pos != rawlen) goto parse_fail;
    }
    dict_qsort_len(ord, count);
    cnt[0] = cnt[1] = cnt[2] = 0;
    for (i = 0; i < count; ++i) {
        DictEntry *e = ord[i];
        e->rank = cnt[e->cls]++;
    }
    if (cnt[0] != 128u || cnt[1] != 16384u) goto parse_fail;
    off[0] = 0;
    off[1] = 128u;
    off[2] = 16512u;
    sorted = (DictEntry **)calloc((size_t)count, sizeof(DictEntry *));
    hash = (DictEntry **)calloc(65536u, sizeof(DictEntry *));
    if (!sorted || !hash) {
        if (sorted) free(sorted);
        if (hash) free(hash);
        goto parse_fail;
    }
    for (i = 0; i < count; ++i) {
        DictEntry *e = &ents[i];
        sorted[off[e->cls] + e->rank] = e;
    }
    for (i = 0; i < count; ++i) {
        DictEntry *e = &ents[i];
        u32 h = dict_hash16(e->word, e->len);
        e->next = hash[h];
        hash[h] = e;
    }
    free(ord);
    d->entries = ents;
    d->wordbuf = words;
    d->sorted = sorted;
    d->hash = hash;
    d->count = count;
    d->loaded = 1;
    return 1;
parse_fail:
    free(ents);
    free(words);
    free(ord);
    return 0;
}

static DictEntry *dict_lookup(PpmDict *d, const u8 *word, u32 len)
{
    u32 h;
    DictEntry *e;
    if (!d || !d->loaded) return 0;
    h = dict_hash16(word, len);
    e = d->hash[h];
    while (e) {
        if ((u32)e->len == len && memcmp(e->word, word, (size_t)len) == 0)
            return e;
        e = e->next;
    }
    return 0;
}

static PpmDict *dict_get(int lang)
{
    static const char * const names[PPMD_DICT_COUNT] = {
        "english.rkdict", "german.rkdict", "russian.rkdict"
    };
    const char * const *chunks = 0;
    u32 nchunks = 0, clen = 0, rawsz = 0, fnv = 0;
    u8 *file = 0;
    u32 flen = 0;
    u32 count, mem, h;
    PpmDict *d;
    u8 *comp = 0, *raw = 0;

    if (lang < 0 || lang >= PPMD_DICT_COUNT) return 0;
    d = &g_ppmd_dicts[lang];
    if (d->loaded) return d;
    if (g_ppmd_dict_tried[lang]) return 0;
    g_ppmd_dict_tried[lang] = 1;

    if (!dict_locate_file(lang, names[lang], &file, &flen)) return 0;
    if (flen < 8) { free(file); return 0; }
    count = r32(file);
    mem = r32(file + 4);
    (void)mem;
    h = dict_fnv32(file, flen);
    free(file);

    if (lang == 0) {
        chunks = g_ppmd_dict_english_chunks;
        nchunks = g_ppmd_dict_english_nchunks;
        clen = g_ppmd_dict_english_clen;
        rawsz = g_ppmd_dict_english_raw;
        fnv = g_ppmd_dict_english_fnv;
    } else if (lang == 1) {
        chunks = g_ppmd_dict_german_chunks;
        nchunks = g_ppmd_dict_german_nchunks;
        clen = g_ppmd_dict_german_clen;
        rawsz = g_ppmd_dict_german_raw;
        fnv = g_ppmd_dict_german_fnv;
    } else {
        chunks = g_ppmd_dict_russian_chunks;
        nchunks = g_ppmd_dict_russian_nchunks;
        clen = g_ppmd_dict_russian_clen;
        rawsz = g_ppmd_dict_russian_raw;
        fnv = g_ppmd_dict_russian_fnv;
    }
    if (h != fnv) return 0;

    comp = dict_decode_blob(chunks, nchunks, clen);
    if (!comp) return 0;
    raw = (u8 *)malloc((size_t)rawsz);
    if (!raw) { free(comp); return 0; }
    {
        Ppm p;
        u32 i;
        if (!ppmd_init(&p, comp, clen, 20u << 20, 12)) {
            free(comp); free(raw); return 0;
        }
        for (i = 0; i < rawsz; ++i) {
            int c1 = decode_byte(&p);
            int c2;
            if (c1 != 17) {
                ppmd_free(&p); free(comp); free(raw); return 0;
            }
            c2 = decode_byte(&p);
            if (c2 < 0) {
                ppmd_free(&p); free(comp); free(raw); return 0;
            }
            raw[i] = (u8)c2;
        }
        ppmd_free(&p);
    }
    free(comp);
    if (!dict_parse_stream(d, raw, rawsz, count)) {
        free(raw);
        return 0;
    }
    free(raw);
    return d;
}

/* ===================== TextDecoderBase (full WinRK transform) ===================== */

typedef struct {
    u8 cls[256];      /* handler class map: 0 letters/quote, 1 punctuation, 2 custom */
    u8 type[256];     /* encoding type: 0 other, 1 lower, 2 upper */
    u8 map[256];      /* encoding case-conversion map */
    u8 custom[256];   /* custom charset bytes in stream order */
    u32 custom_count;
    u8 dict_map[256]; /* custom char -> reverse base-128 digit */
    PpmDict *dict;
    u8 buf[256];
    u32 count;
    u32 pos;
    u8 last;
    u8 flags;
    int pending;
    u32 counter;
} Txt;

static int txt_encoding_type(unsigned int outer)
{
    if (outer == 2u) return 0;       /* English */
    if (outer == 3u) return 6;       /* German */
    if (outer == 4u) return 11;      /* Russian */
    if (outer == 5u) return 13;
    if (outer == 6u) return 5;
    if (outer == 7u) return 9;
    return 0;
}

static void txt_build_tables(int et, u8 *type, u8 *map)
{
    int c;
    for (c = 0; c < 256; ++c) {
        type[c] = 0u;
        map[c] = (u8)c;
    }
    for (c = 'A'; c <= 'Z'; ++c) {
        type[c] = 2u;
        map[c] = (u8)(c + 32);
    }
    for (c = 'a'; c <= 'z'; ++c) {
        type[c] = 1u;
        map[c] = (u8)(c - 32);
    }
    if (et == 6) {
        for (c = 192; c <= 222; ++c) {
            if (c != 215) {
                type[c] = 2u;
                map[c] = (u8)(c + 32);
            }
        }
        for (c = 224; c <= 254; ++c) {
            if (c != 247) {
                type[c] = 1u;
                map[c] = (u8)(c - 32);
            }
        }
    } else if (et == 11 || et == 13 || et == 5 || et == 9) {
        for (c = 161; c <= 175; ++c) {
            if (c != 173) {
                type[c] = 2u;
                map[c] = (u8)(c + 80);
            }
        }
        for (c = 176; c <= 207; ++c) {
            type[c] = 2u;
            map[c] = (u8)(c + 32);
        }
        for (c = 208; c <= 239; ++c) {
            type[c] = 1u;
            map[c] = (u8)(c - 32);
        }
        for (c = 241; c <= 255; ++c) {
            if (c != 253) {
                type[c] = 1u;
                map[c] = (u8)(c - 80);
            }
        }
    }
}

static void txt_init(Txt *t, u8 flags, unsigned int outer,
                     const u8 *custom, u32 custom_count,
                     PpmDict *dict)
{
    int c;
    memset(t, 0, sizeof(*t));
    t->flags = flags;
    t->pending = -1;
    t->dict = dict;
    t->custom_count = custom_count;
    if (custom_count) memcpy(t->custom, custom, (size_t)custom_count);
    txt_build_tables(txt_encoding_type(outer), t->type, t->map);
    for (c = 0; c < 256; ++c)
        t->cls[c] = (u8)((c == 39 || t->type[c] > 0u) ? 0 : 1);
    if (custom_count) {
        u32 k;
        memset(t->dict_map, 0, sizeof(t->dict_map));
        for (k = 0; k < custom_count; ++k) {
            u8 ch = custom[k];
            t->cls[ch] = 2;
            if (k < 256u)
                t->dict_map[custom[custom_count - 1u - k]] = (u8)k;
        }
    }
}

static int txt_isspace_punct(int c)
{
    return c == '.' || c == ',' || c == '?' || c == '!' || c == ';' || c == ':';
}

static int txt_append_dict(Txt *t, Ppm *p, u32 idx, int v31)
{
    DictEntry *de;
    u32 j;
    (void)p;
    if (!t->dict || idx >= t->dict->count) return 0;
    de = t->dict->sorted[idx];
    for (j = 0; j < (u32)de->len && t->count < 250u; ++j) {
        u8 ch = de->word[j];
        if (v31 && t->type[ch] == 1u) ch = t->map[ch];
        t->buf[t->count++] = ch;
    }
    return 1;
}

static int text_next(Txt *t, Ppm *p)
{
    int v30;
    int v5;
    int v31;
    u32 v22;
    u32 v23;
    int v24;
    int v7;

    t->counter++;
    if (t->count) {
        u32 idx = t->pos++;
        v7 = t->buf[idx];
        v30 = v7;
        if (t->pos == t->count) t->count = 0;
        goto LABEL72;
    }
    if (t->pending == -1) {
        int b = decode_byte(p);
        if (b < 0) return -1;
        v5 = b; v30 = b;
    } else {
        int b = t->pending;
        t->pending = -1;
        v5 = b; v30 = b;
    }
    if (v5 == 17) {
        int b = decode_byte(p);
        if (b < 0) return -1;
        v7 = b; v30 = b;
        goto LABEL72;
    }
    if (v5 == 39 || t->cls[v5] == 1) {
        if (v5 == 20) goto LABEL17;
        if (v5 != 18) {
            if (v5 != 19) { v7 = v5; goto LABEL72; }
            v5 = v30;
        }
    }
    if (v5 != 20) {
        v31 = 0;
        if (v5 != 19) goto LABEL18;
    }
LABEL17:
    v31 = 1;
LABEL18:
    v7 = v5;
    t->count = 0;
    {
        u8 v8 = t->cls[v5];
        if (!v8 || v8 == 2) {
            t->pending = v7;
        } else {
            int b = decode_byte(p);
            if (b < 0) return -1;
            t->pending = b;
        }
    }
    while (t->count < 250u) {
        int v9 = t->pending;
        if (v9 < 0) return -1;
        if (v9 == 20) {
            v31 = !v31;
        } else if ((t->flags & 8u) && t->custom_count > 0u
                   && v9 == (int)t->custom[0]) {
            int b = decode_byte(p);
            u32 idx;
            if (b < 0) return -1;
            idx = (u32)t->dict_map[(u8)b];
            if (!txt_append_dict(t, p, idx, v31)) return -1;
        } else if ((t->flags & 8u) && t->custom_count > 1u
                   && v9 == (int)t->custom[1]) {
            int b1, b2;
            u32 idx;
            b1 = decode_byte(p);
            if (b1 < 0) return -1;
            b2 = decode_byte(p);
            if (b2 < 0) return -1;
            idx = (((u32)t->dict_map[(u8)b1] + 1u) << 7)
                + (u32)t->dict_map[(u8)b2];
            if (!txt_append_dict(t, p, idx, v31)) return -1;
        } else if ((t->flags & 8u) && t->custom_count > 2u
                   && v9 == (int)t->custom[2]) {
            int b1, b2, b3;
            u32 idx;
            b1 = decode_byte(p);
            if (b1 < 0) return -1;
            b2 = decode_byte(p);
            if (b2 < 0) return -1;
            b3 = decode_byte(p);
            if (b3 < 0) return -1;
            idx = ((((u32)t->dict_map[(u8)b1] << 7)
                    + (u32)t->dict_map[(u8)b2] + 129u) << 7)
                + (u32)t->dict_map[(u8)b3];
            if (!txt_append_dict(t, p, idx, v31)) return -1;
        } else {
            u8 ch;
            if (t->cls[v9]) break;
            ch = (u8)t->pending;
            if (v31 && t->type[ch] == 1u) ch = t->map[ch];
            t->buf[t->count++] = ch;
        }
        {
            int b = decode_byte(p);
            if (b < 0) return -1;
            t->pending = b;
        }
    }
    v22 = t->count;
    v23 = 0;
    v24 = 1;
    if (v22) {
        while (v24) {
            v24 = (t->type[t->buf[v23]] != 2u);
            ++v23;
            if (v23 >= v22) {
                if (!v24) break;
                goto LABEL57;
            }
        }
    } else {
LABEL57:
        if (t->last == '.') {
            if (v30 == 18) goto LABEL64;
        } else if (v30 != 18) {
            goto LABEL64;
        }
        if (v22 && t->type[t->buf[0]] == 1u)
            t->buf[0] = t->map[t->buf[0]];
    }
LABEL64:
    if (v22 == 1u) {
        u8 c = t->buf[0];
        if (c == 105u || c == 73u)
            t->buf[0] = (u8)(v30 != 18 ? 73 : 105);
    }
    v30 = t->buf[0];
    t->pos = 1;
    if (v22 <= 1u) t->count = 0;
    v7 = v30;
    goto LABEL72;

LABEL72:
    if (v7 == 32 && (t->flags & 2u)) {
        if (t->pending == -1) {
            int b = decode_byte(p);
            if (b < 0) return -1;
            t->pending = b;
        }
        if (txt_isspace_punct(t->pending)) {
            v7 = t->pending;
            t->pending = -1;
        }
    }
    if (v7 != 32 && v7 != 10) t->last = (u8)v7;
    return v7;
}

/* ===================== WinRK TextDecompressHandler framing ===================== */

typedef struct {
    u8 kind;
    u8 compressed;
    u32 f4, f8, fc, f10;
    const u8 *side;
    u32 side_len;
} TextFrag;

static int rd_u8(const u8 *buf, u32 len, u32 *pos, u32 *v)
{
    if (*pos >= len) return 0;
    *v = buf[*pos];
    ++*pos;
    return 1;
}

static int rd_u16(const u8 *buf, u32 len, u32 *pos, u32 *v)
{
    if (*pos + 2u > len) return 0;
    *v = (u32)buf[*pos] | ((u32)buf[*pos + 1] << 8);
    *pos += 2;
    return 1;
}

static int rd_u32(const u8 *buf, u32 len, u32 *pos, u32 *v)
{
    if (*pos + 4u > len) return 0;
    *v = (u32)buf[*pos] | ((u32)buf[*pos + 1] << 8)
       | ((u32)buf[*pos + 2] << 16) | ((u32)buf[*pos + 3] << 24);
    *pos += 4;
    return 1;
}

/* ===================== Side-channel EOL/text formatting replay ===================== */

typedef struct {
    const u8 *data;
    u32 len;
    u32 pos;
} SideStream;

typedef struct {
    const u8 *data;
    u32 len;
    u32 pos;
    u32 code;
    u32 low;
    u32 range;
} ArDec;

typedef struct {
    u16 freq;
    u8 cnt;
    u8 rate;
} LapEntry;

typedef struct {
    LapEntry e[256];
    ArDec *dec;
} LapModel;

typedef struct {
    u32 bits;
    u32 rate;
    ArDec *dec;
    u16 freq;
} BitModel;

typedef struct {
    u8 *out;
    u32 outlen;
    u32 outpos;
    int err;
} SideOut;

static void side_out_put(SideOut *o, u8 b)
{
    if (o->outpos < o->outlen) o->out[o->outpos] = b;
    else o->err = 1;
    o->outpos++;
}

static void side_out_bytes(SideOut *o, const u8 *p, u32 n)
{
    u32 i;
    for (i = 0; i < n; ++i) side_out_put(o, p[i]);
}

static void side_out_spaces(SideOut *o, u32 n)
{
    while (n--) side_out_put(o, 32u);
}

static u8 ar_next(ArDec *d)
{
    if (d->pos < d->len) return d->data[d->pos++];
    return 0;
}

static void ar_init(ArDec *d, const u8 *data, u32 len)
{
    int i;
    d->data = data;
    d->len = len;
    d->pos = 0;
    d->low = 0;
    d->range = 0xFFFFFFFFu;
    d->code = 0;
    for (i = 0; i < 4; ++i)
        d->code = (d->code << 8) | (u32)ar_next(d);
}

static int ar_bit(ArDec *d, u32 bits, u32 threshold)
{
    u32 unit = d->range >> bits;
    u32 cut = threshold * unit;
    int result;
    if ((d->code - d->low) >= cut) {
        d->low += cut;
        d->range = unit * ((1u << bits) - threshold);
        result = 1;
    } else {
        d->range = cut;
        result = 0;
    }
    for (;;) {
        if ((d->low ^ (d->low + d->range)) >= 0x1000000u) {
            if (d->range >= 0x10000u) return result;
            d->range = (u32)(u16)(0u - (u16)(d->low & 0xFFFFu));
        }
        d->code = (d->code << 8) | (u32)ar_next(d);
        d->low <<= 8;
        d->range <<= 8;
    }
}

static void lap_init(LapModel *m, ArDec *dec)
{
    int i;
    m->dec = dec;
    for (i = 0; i < 256; ++i) {
        m->e[i].freq = 2048u;
        m->e[i].cnt = 2u;
        m->e[i].rate = 2u;
    }
}

static void lap_update_zero(LapEntry *e)
{
    u32 f = e->freq;
    u8 r = e->rate;
    e->freq = (u16)(f + ((4096u - f) >> r));
    if (r < 8u) {
        if (e->cnt == 1u) {
            e->rate = (u8)(r + 1u);
            e->cnt = (u8)(3u << r);
        } else {
            e->cnt--;
        }
    }
}

static void lap_update_one(LapEntry *e)
{
    u32 f = e->freq;
    u8 r = e->rate;
    e->freq = (u16)(f - (f >> r));
    if (r < 8u) {
        if (e->cnt == 1u) {
            e->rate = (u8)(r + 1u);
            e->cnt = (u8)(3u << r);
        } else {
            e->cnt--;
        }
    }
}

static int lap_decode(LapModel *m)
{
    u32 v2 = 0;
    while (!ar_bit(m->dec, 12u, (u32)m->e[v2].freq)) {
        lap_update_zero(&m->e[v2]);
        ++v2;
        if (v2 >= 256u) return -1;
    }
    lap_update_one(&m->e[v2]);
    return (int)v2;
}

static void bitm_init(BitModel *m, ArDec *dec)
{
    m->bits = 12u;
    m->rate = 5u;
    m->dec = dec;
    m->freq = 2048u;
}

static int bitm_decode(BitModel *m)
{
    int r = ar_bit(m->dec, m->bits, (u32)m->freq);
    if (r)
        m->freq = (u16)((u32)m->freq - ((u32)m->freq >> m->rate));
    else
        m->freq = (u16)((u32)m->freq
                        + (((1u << m->bits) - (u32)m->freq) >> m->rate));
    return r;
}

static int side_read_byte(SideStream *s)
{
    if (s->pos < s->len) return (int)s->data[s->pos++];
    return -1;
}

static int side_decode_fragment(Txt *txt, Ppm *main, SideOut *ob,
                                const TextFrag *frag,
                                SideStream *sa, u32 *sa_base,
                                SideStream *sb, u32 *sb_base)
{
    u8 Block[256];
    u32 hist[513];
    u32 v109 = frag->f10;
    u32 v105 = 67u;
    u32 v85 = 0u;
    u32 v91 = 0u;
    u32 v110 = 0u;
    u32 j = 0u;
    int v88 = 1;
    ArDec ad;
    LapModel m107, m106;
    BitModel bm;
    u32 k;

    memset(hist, 0, sizeof(hist));
    ar_init(&ad, frag->side, frag->side_len);
    lap_init(&m107, &ad);
    lap_init(&m106, &ad);
    bitm_init(&bm, &ad);
    sa->pos = *sa_base;
    sb->pos = *sb_base;

    while (1) {
        u32 v27;
        for (; v85 < 256u; ++v85) {
            int c;
            if (v91 >= v109) break;
            ++v91;
            c = text_next(txt, main);
            if (c < 0) return 0;
            Block[v85] = (u8)c;
        }
        v27 = 0;
        j = 0;
        if (v85) {
            do {
                if (Block[v27] == 10u) break;
                ++v27;
            } while (v27 < v85);
            j = v27;
        }
        if (v27 == v85 && v85 < v105) {
            if (sb->pos < *sb_base + (u32)frag->fc) {
                int b = side_read_byte(sb);
                if (b > 0) side_out_spaces(ob, (u32)b);
            }
            side_out_bytes(ob, Block, v85);
            (void)text_next(txt, main);
            *sa_base += (u32)frag->f8;
            *sb_base += (u32)frag->fc;
            return !ob->err;
        }
        if (v27 < v105 && Block[v27] == 10u) {
            u32 v28 = 0;
            int at_line_start = 0;
            if (v27) {
                while (Block[v28] == 32u) {
                    ++v28;
                    if (v28 >= j) { at_line_start = 1; break; }
                }
                if (!at_line_start && v110 >= 10u) {
                    int b = side_read_byte(sb);
                    if (b > 0) side_out_spaces(ob, (u32)b);
                }
            }
            side_out_bytes(ob, Block, j);
            if (v85 < j + 1u) return 0;
            v85 = v85 - j - 1u;
            memmove(Block, Block + j + 1u, (size_t)v85);
        } else {
            int v32 = lap_decode(&m107);
            int v87;
            u32 v43;
            if (v32 < 0) return 0;
            if (v32 > 0 && bitm_decode(&bm)) v32 = -v32;
            if (v32 == 2) {
                if (v110 >= 10u) {
                    int b = side_read_byte(sb);
                    if (b > 0) side_out_spaces(ob, (u32)b);
                }
                {
                    u32 v37 = 0;
                    j = 0;
                    if (v85) {
                        do {
                            if (Block[v37] == 10u) break;
                            side_out_put(ob, Block[v37]);
                            ++v37;
                        } while (v37 < v85);
                        j = v37;
                    }
                }
                if (v91 >= v109) {
LABEL72:
                    if (v91 == v109) goto LABEL163;
                } else {
                    for (;;) {
                        int c = text_next(txt, main);
                        ++v91;
                        if (c < 0) return 0;
                        if (c == 10) break;
                        side_out_put(ob, (u8)c);
                        if (v91 >= v109) goto LABEL72;
                    }
                }
                v85 = 0u;
                goto LABEL75;
            }
            v87 = lap_decode(&m106);
            if (v87 < 0) return 0;
            v43 = v105;
            if (v32 >= 0) {
                int v46;
                if (v105 >= v85) v43 = v85 - 1u;
                while (v43) {
                    u8 v45 = Block[v43];
                    if (v45 == 32u || v45 == 10u) break;
                    --v43;
                }
                v46 = 0;
                for (;;) {
                    u8 v47 = Block[v43];
                    if (v47 == 32u || v47 == 10u) {
                        v46 = 0;
                    } else if (!v46) {
                        if (!v32) {
                            ++v43;
                            goto LABEL114;
                        }
                        --v32;
                        v46 = 1;
                    }
                    if (v43) {
                        --v43;
                        if (v32 >= 0) continue;
                    }
                    goto LABEL114;
                }
            } else {
                int v49;
                if (v105 >= v85) v43 = v85 - 1u;
                {
                    u8 v48 = Block[v43];
                    v49 = (v48 != 32u && v48 != 10u);
                }
                ++v43;
                if (v43 < v85) {
                    do {
                        u8 v50;
                        if (v32 > 0) break;
                        v50 = Block[v43];
                        if (v50 == 32u || v50 == 10u) {
                            if (v49) {
                                ++v32;
                                if (!v32) break;
                                v49 = 0;
                            }
                        } else {
                            v49 = 1;
                        }
                        ++v43;
                    } while (v43 < v85);
                }
            }
LABEL114:
            {
                u32 v51 = (u32)v87 + v43;
                u32 v52 = 0;
                j = v51;
                for (; v52 < v91; ++v52) {
                    if (v52 >= 256u) break;
                    if (Block[v52] != 32u) break;
                }
                if (v52 < v51 && v110 >= 10u) {
                    int b = side_read_byte(sb);
                    if (b > 0) side_out_spaces(ob, (u32)b);
                }
                if (j > v85) return 0;
                side_out_bytes(ob, Block, j);
                if (v85 < j + 1u) {
                    v85 = 0u;
                    goto LABEL75;
                }
                v85 = v85 - j - 1u;
                memmove(Block, Block + j + 1u, (size_t)v85);
            }
        }
LABEL75:
        if (sa->pos < sa->len) {
            u8 v41 = sa->data[sa->pos++];
            if (v41 == '0') side_out_put(ob, 10u);
            else if (v41 == '1') side_out_put(ob, 13u);
            else if (v41 == '2') { side_out_put(ob, 10u); side_out_put(ob, 13u); }
            else if (v41 == '3') { side_out_put(ob, 13u); side_out_put(ob, 10u); }
            else v88 = 0;
        } else {
            v88 = 0;
        }
        {
            u32 v55 = v105;
            v110 = j;
            if (j > v105 - 10u && j < 256u) {
                u32 v56 = j;
                u32 v57 = j + 1u;
                u8 v58 = 0;
                u32 v60, v61;
                int small;
                if (j + 1u < v85) {
                    do {
                        u8 v59 = Block[v57];
                        if (v59 == 32u || v59 == 10u) {
                            if (v58) break;
                        } else {
                            v58 = 1u;
                        }
                        ++v57;
                    } while (v57 < v85);
                    v56 = j;
                }
                for (; v57 >= v56; --v57) {
                    if (v57 < 513u) ++hist[v57];
                    if (v57 == 0) break;
                }
                v60 = 511u;
                v61 = v55;
                do {
                    if (hist[v60] > hist[v61]) { v55 = v60; v61 = v60; }
                    --v60;
                } while (v60);
                small = (hist[v55] <= 25u);
                v105 = v55;
                if (!small) {
                    k = 0;
                    while (k < v55) { hist[k] >>= 1; ++k; }
                    hist[v55] = (hist[v55] + 1u) >> 1;
                    for (k = v55 + 1u; k < 512u; ++k) hist[k] >>= 1;
                }
            }
            if (!v88) goto LABEL163;
        }
        continue;
LABEL163:
        (void)text_next(txt, main);
        *sa_base += (u32)frag->f8;
        *sb_base += (u32)frag->fc;
        return !ob->err;
    }
}

int ppmd_text_decompress(const unsigned char *payload, unsigned int len,
                         unsigned char *out, unsigned int outlen)
{
    u32 pos = 0;
    u32 outer, v16, flags, frag_count;
    u32 i;
    u32 mem_bytes;
    int order;
    TextFrag *frags = 0;
    u32 main_pos;
    Ppm main_dec;
    Txt txt;
    int main_ok = 0;
    u8 custom[256];
    u32 custom_count = 0;
    PpmDict *dict = 0;
    u8 *side_a = 0;
    u8 *side_b = 0;
    u32 side_a_len = 0;
    u32 side_b_len = 0;
    SideStream sa, sb;
    SideOut ob;
    u32 sa_base = 0;
    u32 sb_base = 0;

    if (!payload || (!out && outlen != 0u) || len < 8u) return 0;
    if (!rd_u16(payload, len, &pos, &outer)) return 0;
    if (outer != 2 && outer != 3 && outer != 4) return 0;

    /* sub_41F788 inner block header: method 14 compact memory/order header */
    {
        u32 method;
        if (!rd_u8(payload, len, &pos, &method)) return 0;
        if (method != 14) return 0;
        if (!rd_u16(payload, len, &pos, &v16)) return 0;
        /* mem is stored in 1MB units; order in high 4 bits */
        mem_bytes = (((v16 & 0x3FFu) + 1u) << 20);
        order = (int)(((v16 >> 10) & 0xFu) + 1u);
    }

    if (!rd_u8(payload, len, &pos, &flags)) return 0;
    if (!rd_u32(payload, len, &pos, &frag_count)) return 0;
    if (frag_count > 1000000u) return 0;
    if (frag_count) {
        frags = (TextFrag *)calloc((size_t)frag_count, sizeof(TextFrag));
        if (!frags) return 0;
    }

    for (i = 0; i < frag_count; ++i) {
        u32 raw;
        if (!rd_u8(payload, len, &pos, &raw)) goto fail;
        if (raw & 0x80u) {
            frags[i].kind = (u8)(raw & 0x7Fu);
            frags[i].compressed = 1;
        } else {
            frags[i].kind = (u8)raw;
            frags[i].compressed = 0;
        }
    }

    /* Optional custom character-set ranges (flags bit 3) */
    if (flags & 8u) {
        u32 iters = 0;
        for (;;) {
            u32 b1, b2;
            if (iters++ >= 256u) goto fail;
            if (!rd_u8(payload, len, &pos, &b1)) goto fail;
            if (b1 == 0) break;
            if (!rd_u8(payload, len, &pos, &b2)) goto fail;
            if (b2 == 0) {
                u32 c;
                for (c = b1; c < 256u && custom_count < 256u; ++c)
                    custom[custom_count++] = (u8)c;
                break;
            }
            {
                u32 c;
                for (c = b1; c < b2 && custom_count < 256u; ++c)
                    custom[custom_count++] = (u8)c;
            }
        }
        dict = dict_get((int)outer - 2);
        if (!dict) goto fail;
    }

    main_pos = pos;
    if (flags & 1u) {
        u32 stream_count[2];
        u32 si;
        for (i = 0; i < frag_count; ++i) {
            if (frags[i].compressed) {
                if (!rd_u32(payload, len, &pos, &frags[i].f4)
                    || !rd_u32(payload, len, &pos, &frags[i].f8)
                    || !rd_u32(payload, len, &pos, &frags[i].fc)
                    || !rd_u32(payload, len, &pos, &frags[i].f10))
                    goto fail;
                if (frags[i].f4 > len - pos) goto fail;
                /* rkFile side buffer copied from the main stream */
                frags[i].side = payload + pos;
                frags[i].side_len = frags[i].f4;
                pos += frags[i].f4;
            }
        }
        if (!rd_u32(payload, len, &pos, &stream_count[0])) goto fail;
        if (!rd_u32(payload, len, &pos, &stream_count[1])) goto fail;

        /* Auxiliary PPMd streams: decompress their declared payload bytes,
           then drain to the stream EOF to find the main stream offset. */
        for (si = 0; si < 2u; ++si) {
            u32 cnt = stream_count[si];
            if (cnt) {
                Ppm tmp;
                u32 k;
                u8 *tmp_out = 0;
                if (!ppmd_init(&tmp, payload + pos, len - pos, mem_bytes, order))
                    goto fail;
                tmp_out = (u8 *)malloc((size_t)cnt);
                if (!tmp_out) { ppmd_free(&tmp); goto fail; }
                for (k = 0; k < cnt; ++k) {
                    int c = decode_byte(&tmp);
                    if (c < 0) { free(tmp_out); ppmd_free(&tmp); goto fail; }
                    tmp_out[k] = (u8)c;
                }
                while (!tmp.eof) {
                    int c = decode_byte(&tmp);
                    if (c < 0) break;
                }
                if (tmp.src_pos > len - pos) {
                    free(tmp_out); ppmd_free(&tmp); goto fail;
                }
                pos += tmp.src_pos;
                if (si == 0) { side_a = tmp_out; side_a_len = cnt; }
                else { side_b = tmp_out; side_b_len = cnt; }
                ppmd_free(&tmp);
            }
        }
        main_pos = pos;
    }

    if (main_pos >= len) goto fail;
    if (!ppmd_init(&main_dec, payload + main_pos, len - main_pos, mem_bytes, order))
        goto fail;
    main_ok = 1;

    txt_init(&txt, (u8)flags, outer, custom, custom_count, dict);

    if ((flags & 1u) == 0) {
        /* Raw text branch: text transform output maps directly to bytes. */
        for (i = 0; i < outlen; ++i) {
            int c = text_next(&txt, &main_dec);
            if (c < 0) goto fail;
            out[i] = (u8)c;
        }
    } else {
        /* Complex text branch with side-channel formatting replay. */
        sa.data = side_a; sa.len = side_a_len; sa.pos = 0;
        sb.data = side_b; sb.len = side_b_len; sb.pos = 0;
        ob.out = out; ob.outlen = outlen; ob.outpos = 0; ob.err = 0;
        for (i = 0; i < frag_count; ++i) {
            if (!frags[i].compressed) continue;
            if (!side_decode_fragment(&txt, &main_dec, &ob, &frags[i],
                                      &sa, &sa_base, &sb, &sb_base))
                goto fail;
            if (ob.outpos >= outlen) break;
        }
        if (ob.err || ob.outpos < outlen) goto fail;
    }

    if (side_a) free(side_a);
    if (side_b) free(side_b);
    ppmd_free(&main_dec);
    if (frags) free(frags);
    return 1;

fail:
    if (side_a) free(side_a);
    if (side_b) free(side_b);
    if (main_ok) ppmd_free(&main_dec);
    if (frags) free(frags);
    return 0;
}

/* Generic driver for the legacy WinRK text wrapper: token bytes are pulled
   lazily from getbyte(ctx), while fragment/side-channel framing is identical
   to ppmd_text_decompress. */
int winrk_text_decode_raw(unsigned int outer, unsigned int flags,
                          const unsigned char *custom, unsigned int custom_count,
                          unsigned int frag_count,
                          const unsigned char *kinds,
                          const unsigned char *compressed,
                          const unsigned int *f4, const unsigned int *f8,
                          const unsigned int *fc, const unsigned int *f10,
                          const unsigned char *const *sides,
                          const unsigned char *side_a, unsigned int side_a_len,
                          const unsigned char *side_b, unsigned int side_b_len,
                          int (*getbyte)(void *), void *ctx,
                          unsigned char *out, unsigned int outlen)
{
    TextFrag *frags = 0;
    Ppm main_dec;
    Txt txt;
    PpmDict *dict = 0;
    SideStream sa, sb;
    SideOut ob;
    u32 sa_base = 0, sb_base = 0;
    u32 i;
    int ok = 0;

    if ((!out && outlen != 0u) || !getbyte) return 0;
    if (frag_count > 1000000u) return 0;
    if (frag_count) {
        frags = (TextFrag *)calloc((size_t)frag_count, sizeof(TextFrag));
        if (!frags) return 0;
        for (i = 0; i < frag_count; ++i) {
            frags[i].kind = kinds ? kinds[i] : 0;
            frags[i].compressed = compressed ? compressed[i] : 0;
            frags[i].f4 = f4 ? f4[i] : 0;
            frags[i].f8 = f8 ? f8[i] : 0;
            frags[i].fc = fc ? fc[i] : 0;
            frags[i].f10 = f10 ? f10[i] : 0;
            frags[i].side = sides ? sides[i] : 0;
            frags[i].side_len = frags[i].f4;
        }
    }
    if (flags & 8u) {
        dict = dict_get((int)outer - 2);
        if (!dict) goto done;
    }
    memset(&main_dec, 0, sizeof(main_dec));
    main_dec.raw_get = getbyte;
    main_dec.raw_ctx = ctx;
    txt_init(&txt, (u8)flags, outer, custom, custom_count, dict);

    if ((flags & 1u) == 0) {
        for (i = 0; i < outlen; ++i) {
            int c = text_next(&txt, &main_dec);
            if (c < 0) goto done;
            out[i] = (u8)c;
        }
    } else {
        sa.data = side_a; sa.len = side_a_len; sa.pos = 0;
        sb.data = side_b; sb.len = side_b_len; sb.pos = 0;
        ob.out = out; ob.outlen = outlen; ob.outpos = 0; ob.err = 0;
        for (i = 0; i < frag_count; ++i) {
            if (!frags[i].compressed) continue;
            if (!side_decode_fragment(&txt, &main_dec, &ob, &frags[i],
                                      &sa, &sa_base, &sb, &sb_base))
                goto done;
            if (ob.outpos >= outlen) break;
        }
        if (ob.err || ob.outpos < outlen) goto done;
    }
    ok = 1;
done:
    if (frags) free(frags);
    return ok;
}

/* ===================== PPMdJ encoder (literal/symbol-only) ===================== */

typedef struct {
    Ppm *s;
    u32 low;
    u32 range;
    u8 *buf;
    u32 len;
    u32 cap;
    int fail;
} PpmEnc;

static void enc_put(PpmEnc *e, u8 b)
{
    if (e->fail) return;
    if (e->len == e->cap) {
        u32 nc;
        u8 *nb;
        if (e->cap == 0u)
            nc = 256u;
        else if (e->cap > 0x7FFFFFFFu) {
            e->fail = 1;
            return;
        } else
            nc = e->cap * 2u;
        nb = (u8 *)realloc(e->buf, (size_t)nc);
        if (!nb) { e->fail = 1; return; }
        e->buf = nb;
        e->cap = nc;
    }
    e->buf[e->len++] = b;
}

static void enc_normalize(PpmEnc *e)
{
    for (;;) {
        if (((e->low ^ (e->low + e->range)) >= 0x1000000u)) {
            if (e->range >= 0x8000u) break;
            e->range = (0u - e->low) & 0x7FFFu;
        }
        enc_put(e, (u8)(e->low >> 24));
        e->low <<= 8;
        e->range <<= 8;
    }
}

static void enc_interval(PpmEnc *e, u32 cum, u32 freq, u32 total)
{
    u32 unit;
    if (e->fail) return;
    if (total == 0 || freq == 0 || cum >= total || freq > total - cum) {
        e->fail = 1;
        return;
    }
    unit = e->range / total;
    if (unit == 0) { e->fail = 1; return; }
    e->low += unit * cum;
    e->range = unit * freq;
    enc_normalize(e);
}

static void enc_flush(PpmEnc *e)
{
    int i;
    for (i = 0; i < 4; ++i) {
        enc_put(e, (u8)(e->low >> 24));
        e->low <<= 8;
    }
}

static void prob_adjust_see(Ppm *s, u32 slot)
{
    u8 *m = s->M;
    u32 shift = m[slot + 2];
    u32 v26 = (u32)m[slot] | ((u32)m[slot + 1] << 8);
    u32 v27 = 7u - (u32)((v26 >> shift) > 0x3FCu)
                  - (u32)((v26 >> shift) > 0x118u)
                  - (u32)((v26 >> shift) > 0x28u);
    u32 v28, v29;
    if (v27 >= shift) {
        if (v27 > shift) {
            v28 = v26 << 1;
            v29 = shift + 1u;
        } else {
            v28 = v26;
            v29 = shift;
        }
    } else {
        v28 = v26 >> 1;
        v29 = shift - 1u;
    }
    m[slot] = (u8)v28;
    m[slot + 1] = (u8)(v28 >> 8);
    m[slot + 2] = (u8)v29;
    m[slot + 3] = (u8)(6u << m[slot + 2]);
}

static int enc_list_select(Ppm *s, u32 ctx, int sym, PpmEnc *e)
{
    u8 *m = s->M;
    u32 rec0 = r32(AT(s, ctx) + 4);
    u32 total = (u32)r16(AT(s, ctx) + 2);
    u32 freq0 = AT(s, rec0)[1];
    if (AT(s, rec0)[0] == sym) {
        enc_interval(e, 0, freq0, total);
        if (e->fail) return -1;
        w32(m + 7632, total);
        w32(m + 7628, freq0);
        w32(m + 7624, 0);
        m[1313] = (u8)((total <= 2u * freq0) ? 1 : 0);
        s->cur = rec0;
        AT(s, rec0)[1] = (u8)(freq0 + 4u);
        w16(AT(s, ctx) + 2, (u16)(total + 4u));
        w32(m + 1048, r32(m + 1048) + (u32)m[1313]);
        if (freq0 + 4u > 0x7Cu)
            rescale_ctx(s, ctx);
        return 1;
    }
    {
        u32 count = AT(s, ctx)[0];
        u32 cum = freq0;
        u32 rp = rec0;
        m[1313] = 0;
        while (count) {
            u32 fr = AT(s, rp + 6)[1];
            rp += 6;
            if (AT(s, rp)[0] == sym) {
                enc_interval(e, cum, fr, total);
                if (e->fail) return -1;
                w32(m + 7632, total);
                w32(m + 7628, cum + fr);
                w32(m + 7624, cum);
                select_record(s, ctx, rp);
                return 1;
            }
            cum += fr;
            --count;
        }
        if (cum >= total) return -1;
        enc_interval(e, cum, total - cum, total);
        if (e->fail) return -1;
        w32(m + 7632, total);
        w32(m + 7624, cum);
        w32(m + 7628, total);
        {
            u32 n = AT(s, ctx)[0];
            m[1056 + AT(s, rp)[0]] = m[1314];
            s->cur = 0;
            m[1312] = (u8)n;
            do {
                rp -= 6;
                --n;
                m[1056 + AT(s, rp)[0]] = m[1314];
            } while (n);
        }
        return 0;
    }
}

static int enc_single_select(Ppm *s, u32 ctx, int sym, PpmEnc *e)
{
    u8 *m = s->M;
    u8 *pctx = AT(s, ctx);
    u32 link = r32(pctx + 8);
    u32 idx, slot, p, newp;
    idx = (u32)m[516 + AT(s, link)[0]]
        + ((u32)m[771 + pctx[3]] << 6)
        + ((r32(m + 1048) >> 26) & 0x20u)
        + (u32)m[1313]
        + (u32)pctx[1];
    slot = 1316u + 2u * idx;
    p = (u32)r16(m + slot);
    newp = p - ((p + 16u) >> 7);
    w16(m + slot, (u16)newp);
    w32(m + 1036, p);
    if (sym == AT(s, ctx + 2)[0] && p > 0 && p < 0x4000u) {
        enc_interval(e, 0, p, 0x4000u);
        if (e->fail) return -1;
        w16(m + slot, (u16)(newp + 128u));
        s->cur = ctx + 2;
        AT(s, ctx + 2)[1] = (u8)(AT(s, ctx + 2)[1]
            + (AT(s, ctx + 2)[1] < 0xC4 ? 1 : 0));
        w32(m + 1048, r32(m + 1048) + 1u);
        m[1313] = 1;
        return 1;
    }
    if (p >= 0x4000u) return -1;
    enc_interval(e, p, 0x4000u - p, 0x4000u);
    if (e->fail) return -1;
    m[1056 + AT(s, ctx + 2)[0]] = m[1314];
    m[1313] = 0;
    m[1312] = 0;
    s->cur = 0;
    return 0;
}

static int enc_special_select(Ppm *s, u32 ctx, int sym, PpmEnc *e)
{
    u8 *m = s->M;
    u32 slot = prob_slot(s, ctx);
    u32 v5 = (u32)m[1312];
    u32 listoff = r32(AT(s, ctx) + 4);
    int v6 = (int)AT(s, ctx)[0] - (int)v5;
    u32 rec = listoff - 6;
    u32 arr[256];
    int acnt = 0;
    u32 sum = 0;
    u32 total;
    u32 cum;
    int i, found;

    if (v6 <= 0) return -1;
    do {
        do {
            rec += 6;
        } while (m[1056 + AT(s, rec)[0]] == m[1314]);
        sum += AT(s, rec)[1];
        if (acnt >= 256) return -1;
        arr[acnt++] = rec;
        --v6;
    } while (v6);
    total = r32(m + 7632) + sum;
    w32(m + 7632, total);
    cum = 0;
    found = -1;
    for (i = 0; i < acnt; ++i) {
        if (AT(s, arr[i])[0] == sym) {
            found = i;
            break;
        }
        cum += AT(s, arr[i])[1];
    }
    if (found < 0) {
        u32 oldw = total - sum;
        if (oldw == 0) return -1;
        enc_interval(e, sum, oldw, total);
        if (e->fail) return -1;
        w32(m + 7624, sum);
        w32(m + 7628, total);
        {
            u32 v18 = (u32)m[1312];
            u32 v19 = (u32)AT(s, ctx)[0];
            u32 v20 = v19 - v18;
            u32 j;
            m[1312] = (u8)v19;
            for (j = 0; j < v20 && j < (u32)acnt; ++j)
                m[1056 + AT(s, arr[j])[0]] = m[1314];
        }
        w16(m + slot, (u16)((u32)r16(m + slot) + total));
        s->cur = 0;
        return 0;
    }
    {
        u32 fr = AT(s, arr[found])[1];
        enc_interval(e, cum, fr, total);
        if (e->fail) return -1;
        w32(m + 7628, cum + fr);
        w32(m + 7624, cum);
        if (m[slot + 3] == 1) {
            m[slot + 3] = 0;
            prob_adjust_see(s, slot);
        } else {
            m[slot + 3] = (u8)(m[slot + 3] - 1u);
        }
        s->cur = arr[found];
        AT(s, arr[found])[1] = (u8)(AT(s, arr[found])[1] + 4u);
        w16(AT(s, ctx) + 2, (u16)((u32)r16(AT(s, ctx) + 2) + 4u));
        if (AT(s, arr[found])[1] > 0x7Cu)
            rescale_ctx(s, ctx);
        m[1314] = (u8)(m[1314] + 1u);
        w32(m + 1048, r32(m + 1052));
        return 1;
    }
}

static int enc_byte(Ppm *s, PpmEnc *e, u8 sym)
{
    u8 *m = s->M;
    u32 ctx = s->root;
    int sel;
    if (AT(s, ctx)[0])
        sel = enc_list_select(s, ctx, sym, e);
    else
        sel = enc_single_select(s, ctx, sym, e);
    if (sel < 0) return 0;
    while (sel == 0) {
        u32 next;
        if (r32(AT(s, ctx) + 8) == 0) return 0;
        do {
            w32(m + 1044, r32(m + 1044) + 1u);
            next = r32(AT(s, ctx) + 8);
            if (!next) return 0;
            ctx = next;
        } while (AT(s, ctx)[0] == m[1312]);
        sel = enc_special_select(s, ctx, sym, e);
        if (sel < 0) return 0;
    }
    {
        u32 v24 = s->cur;
        if (r32(m + 1044) || r32(AT(s, v24) + 2) < s->p188) {
            if (update_symbol(s, ctx) == 0xFFFFFFFFu) return 0;
            if (!m[1314]) {
                m[1314] = 1;
                memset(m + 1056, 0, 0x100);
            }
        } else {
            s->root = r32(AT(s, v24) + 2);
        }
    }
    return 1;
}

/* Encode the PPMdJ end-of-stream escape (symbol -1 in WinRK's PPMdJ
 * compressor).  The root context contains the uniform alphabet, so escaping
 * at the root costs the 1-symbol escape interval and lets WinRK's decoder
 * drain the stream to its real EOF state instead of reading past the end. */
static int enc_eof(Ppm *s, PpmEnc *e)
{
    u8 *m = s->M;
    u32 ctx = s->root;
    int sel;
    if (AT(s, ctx)[0])
        sel = enc_list_select(s, ctx, -1, e);
    else
        sel = enc_single_select(s, ctx, -1, e);
    if (sel < 0) return 0;
    while (sel == 0) {
        u32 next;
        if (r32(AT(s, ctx) + 8) == 0) return 1;
        do {
            w32(m + 1044, r32(m + 1044) + 1u);
            next = r32(AT(s, ctx) + 8);
            if (!next) return 1;
            ctx = next;
        } while (AT(s, ctx)[0] == m[1312]);
        sel = enc_special_select(s, ctx, -1, e);
        if (sel < 0) return 0;
    }
    return 0;
}

typedef struct {
    u8 cls[256];
    u8 type[256];
    u8 map[256];
    u8 custom[256];
    u32 custom_count;
    PpmDict *dict;
    u8 buf[256];
    u32 word_count;
    u8 overflow;
    u8 last;
    u8 flags;
} EncTxt;

static void enc_txt_init(EncTxt *t, u8 flags, unsigned int outer,
                         const u8 *custom, u32 custom_count, PpmDict *dict)
{
    int c;
    memset(t, 0, sizeof(*t));
    t->flags = flags;
    t->custom_count = custom_count;
    t->dict = dict;
    if (custom_count) memcpy(t->custom, custom, (size_t)custom_count);
    txt_build_tables(txt_encoding_type(outer), t->type, t->map);
    for (c = 0; c < 256; ++c)
        t->cls[c] = (u8)((c == 39 || t->type[c] > 0u) ? 0 : 1);
    if (custom_count) {
        u32 k;
        for (k = 0; k < custom_count; ++k)
            t->cls[custom[k]] = 2;
    }
}

static int enc_txt_emit(EncTxt *t, Ppm *st, PpmEnc *e, u8 sym)
{
    (void)t;
    if (!st) {
        enc_put(e, sym);
        return !e->fail;
    }
    if (enc_byte(st, e, sym)) return 1;
    return 0;
}

static int enc_txt_word_collision(const EncTxt *t)
{
    u32 i;
    if (!(t->flags & 8u) || t->custom_count == 0u) return 0;
    for (i = 0; i < t->word_count; ++i) {
        u8 b = t->buf[i];
        if (t->cls[b] == 2u) return 1;
        if (t->type[b] != 0u && t->cls[t->map[b]] == 2u) return 1;
    }
    return 0;
}

static int enc_txt_flush_word(EncTxt *t, Ppm *st, PpmEnc *e, u8 a3)
{
    u32 v3 = t->word_count;
    u32 v56 = 0, v54 = 0, i;
    u8 ch;
    DictEntry *de;

    /* A custom charset range can overlap normal text-class letters.  In
     * that case the word encoder must not rely on case mapping or literal
     * word symbols that the decoder would reinterpret as custom charset
     * escapes/classes; emit this word as literal escaped bytes instead. */
    if (enc_txt_word_collision(t)) {
        for (i = 0; i < v3; ++i) {
            if (!enc_txt_emit(t, st, e, 17u)) return 0;
            if (!enc_txt_emit(t, st, e, t->buf[i])) return 0;
        }
        goto word_done;
    }

    for (i = 0; i < v3; ++i) {
        u8 ty = t->type[t->buf[i]];
        if (ty == 2u) ++v56;
        else if (ty == 1u) ++v54;
    }
    if (t->overflow
        || (v56 > 0u && v54 > 0u
            && (v56 != 1u || t->type[t->buf[0]] != 2u))) {
        int mixed = 0;
        for (i = 0; i < v3; ++i) {
            u8 ty = t->type[t->buf[i]];
            if (ty == 2u) {
                if (!mixed) {
                    if (!enc_txt_emit(t, st, e, 20u)) return 0;
                    mixed = 1;
                }
                if (!enc_txt_emit(t, st, e, t->map[t->buf[i]])) return 0;
            } else {
                if (ty == 1u && mixed) {
                    if (!enc_txt_emit(t, st, e, 20u)) return 0;
                    mixed = 0;
                }
                if (!enc_txt_emit(t, st, e, t->buf[i])) return 0;
            }
        }
    } else {
        if (v3 == 1u) {
            if (t->buf[0] == 'I') {
                t->buf[0] = 'i';
            } else if (t->buf[0] == 'i') {
                if (!enc_txt_emit(t, st, e, 18u)) return 0;
                if (t->flags & 4u) {
                    if (!enc_txt_emit(t, st, e, 32u)) return 0;
                }
            } else {
                goto LABEL34;
            }
        } else {
LABEL34:
            if (v54 || v56 <= 0u) {
                u8 v18 = t->last;
                if (v18 != '.' || v56) {
                    if (v56 == 1u && t->type[t->buf[0]] == 2u) {
                        if (v18 != '.') {
                            if (!enc_txt_emit(t, st, e, 18u)) return 0;
                            if (t->flags & 4u) {
                                if (!enc_txt_emit(t, st, e, 32u)) return 0;
                            }
                        }
                        t->buf[0] = t->map[t->buf[0]];
                    }
                } else if (t->type[t->buf[0]] == 1u) {
                    if (!enc_txt_emit(t, st, e, 18u)) return 0;
                    if (t->flags & 4u) {
                        if (!enc_txt_emit(t, st, e, 32u)) return 0;
                    }
                }
            } else {
                if (!enc_txt_emit(t, st, e, 19u)) return 0;
                if (t->flags & 4u) {
                    if (!enc_txt_emit(t, st, e, 32u)) return 0;
                }
                for (i = 0; i < v3; ++i) {
                    if (t->type[t->buf[i]] == 2u)
                        t->buf[i] = t->map[t->buf[i]];
                }
            }
        }
        de = 0;
        if ((t->flags & 8u) && t->dict && t->custom_count >= 128u)
            de = dict_lookup(t->dict, t->buf, v3);
        if (de) {
            u32 rank = de->rank;
            if (!enc_txt_emit(t, st, e, t->custom[de->cls])) return 0;
            if (de->cls == 0u) {
                if (rank >= 128u) return 0;
                ch = t->custom[t->custom_count - 1u - rank];
                if (!enc_txt_emit(t, st, e, ch)) return 0;
            } else if (de->cls == 1u) {
                if (rank >= 0x4000u) return 0;
                ch = t->custom[t->custom_count - 1u - (rank >> 7)];
                if (!enc_txt_emit(t, st, e, ch)) return 0;
                ch = t->custom[t->custom_count - 1u - (rank & 0x7Fu)];
                if (!enc_txt_emit(t, st, e, ch)) return 0;
            } else {
                if (rank >= 0x200000u) return 0;
                ch = t->custom[t->custom_count - 1u - (rank >> 14)];
                if (!enc_txt_emit(t, st, e, ch)) return 0;
                ch = t->custom[t->custom_count - 1u - ((rank >> 7) & 0x7Fu)];
                if (!enc_txt_emit(t, st, e, ch)) return 0;
                ch = t->custom[t->custom_count - 1u - (rank & 0x7Fu)];
                if (!enc_txt_emit(t, st, e, ch)) return 0;
            }
        } else {
            for (i = 0; i < v3; ++i) {
                if (!enc_txt_emit(t, st, e, t->buf[i])) return 0;
            }
        }
    }

word_done:
    ch = t->buf[t->word_count - 1u];
    if (ch != 32u && ch != 10u) t->last = ch;
    if ((t->flags & 2u) && txt_isspace_punct((int)a3)) {
        if (!enc_txt_emit(t, st, e, 32u)) return 0;
    }
    if (a3 != 32u && a3 != 10u) t->last = a3;
    if (t->cls[a3] > 1u || a3 == 17u || a3 == 18u || a3 == 19u || a3 == 20u) {
        if (!enc_txt_emit(t, st, e, 17u)) return 0;
    }
    if (!enc_txt_emit(t, st, e, a3)) return 0;
    t->word_count = 0;
    return 1;
}

static int enc_text_put(EncTxt *t, Ppm *st, PpmEnc *e, u8 a3)
{
    u32 v3 = t->word_count;
    int wordch;
    if (v3 >= 250u) t->overflow = 1;
    wordch = (t->cls[a3] == 0u) && !(a3 == 39u && v3 == 0u);
    if (t->overflow) {
        if (wordch) goto LABEL15;
    } else if (wordch) {
        if (v3 >= 256u) return 0;
        t->buf[v3] = a3;
        t->word_count = v3 + 1u;
        return 1;
    }
    t->overflow = 0;
LABEL15:
    if (v3) {
        if (v3 > 256u) return 0;
        return enc_txt_flush_word(t, st, e, a3);
    }
    if ((t->flags & 2u) && txt_isspace_punct((int)a3)) {
        if (!enc_txt_emit(t, st, e, 32u)) return 0;
    }
    if (a3 != 32u && a3 != 10u) t->last = a3;
    if (t->cls[a3] > 1u || a3 == 17u || a3 == 18u || a3 == 19u || a3 == 20u) {
        if (!enc_txt_emit(t, st, e, 17u)) return 0;
    }
    return enc_txt_emit(t, st, e, a3);
}

static void wr8(u8 **p, u8 v) { *(*p)++ = v; }
static void wr16le(u8 **p, u16 v) { *(*p)++ = (u8)v; *(*p)++ = (u8)(v >> 8); }
static void wr32le(u8 **p, u32 v)
{
    *(*p)++ = (u8)v; *(*p)++ = (u8)(v >> 8);
    *(*p)++ = (u8)(v >> 16); *(*p)++ = (u8)(v >> 24);
}

/* ---------------- side-channel formatting fragment planner ---------------- */

typedef struct {
    u8 *p;
    u32 len;
    u32 cap;
} TfBuf;

typedef struct {
    u32 *p;
    u32 len;
    u32 cap;
} TfU32Buf;

static void tf_buf_init(TfBuf *b)
{
    b->p = 0; b->len = 0; b->cap = 0;
}

static void tf_buf_free(TfBuf *b)
{
    if (b->p) free(b->p);
    b->p = 0; b->len = 0; b->cap = 0;
}

static int tf_buf_reserve(TfBuf *b, u32 add)
{
    u32 need, cap;
    u8 *np;
    if (add > 0xFFFFFFFFu - b->len) return 0;
    need = b->len + add;
    if (need <= b->cap) return 1;
    cap = b->cap ? b->cap : 64u;
    while (cap < need) {
        if (cap > 0x7FFFFFFFu) { cap = need; break; }
        cap *= 2u;
    }
    np = (u8 *)realloc(b->p, (size_t)cap);
    if (!np) return 0;
    b->p = np;
    b->cap = cap;
    return 1;
}

static int tf_buf_put(TfBuf *b, u8 v)
{
    if (!tf_buf_reserve(b, 1u)) return 0;
    b->p[b->len++] = v;
    return 1;
}

static int tf_buf_putn(TfBuf *b, const u8 *src, u32 n)
{
    if (!n) return 1;
    if (!tf_buf_reserve(b, n)) return 0;
    memcpy(b->p + b->len, src, (size_t)n);
    b->len += n;
    return 1;
}

static void tf_u32_init(TfU32Buf *b)
{
    b->p = 0; b->len = 0; b->cap = 0;
}

static void tf_u32_free(TfU32Buf *b)
{
    if (b->p) free(b->p);
    b->p = 0; b->len = 0; b->cap = 0;
}

static int tf_u32_put(TfU32Buf *b, u32 v)
{
    u32 cap;
    u32 *np;
    if (b->len == 0xFFFFFFFFu) return 0;
    if (b->len == b->cap) {
        cap = b->cap ? b->cap : 32u;
        if (cap > 0x3FFFFFFFu) return 0;
        cap *= 2u;
        np = (u32 *)realloc(b->p, (size_t)cap * sizeof(u32));
        if (!np) return 0;
        b->p = np;
        b->cap = cap;
    }
    b->p[b->len++] = v;
    return 1;
}

typedef struct {
    TfBuf *text;
    TfBuf *side_a;
    TfBuf *side_b;
    TfBuf *side_ar;
    TfBuf *descs;
    TfU32Buf *f4;
    TfU32Buf *f8;
    TfU32Buf *fc;
    TfU32Buf *f10;
    TfU32Buf *out_lens;
} TfPlanOut;

typedef struct {
    TfBuf out;
    u32 low;
    u32 range;
    int fail;
} ArEnc;

static void ar_e_init(ArEnc *e)
{
    tf_buf_init(&e->out);
    e->low = 0u;
    e->range = 0xFFFFFFFFu;
    e->fail = 0;
}

static void ar_e_free(ArEnc *e)
{
    tf_buf_free(&e->out);
}

static void ar_e_put(ArEnc *e, u8 b)
{
    if (e->fail) return;
    if (!tf_buf_put(&e->out, b)) e->fail = 1;
}

static void ar_e_normalize(ArEnc *e)
{
    for (;;) {
        if ((e->low ^ (e->low + e->range)) >= 0x1000000u) {
            if (e->range >= 0x10000u) break;
            e->range = (0u - e->low) & 0xFFFFu;
            if (e->range == 0u) { e->fail = 1; return; }
        }
        ar_e_put(e, (u8)(e->low >> 24));
        if (e->fail) return;
        e->low <<= 8;
        e->range <<= 8;
    }
}

static void ar_e_bit(ArEnc *e, int bit, u32 bits, u32 threshold)
{
    u32 unit, total;
    if (e->fail) return;
    total = 1u << bits;
    if (threshold == 0u || threshold >= total) { e->fail = 1; return; }
    unit = e->range >> bits;
    if (unit == 0u) { e->fail = 1; return; }
    if (bit) {
        e->low += threshold * unit;
        e->range = unit * (total - threshold);
    } else {
        e->range = threshold * unit;
    }
    if (e->range == 0u) { e->fail = 1; return; }
    ar_e_normalize(e);
}

static void ar_e_flush(ArEnc *e)
{
    int i;
    if (e->fail) return;
    for (i = 0; i < 4; ++i) {
        ar_e_put(e, (u8)(e->low >> 24));
        e->low <<= 8;
    }
}

static int ar_e_lap(ArEnc *e, LapModel *m, u32 sym)
{
    u32 v = 0;
    if (sym >= 256u) return 0;
    while (v < sym) {
        ar_e_bit(e, 0, 12u, (u32)m->e[v].freq);
        if (e->fail) return 0;
        lap_update_zero(&m->e[v]);
        ++v;
    }
    ar_e_bit(e, 1, 12u, (u32)m->e[v].freq);
    if (e->fail) return 0;
    lap_update_one(&m->e[v]);
    return 1;
}

static int ar_e_bitm(ArEnc *e, BitModel *m, int bit)
{
    u32 total = 1u << m->bits;
    ar_e_bit(e, bit, m->bits, (u32)m->freq);
    if (e->fail) return 0;
    if (bit)
        m->freq = (u16)((u32)m->freq - ((u32)m->freq >> m->rate));
    else
        m->freq = (u16)((u32)m->freq
                        + ((total - (u32)m->freq) >> m->rate));
    return 1;
}

static u32 tf_long_anchor(const u8 *block, u32 block_len)
{
    u32 v43 = 67u;
    int v46 = 0;
    u32 ch;
    if (v43 >= block_len) v43 = block_len - 1u;
    while (v43) {
        ch = block[v43];
        if (ch == 32u || ch == 10u) break;
        --v43;
    }
    for (;;) {
        ch = block[v43];
        if (ch == 32u || ch == 10u) {
            v46 = 0;
        } else if (!v46) {
            ++v43;
            break;
        }
        if (v43) {
            --v43;
            continue;
        }
        break;
    }
    return v43;
}

static int tf_encode_long_regular(ArEnc *ae, const u8 *line, u32 len)
{
    u8 block[256];
    LapModel m107, m106;
    u32 anchor, v87;
    if (len > 255u) return 0;
    memcpy(block, line, (size_t)len);
    block[len] = 10u;
    anchor = tf_long_anchor(block, len + 1u);
    if (anchor > len) return 0;
    v87 = len - anchor;
    lap_init(&m107, 0);
    lap_init(&m106, 0);
    if (!ar_e_lap(ae, &m107, 0u)) return 0;
    if (!ar_e_lap(ae, &m106, v87)) return 0;
    return 1;
}

static int tf_encode_long_2(ArEnc *ae)
{
    LapModel m107;
    BitModel bm;
    lap_init(&m107, 0);
    bitm_init(&bm, 0);
    if (!ar_e_lap(ae, &m107, 2u)) return 0;
    if (!ar_e_bitm(ae, &bm, 0)) return 0;
    return 1;
}

static u32 tf_leading_spaces(const u8 *p, u32 n)
{
    u32 i = 0;
    while (i < n && p[i] == 32u) ++i;
    return i;
}

static int tf_commit_fragment(TfPlanOut *o, TfBuf *frag_main, TfBuf *frag_sb,
                              u32 out_len, u32 lf_count,
                              const u8 *ar_data, u32 ar_len)
{
    u32 f4len, i;
    if (ar_data && ar_len) {
        if (!tf_buf_putn(o->side_ar, ar_data, ar_len)) return 0;
        f4len = ar_len;
    } else {
        for (i = 0; i < 4u; ++i) {
            if (!tf_buf_put(o->side_ar, 0u)) return 0;
        }
        f4len = 4u;
    }
    if (!tf_buf_putn(o->text, frag_main->p, frag_main->len)) return 0;
    /* One extra text symbol is consumed and discarded when a fragment
     * finishes through the short raw-text path. */
    if (!tf_buf_put(o->text, 0u)) return 0;
    for (i = 0; i < lf_count; ++i) {
        if (!tf_buf_put(o->side_a, (u8)'0')) return 0;
    }
    if (!tf_buf_putn(o->side_b, frag_sb->p, frag_sb->len)) return 0;
    if (!tf_buf_put(o->descs, 0x80u)) return 0;
    if (!tf_u32_put(o->f4, f4len)) return 0;
    if (!tf_u32_put(o->f8, lf_count)) return 0;
    if (!tf_u32_put(o->fc, frag_sb->len)) return 0;
    if (!tf_u32_put(o->f10, frag_main->len)) return 0;
    if (!tf_u32_put(o->out_lens, out_len)) return 0;
    frag_main->len = 0;
    frag_sb->len = 0;
    return 1;
}

static int tf_flush_pending(TfPlanOut *o, TfBuf *pm, TfBuf *psb,
                            u32 *out_len, u32 *lf_count, u32 *prev_len,
                            int *has_lines, int *has_data)
{
    if (!*has_data) return 1;
    if (!tf_commit_fragment(o, pm, psb, *out_len, *lf_count, 0, 0))
        return 0;
    *out_len = 0;
    *lf_count = 0;
    *prev_len = 0;
    *has_lines = 0;
    *has_data = 0;
    return 1;
}

int winrk_text_format_plan_build(const unsigned char *in, unsigned int inlen,
                                 WinrkTextFormatPlan *out)
{
    TfBuf text, side_a, side_b, side_ar, descs, pending_main, pending_sb;
    TfU32Buf f4, f8, fc, f10, out_lens;
    TfPlanOut po;
    ArEnc ae;
    u32 pos = 0, pending_out = 0, pending_lf = 0, pending_prev = 0;
    int pending_lines = 0, pending_has = 0;
    int ok = 0;

    if (!out) return 0;
    memset(out, 0, sizeof(*out));
    if (!in && inlen != 0u) return 0;

    tf_buf_init(&text);
    tf_buf_init(&side_a);
    tf_buf_init(&side_b);
    tf_buf_init(&side_ar);
    tf_buf_init(&descs);
    tf_buf_init(&pending_main);
    tf_buf_init(&pending_sb);
    tf_u32_init(&f4);
    tf_u32_init(&f8);
    tf_u32_init(&fc);
    tf_u32_init(&f10);
    tf_u32_init(&out_lens);
    memset(&ae, 0, sizeof(ae));
    po.text = &text;
    po.side_a = &side_a;
    po.side_b = &side_b;
    po.side_ar = &side_ar;
    po.descs = &descs;
    po.f4 = &f4;
    po.f8 = &f8;
    po.fc = &fc;
    po.f10 = &f10;
    po.out_lens = &out_lens;

    while (pos < inlen) {
        u32 line_end = pos;
        u32 line_len;
        const u8 *line;
        int has_lf;

        while (line_end < inlen && in[line_end] != 10u) ++line_end;
        has_lf = (line_end < inlen) ? 1 : 0;
        line_len = line_end - pos;
        line = in + pos;

        if (has_lf) {
            if (line_len <= 57u) {
                u32 indent = tf_leading_spaces(line, line_len);
                u32 rem = line_len - indent;
                u32 main_len;
                const u8 *main_ptr;
                int read_sb = 0;
                u32 sbval = 0;

                if (!pending_lines) {
                    main_len = line_len;
                    main_ptr = line;
                } else if (pending_prev >= 10u && line_len > 0u && rem > 0u) {
                    read_sb = 1;
                    sbval = indent;
                    main_len = rem;
                    main_ptr = line + indent;
                } else {
                    main_len = line_len;
                    main_ptr = line;
                }
                if (pending_has &&
                    pending_main.len + main_len + 1u > 240u) {
                    if (!tf_flush_pending(&po, &pending_main, &pending_sb,
                                          &pending_out, &pending_lf,
                                          &pending_prev, &pending_lines,
                                          &pending_has))
                        goto plan_done;
                    read_sb = 0;
                    sbval = 0;
                    main_len = line_len;
                    main_ptr = line;
                }
                if (main_len &&
                    !tf_buf_putn(&pending_main, main_ptr, main_len))
                    goto plan_done;
                if (!tf_buf_put(&pending_main, 10u)) goto plan_done;
                if (read_sb && !tf_buf_put(&pending_sb, (u8)sbval))
                    goto plan_done;
                ++pending_lf;
                pending_out += line_len + 1u;
                pending_prev = main_len;
                pending_lines = 1;
                pending_has = 1;
            } else if (line_len <= 66u) {
                if (!tf_flush_pending(&po, &pending_main, &pending_sb,
                                      &pending_out, &pending_lf,
                                      &pending_prev, &pending_lines,
                                      &pending_has))
                    goto plan_done;
                if (line_len &&
                    !tf_buf_putn(&pending_main, line, line_len))
                    goto plan_done;
                if (!tf_buf_put(&pending_main, 10u)) goto plan_done;
                pending_out = line_len + 1u;
                pending_lf = 1u;
                pending_lines = 1;
                pending_has = 1;
                if (!tf_commit_fragment(&po, &pending_main, &pending_sb,
                                        pending_out, pending_lf, 0, 0))
                    goto plan_done;
                pending_out = 0;
                pending_lf = 0;
                pending_prev = 0;
                pending_lines = 0;
                pending_has = 0;
            } else if (line_len <= 255u) {
                if (!tf_flush_pending(&po, &pending_main, &pending_sb,
                                      &pending_out, &pending_lf,
                                      &pending_prev, &pending_lines,
                                      &pending_has))
                    goto plan_done;
                ar_e_init(&ae);
                if (!tf_encode_long_regular(&ae, line, line_len)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                ar_e_flush(&ae);
                if (ae.fail || !ae.out.p || ae.out.len < 4u) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                if (!tf_buf_putn(&pending_main, line, line_len) ||
                    !tf_buf_put(&pending_main, 10u)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                pending_out = line_len + 1u;
                pending_lf = 1u;
                if (!tf_commit_fragment(&po, &pending_main, &pending_sb,
                                        pending_out, pending_lf,
                                        ae.out.p, ae.out.len)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                ar_e_free(&ae);
                pending_out = 0;
                pending_lf = 0;
                pending_prev = 0;
                pending_lines = 0;
                pending_has = 0;
            } else {
                u32 prefix_len = line_len - 255u;
                if (!tf_flush_pending(&po, &pending_main, &pending_sb,
                                      &pending_out, &pending_lf,
                                      &pending_prev, &pending_lines,
                                      &pending_has))
                    goto plan_done;
                /* Prefix bytes are emitted without EOL via the arithmetic
                 * v32==2 path (when long enough to enter that branch). */
                if (prefix_len >= 67u) {
                    ar_e_init(&ae);
                    if (!tf_encode_long_2(&ae)) {
                        ar_e_free(&ae);
                        goto plan_done;
                    }
                    ar_e_flush(&ae);
                    if (ae.fail || !ae.out.p || ae.out.len < 4u) {
                        ar_e_free(&ae);
                        goto plan_done;
                    }
                    if (!tf_buf_putn(&pending_main, line, prefix_len)) {
                        ar_e_free(&ae);
                        goto plan_done;
                    }
                    pending_out = prefix_len;
                    pending_lf = 0;
                    if (!tf_commit_fragment(&po, &pending_main, &pending_sb,
                                            pending_out, pending_lf,
                                            ae.out.p, ae.out.len)) {
                        ar_e_free(&ae);
                        goto plan_done;
                    }
                    ar_e_free(&ae);
                } else {
                    if (!tf_buf_putn(&pending_main, line, prefix_len))
                        goto plan_done;
                    pending_out = prefix_len;
                    pending_lf = 0;
                    if (!tf_commit_fragment(&po, &pending_main, &pending_sb,
                                            pending_out, pending_lf, 0, 0))
                        goto plan_done;
                }
                pending_out = 0;
                pending_lf = 0;
                pending_prev = 0;
                pending_lines = 0;
                pending_has = 0;
                line += prefix_len;
                ar_e_init(&ae);
                if (!tf_encode_long_regular(&ae, line, 255u)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                ar_e_flush(&ae);
                if (ae.fail || !ae.out.p || ae.out.len < 4u) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                if (!tf_buf_putn(&pending_main, line, 255u) ||
                    !tf_buf_put(&pending_main, 10u)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                pending_out = 256u;
                pending_lf = 1u;
                if (!tf_commit_fragment(&po, &pending_main, &pending_sb,
                                        pending_out, pending_lf,
                                        ae.out.p, ae.out.len)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                ar_e_free(&ae);
                pending_out = 0;
                pending_lf = 0;
                pending_prev = 0;
                pending_lines = 0;
                pending_has = 0;
            }
            pos = line_end + 1u;
        } else {
            u32 indent = tf_leading_spaces(line, line_len);
            u32 rem = line_len - indent;
            int strip = (indent > 0u && indent <= 255u && rem <= 66u) ? 1 : 0;
            if (strip || line_len <= 66u) {
                u32 main_len = strip ? rem : line_len;
                const u8 *main_ptr = strip ? line + indent : line;
                if (pending_has &&
                    pending_main.len + main_len > 240u) {
                    if (!tf_flush_pending(&po, &pending_main, &pending_sb,
                                          &pending_out, &pending_lf,
                                          &pending_prev, &pending_lines,
                                          &pending_has))
                        goto plan_done;
                }
                if (main_len &&
                    !tf_buf_putn(&pending_main, main_ptr, main_len))
                    goto plan_done;
                if (strip && !tf_buf_put(&pending_sb, (u8)indent))
                    goto plan_done;
                pending_out += line_len;
                pending_has = 1;
            } else {
                if (!tf_flush_pending(&po, &pending_main, &pending_sb,
                                      &pending_out, &pending_lf,
                                      &pending_prev, &pending_lines,
                                      &pending_has))
                    goto plan_done;
                ar_e_init(&ae);
                if (!tf_encode_long_2(&ae)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                ar_e_flush(&ae);
                if (ae.fail || !ae.out.p || ae.out.len < 4u) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                if (line_len &&
                    !tf_buf_putn(&pending_main, line, line_len)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                pending_out = line_len;
                pending_lf = 0;
                if (!tf_commit_fragment(&po, &pending_main, &pending_sb,
                                        pending_out, pending_lf,
                                        ae.out.p, ae.out.len)) {
                    ar_e_free(&ae);
                    goto plan_done;
                }
                ar_e_free(&ae);
                pending_out = 0;
                pending_lf = 0;
                pending_prev = 0;
                pending_lines = 0;
                pending_has = 0;
            }
            pos = line_end;
        }
    }

    if (!tf_flush_pending(&po, &pending_main, &pending_sb, &pending_out,
                          &pending_lf, &pending_prev, &pending_lines,
                          &pending_has))
        goto plan_done;

    {
        u32 i, sum = 0;
        for (i = 0; i < out_lens.len; ++i) {
            if (out_lens.p[i] > 0xFFFFFFFFu - sum) goto plan_done;
            sum += out_lens.p[i];
        }
        if (sum != inlen) goto plan_done;
    }

    out->descs = descs.p;
    out->f4 = f4.p;
    out->f8 = f8.p;
    out->fc = fc.p;
    out->f10 = f10.p;
    out->out_lens = out_lens.p;
    out->side_ar = side_ar.p;
    out->side_ar_len = side_ar.len;
    out->main_text = text.p;
    out->main_text_len = text.len;
    out->side_a = side_a.p;
    out->side_a_len = side_a.len;
    out->side_b = side_b.p;
    out->side_b_len = side_b.len;
    out->frag_count = descs.len;
    descs.p = 0;
    f4.p = 0; f8.p = 0; fc.p = 0; f10.p = 0; out_lens.p = 0;
    side_ar.p = 0;
    text.p = 0; side_a.p = 0; side_b.p = 0;
    ok = 1;

plan_done:
    tf_buf_free(&pending_main);
    tf_buf_free(&pending_sb);
    tf_buf_free(&text);
    tf_buf_free(&side_a);
    tf_buf_free(&side_b);
    tf_buf_free(&side_ar);
    tf_buf_free(&descs);
    tf_u32_free(&f4);
    tf_u32_free(&f8);
    tf_u32_free(&fc);
    tf_u32_free(&f10);
    tf_u32_free(&out_lens);
    return ok;
}

void winrk_text_format_plan_free(WinrkTextFormatPlan *p)
{
    if (!p) return;
    if (p->descs) free(p->descs);
    if (p->f4) free(p->f4);
    if (p->f8) free(p->f8);
    if (p->fc) free(p->fc);
    if (p->f10) free(p->f10);
    if (p->out_lens) free(p->out_lens);
    if (p->side_ar) free(p->side_ar);
    if (p->main_text) free(p->main_text);
    if (p->side_a) free(p->side_a);
    if (p->side_b) free(p->side_b);
    memset(p, 0, sizeof(*p));
}

/* Transform raw bytes into WinRK text-handler token bytes using the same
 * flags/custom-charset/dictionary setup as ppmd_text_compress, but without
 * committing to a model codec.  Used by legacy wrapper creation (methods
 * 0, 1, 3, 4) and other codecs that need the text stream representation. */
unsigned char *winrk_text_encode_tokens(const unsigned char *in,
                                        unsigned int inlen,
                                        unsigned int outer,
                                        unsigned int flags,
                                        const unsigned char *custom,
                                        unsigned int custom_count,
                                        unsigned int *outlen)
{
    EncTxt et;
    PpmEnc e;
    PpmDict *dict = 0;
    u32 i;

    if (outlen) *outlen = 0;
    if (!in && inlen != 0) return 0;
    if (flags & 8u) {
        if (outer < 2u || outer > 4u) return 0;
        dict = dict_get((int)outer - 2);
        if (!dict) return 0;
    }
    memset(&e, 0, sizeof(e));
    e.low = 0;
    e.range = 0xFFFFFFFFu;
    enc_txt_init(&et, (u8)flags, outer, custom, custom_count, dict);
    for (i = 0; i < inlen; ++i) {
        if (!enc_text_put(&et, 0, &e, in[i])) {
            if (e.buf) free(e.buf);
            return 0;
        }
    }
    if (!enc_text_put(&et, 0, &e, 10u) || e.fail) {
        if (e.buf) free(e.buf);
        return 0;
    }
    if (!e.buf) {
        e.buf = (u8 *)malloc(1);
        if (!e.buf) return 0;
    }
    if (outlen) *outlen = e.len;
    return e.buf;
}

static int ppmd_encode_raw_aux(const u8 *data, u32 len,
                               u32 mem_mb, int order,
                               u8 **out, u32 *outlen)
{
    Ppm st;
    PpmEnc enc;
    u32 i;
    *out = 0;
    *outlen = 0;
    if (len == 0u) return 1;
    memset(&st, 0, sizeof(st));
    memset(&enc, 0, sizeof(enc));
    if (!model_init(&st, mem_mb << 20, order)) return 0;
    w32(st.M + 7604, 0);
    w32(st.M + 7608, 0xFFFFFFFFu);
    w32(st.M + 7612, 0);
    model_start(&st);
    enc.s = &st;
    enc.low = 0;
    enc.range = 0xFFFFFFFFu;
    for (i = 0; i < len; ++i) {
        if (!enc_byte(&st, &enc, data[i])) {
            if (enc.buf) free(enc.buf);
            ppmd_free(&st);
            return 0;
        }
    }
    if (!enc_eof(&st, &enc)) {
        if (enc.buf) free(enc.buf);
        ppmd_free(&st);
        return 0;
    }
    enc_flush(&enc);
    ppmd_free(&st);
    if (enc.fail || !enc.buf) {
        if (enc.buf) free(enc.buf);
        return 0;
    }
    *out = enc.buf;
    *outlen = enc.len;
    return 1;
}

static unsigned char *ppmd_text_compress_impl(const unsigned char *in,
                                     unsigned int inlen,
                                     unsigned int memory_mb,
                                     unsigned int order_req,
                                     unsigned int outer,
                                     const unsigned char *custom_in,
                                     unsigned int custom_in_count,
                                     const unsigned char *range_meta_in,
                                     unsigned int range_meta_len_in,
                                     int range_open_end_in,
                                     int side_channel,
                                     unsigned int **out_chunk_sizes,
                                     unsigned int *out_chunk_count,
                                     unsigned int *outlen)
{
    Ppm st;
    PpmEnc enc;
    EncTxt et;
    PpmDict *dict = 0;
    WinrkTextFormatPlan plan;
    u8 custom_buf[256];
    u8 local_meta[2];
    const u8 *custom = 0;
    u32 custom_count = 0;
    const u8 *range_meta = 0;
    u32 range_meta_len = 0;
    int range_open_end = 0;
    u8 flags;
    u8 *payload = 0;
    u8 *aux_a = 0;
    u8 *aux_b = 0;
    u32 aux_a_len = 0;
    u32 aux_b_len = 0;
    u32 ar_off;
    const u8 *text_data;
    u32 text_len;
    u8 *wp;
    u32 i;
    u32 frag_count;
    u32 cap;
    u32 meta_bytes;
    u32 stream_len;
    u32 mem_mb = memory_mb;
    int order = (int)order_req;
    u32 header16;
    u32 *chunk_sizes = 0;
    int plan_built = 0;
    int st_init = 0;
    int ok = 0;

    if (out_chunk_sizes) *out_chunk_sizes = 0;
    if (out_chunk_count) *out_chunk_count = 0;
    if (!outlen) return 0;
    *outlen = 0;
    if (!in && inlen != 0) return 0;
    if (outer < 2u || outer > 4u) return 0;
    if (mem_mb < 1u || mem_mb > 1024u) return 0;
    if (order < 1 || order > 16) return 0;

    memset(&st, 0, sizeof(st));
    memset(&enc, 0, sizeof(enc));
    memset(&plan, 0, sizeof(plan));

    flags = 0x02u;
    if (custom_in_count != 0u || range_meta_len_in != 0u) {
        if (custom_in_count > 256u || !range_meta_in ||
            range_meta_len_in == 0u)
            return 0;
        dict = dict_get((int)outer - 2);
        if (!dict || !dict->loaded) return 0;
        if (custom_in_count != 0u)
            memcpy(custom_buf, custom_in, (size_t)custom_in_count);
        custom = custom_buf;
        custom_count = custom_in_count;
        range_meta = range_meta_in;
        range_meta_len = range_meta_len_in;
        range_open_end = range_open_end_in ? 1 : 0;
        flags = 0x0Au; /* custom charset + dictionary, raw text branch */
    } else {
        dict = dict_get((int)outer - 2);
        if (dict && dict->loaded) {
            flags = 0x0Au; /* custom charset + dictionary, raw text branch */
            custom_count = 128u;
            for (i = 0; i < 128u; ++i) custom_buf[i] = (u8)(0x80u + i);
            custom = custom_buf;
            local_meta[0] = 0x80u;
            local_meta[1] = 0x00u;
            range_meta = local_meta;
            range_meta_len = 2u;
            range_open_end = 1;
        } else {
            dict = 0;
        }
    }
    if (side_channel) flags |= 1u;

    if (side_channel) {
        if (!winrk_text_format_plan_build(in, inlen, &plan)) return 0;
        plan_built = 1;
        text_data = plan.main_text;
        text_len = plan.main_text_len;
    } else {
        text_data = in;
        text_len = inlen;
    }

    if (!model_init(&st, mem_mb << 20, order)) return 0;
    st_init = 1;
    w32(st.M + 7604, 0);
    w32(st.M + 7608, 0xFFFFFFFFu);
    w32(st.M + 7612, 0);
    model_start(&st);
    enc.s = &st;
    enc.low = 0;
    enc.range = 0xFFFFFFFFu;

    enc_txt_init(&et, flags, outer, custom, custom_count, dict);
    for (i = 0; i < text_len; ++i) {
        if (!enc_text_put(&et, &st, &enc, text_data[i])) goto fail_all;
    }
    /* WinRK's text compressors flush any trailing word with a newline and
       then terminate the PPMd stream with an EOF escape. */
    if (!enc_text_put(&et, &st, &enc, 10u)) goto fail_all;
    if (!enc_eof(&st, &enc)) goto fail_all;
    enc_flush(&enc);
    ppmd_free(&st);
    st_init = 0;
    if (enc.fail || !enc.buf) goto fail_all;
    stream_len = enc.len;

    if (side_channel) {
        if (!ppmd_encode_raw_aux(plan.side_a, plan.side_a_len,
                                 mem_mb, order, &aux_a, &aux_a_len))
            goto fail_all;
        if (!ppmd_encode_raw_aux(plan.side_b, plan.side_b_len,
                                 mem_mb, order, &aux_b, &aux_b_len))
            goto fail_all;
    }

    meta_bytes = 0;
    if (flags & 8u) {
        meta_bytes = range_meta_len + (range_open_end ? 0u : 1u);
        if (range_meta_len == 0u ||
            range_meta_len > 0xFFFFFFFFu - (range_open_end ? 0u : 1u)) {
            goto fail_all;
        }
    }
    frag_count = side_channel ? (u32)plan.frag_count : 1u;

    header16 = (u32)((order - 1) << 10) | (mem_mb - 1u);
    if (side_channel) {
        u32 total = 10u;
        if (meta_bytes > 0xFFFFFFFFu - total) goto fail_all;
        total += meta_bytes;
        if (frag_count > (0xFFFFFFFFu - total) / 17u) goto fail_all;
        total += frag_count * 17u;
        if (plan.side_ar_len > 0xFFFFFFFFu - total) goto fail_all;
        total += plan.side_ar_len;
        if (8u > 0xFFFFFFFFu - total) goto fail_all;
        total += 8u;
        if (aux_a_len > 0xFFFFFFFFu - total) goto fail_all;
        total += aux_a_len;
        if (aux_b_len > 0xFFFFFFFFu - total) goto fail_all;
        total += aux_b_len;
        if (stream_len > 0xFFFFFFFFu - total) goto fail_all;
        total += stream_len;
        cap = total;
    } else {
        if (stream_len > 0xFFFFFFFFu - 64u - meta_bytes) goto fail_all;
        cap = stream_len + 64u + meta_bytes;
    }

    payload = (u8 *)malloc((size_t)cap);
    if (!payload) goto fail_all;
    wp = payload;
    wr16le(&wp, (u16)outer);         /* outer block type: 2/3/4 text */
    wr8(&wp, 14u);                   /* inner method 14 */
    wr16le(&wp, (u16)header16);      /* memory/order packed header */
    wr8(&wp, flags);
    wr32le(&wp, frag_count);
    if (side_channel) {
        for (i = 0; i < frag_count; ++i) wr8(&wp, plan.descs[i]);
        if (flags & 8u) {
            if (meta_bytes) {
                if (range_meta_len) {
                    memcpy(wp, range_meta, (size_t)range_meta_len);
                    wp += range_meta_len;
                }
                if (!range_open_end) *wp++ = 0u;
            }
        }
        ar_off = 0;
        for (i = 0; i < frag_count; ++i) {
            u32 f4len = plan.f4[i];
            wr32le(&wp, f4len);
            wr32le(&wp, plan.f8[i]);
            wr32le(&wp, plan.fc[i]);
            wr32le(&wp, plan.f10[i]);
            if (f4len) {
                if (f4len > plan.side_ar_len - ar_off) goto fail_all;
                memcpy(wp, plan.side_ar + ar_off, (size_t)f4len);
                wp += f4len;
                ar_off += f4len;
            }
        }
        wr32le(&wp, plan.side_a_len);
        wr32le(&wp, plan.side_b_len);
        if (aux_a_len) {
            memcpy(wp, aux_a, (size_t)aux_a_len);
            wp += aux_a_len;
        }
        if (aux_b_len) {
            memcpy(wp, aux_b, (size_t)aux_b_len);
            wp += aux_b_len;
        }
        if (stream_len) {
            memcpy(wp, enc.buf, (size_t)stream_len);
            wp += stream_len;
        }
    } else {
        wr8(&wp, 0x00u);             /* kind 0, uncompressed fragment flag */
        if (flags & 8u) {
            if (range_meta_len) {
                memcpy(wp, range_meta, (size_t)range_meta_len);
                wp += range_meta_len;
            }
            if (!range_open_end) *wp++ = 0u;
        }
        if ((u32)(wp - payload) + stream_len > cap) goto fail_all;
        memcpy(wp, enc.buf, (size_t)stream_len);
        wp += stream_len;
    }
    *outlen = (unsigned int)(wp - payload);
    if (side_channel && frag_count != 0u && out_chunk_sizes && out_chunk_count) {
        chunk_sizes = (u32 *)malloc((size_t)frag_count * sizeof(u32));
        if (!chunk_sizes) goto fail_all;
        for (i = 0; i < frag_count; ++i)
            chunk_sizes[i] = plan.out_lens[i];
        *out_chunk_sizes = chunk_sizes;
        *out_chunk_count = frag_count;
        chunk_sizes = 0;
    }
    ok = 1;

fail_all:
    if (chunk_sizes) free(chunk_sizes);
    if (plan_built) winrk_text_format_plan_free(&plan);
    if (st_init) ppmd_free(&st);
    if (enc.buf) free(enc.buf);
    if (aux_a) free(aux_a);
    if (aux_b) free(aux_b);
    if (!ok && payload) free(payload);
    if (!ok && outlen) *outlen = 0;
    return ok ? payload : 0;
}

unsigned char *ppmd_text_compress_ex(const unsigned char *in,
                                     unsigned int inlen,
                                     unsigned int memory_mb,
                                     unsigned int order_req,
                                     unsigned int outer,
                                     const unsigned char *custom_in,
                                     unsigned int custom_in_count,
                                     const unsigned char *range_meta_in,
                                     unsigned int range_meta_len_in,
                                     int range_open_end_in,
                                     unsigned int *outlen)
{
    return ppmd_text_compress_impl(in, inlen, memory_mb, order_req, outer,
                                   custom_in, custom_in_count,
                                   range_meta_in, range_meta_len_in,
                                   range_open_end_in, 0, 0, 0, outlen);
}

unsigned char *ppmd_text_compress_side_ex(const unsigned char *in,
                                     unsigned int inlen,
                                     unsigned int memory_mb,
                                     unsigned int order_req,
                                     unsigned int outer,
                                     const unsigned char *custom_in,
                                     unsigned int custom_in_count,
                                     const unsigned char *range_meta_in,
                                     unsigned int range_meta_len_in,
                                     int range_open_end_in,
                                     unsigned int **out_chunk_sizes,
                                     unsigned int *out_chunk_count,
                                     unsigned int *outlen)
{
    return ppmd_text_compress_impl(in, inlen, memory_mb, order_req, outer,
                                   custom_in, custom_in_count,
                                   range_meta_in, range_meta_len_in,
                                   range_open_end_in, 1,
                                   out_chunk_sizes, out_chunk_count, outlen);
}

unsigned char *ppmd_text_compress(const unsigned char *in, unsigned int inlen,
                                  unsigned int *outlen)
{
    return ppmd_text_compress_ex(in, inlen, 20u, 12u, 2u,
                                 0, 0, 0, 0, 1, outlen);
}
