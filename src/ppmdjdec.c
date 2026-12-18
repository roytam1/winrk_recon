#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
            /* restart stub */
            return 0xFFFFFFFFu;
        }
        AT(s, s->p184)[0] = (u8)v6;
        {
            u32 v27 = s->p184 + 1;
            u32 v28 = v27; /* offset; original = ptr - base +1 */
            s->p184 = v27;
            if (v27 >= s->p188) return 0xFFFFFFFFu;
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
                                    if (!v33) return 0xFFFFFFFFu;
                                    w32(AT(s, v19) + 4, v33);
                                }
                                v35 = (u32)r16(AT(s, v19) + 2) + ((u32)m[776 + v30] >> 3);
                            } else {
                                u32 v36 = alloc_large(s, 1);
                                u32 v37, v38, v39;
                                if (!v36) return 0xFFFFFFFFu;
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
            return 0xFFFFFFFFu;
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
        i32 den = (i32)v32 - (i32)v34 - (i32)v29;
        u32 v22 = 2;
        if (den != 0) {
            i32 num = (i32)v29 * (i32)totalcur
                    - ((i32)v32 - (i32)v34) * (i32)freq0cur
                    + (i32)v32 - (i32)v34 - (i32)v29 - 1;
            if (num > 0 && den > 0) v22 = (u32)num / (u32)den;
            else if (num < 0 && den < 0) v22 = (u32)num / (u32)den;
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
    u8 *m = s->M;
    u32 v2 = s->root;
    int v25 = 0;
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

/* ---- TextDecoderBase 421D9A minimal port (flags&8 == 0) ---- */
typedef struct {
    u8 cls[256];
    u8 type[256];
    u8 map[256];
    u8 buf[256];
    u32 count;
    u32 pos;
    u8 last;
    u8 flags;
    int pending;
    u32 counter;
} Txt;

static void txt_init(Txt *t, u8 flags)
{
    int c;
    memset(t, 0, sizeof(*t));
    t->flags = flags;
    t->pending = -1;
    for (c = 0; c < 256; ++c) {
        int ty = 0;
        if (c >= 'A' && c <= 'Z') ty = 2;
        else if (c >= 'a' && c <= 'z') ty = 1;
        t->type[c] = (u8)ty;
        t->map[c] = (u8)c;
        t->cls[c] = (c == 39 || ty > 0) ? 0 : 1;
    }
    for (c = 'A'; c <= 'Z'; ++c) t->map[c] = (u8)(c + 32);
    for (c = 'a'; c <= 'z'; ++c) t->map[c] = (u8)(c - 32);
    t->cls[0] = 2;
}

static u8 txt_toupper(Txt *t, u8 c)
{
    if (t->type[c] == 1) return t->map[c];
    return c;
}

static int txt_isspace_punct(int c)
{
    return c == '.' || c == ',' || c == '?' || c == '!' || c == ';' || c == ':';
}

static int text_next(Txt *t, Ppm *p)
{
    int v7;
    int v10, v11;
    u32 v27;
    int v25;
    u32 v26;
    int v28;
    t->counter++;
    if (t->count) {
        u32 v6 = t->pos++;
        v7 = t->buf[v6];
        if (v6 + 1 == t->count) t->count = 0;
        goto LABEL72;
    }
    if (t->pending == -1) {
        int b = decode_byte(p);
        if (b < 0) return -1;
        v7 = b;
    } else {
        v7 = t->pending;
        t->pending = -1;
    }
    if (v7 == 17) {
        int b = decode_byte(p);
        if (b < 0) return -1;
        v7 = b;
        goto LABEL72;
    }
    if (v7 == 39 || t->cls[v7] == 1) {
        if (v7 == 20) { v10 = 1; goto LABEL19; }
        if (v7 != 18 && v7 != 19) goto LABEL72;
    }
    {
        int v9 = (v7 == 20);
        if (v7 != 20) v9 = (v7 == 19);
        if (v9) { v10 = 1; goto LABEL19; }
    }
    v10 = 0;
LABEL19:
    v11 = v10;
    t->count = 0;
    if (t->cls[v7] && t->cls[v7] != 2) {
        int b = decode_byte(p);
        if (b < 0) return -1;
        t->pending = b;
    } else {
        t->pending = v7;
    }
    while (t->count < 250) {
        int v12 = t->pending;
        if (v12 < 0) return -1;
        if (v12 == 20) {
            v11 = !v11;
            goto LABEL51;
        }
        if (t->cls[v12]) break;
        if (v11) {
            t->buf[t->count++] = txt_toupper(t, (u8)v12);
        } else {
            t->buf[t->count++] = (u8)v12;
        }
LABEL51:
        {
            int b = decode_byte(p);
            if (b < 0) return -1;
            t->pending = b;
        }
    }
    v27 = t->count;
    v25 = 1;
    v26 = 0;
    if (t->count) {
        while (v25) {
            v28 = t->buf[v26++];
            v25 = (t->type[v28] != 2);
            if (v26 >= t->count) goto LABEL55;
        }
        goto LABEL63;
    }
LABEL55:
    if (v25) {
        if (t->last == '.') {
            if (v7 == 18) goto LABEL63;
        } else if (v7 != 18) {
            goto LABEL63;
        }
        t->buf[0] = txt_toupper(t, t->buf[0]);
    }
LABEL63:
    if (v27 == 1) {
        u8 c = t->buf[0];
        if (c == 105 || c == 73) {
            t->buf[0] = (u8)(v7 == 18 ? 105 : 73);
        }
    }
    v7 = t->buf[0];
    t->pos = 1;
    if (v27 <= 1) t->count = 0;
LABEL72:
    if (v7 == 32 && (t->flags & 2)) {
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
    if (frag_count > 4096u) return 0;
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

    /* Optional custom character-set ranges (flags bit 8) */
    if (flags & 8u) {
        u32 cnt;
        for (cnt = 0; cnt < 256u; ++cnt) {
            u32 b1;
            if (!rd_u8(payload, len, &pos, &b1)) goto fail;
            if (b1) {
                u32 b2;
                if (!rd_u8(payload, len, &pos, &b2)) goto fail;
                if (!b2) break;
            }
        }
        /* dictionary is not available in this standalone module */
        if (frag_count == 0) { /* no-op */ }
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

        /* Each auxiliary stream creates a temporary PPMd decoder, reads
           stream_count[] bytes, then is drained to EOF by its destructor.
           The shared rkFileDataSource is advanced by the consumed byte count. */
        for (si = 0; si < 2u; ++si) {
            u32 cnt = stream_count[si];
            if (cnt) {
                Ppm tmp;
                u32 k;
                u8 *tmp_out = 0;
                if (!ppmd_init(&tmp, payload + pos, len - pos, mem_bytes, order))
                    goto fail;
                if (si == 1u) {
                    tmp_out = (u8 *)malloc((size_t)cnt);
                    if (!tmp_out) { ppmd_free(&tmp); goto fail; }
                }
                for (k = 0; k < cnt; ++k) {
                    int c = decode_byte(&tmp);
                    if (si == 1u) tmp_out[k] = (u8)(c < 0 ? 0 : c);
                    if (c < 0) break;
                }
                while (!tmp.eof) {
                    int c = decode_byte(&tmp);
                    if (c < 0) break;
                }
                if (tmp.src_pos > len - pos) {
                    if (tmp_out) free(tmp_out);
                    ppmd_free(&tmp);
                    goto fail;
                }
                pos += tmp.src_pos;
                if (tmp_out) free(tmp_out);
                ppmd_free(&tmp);
            }
        }
        main_pos = pos;
    }

    if (main_pos >= len) goto fail;
    if (!ppmd_init(&main_dec, payload + main_pos, len - main_pos, mem_bytes, order))
        goto fail;
    main_ok = 1;

    txt_init(&txt, (u8)flags);
    if (frag_count) {
        for (i = 0; i < frag_count; ++i)
            txt.cls[frags[i].kind] = 2;
    } else {
        txt.cls[0] = 2;
    }

    for (i = 0; i < outlen; ++i) {
        int c = text_next(&txt, &main_dec);
        if (c < 0) goto fail;
        out[i] = (u8)c;
    }

    ppmd_free(&main_dec);
    if (frags) free(frags);
    return 1;

fail:
    if (main_ok) ppmd_free(&main_dec);
    if (frags) free(frags);
    return 0;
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
            e->range = (-e->low) & 0x7FFFu;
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

static int enc_list_select(Ppm *s, u32 ctx, u8 sym, PpmEnc *e)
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

static int enc_single_select(Ppm *s, u32 ctx, u8 sym, PpmEnc *e)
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

static int enc_special_select(Ppm *s, u32 ctx, u8 sym, PpmEnc *e)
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

static void wr8(u8 **p, u8 v) { *(*p)++ = v; }
static void wr16le(u8 **p, u16 v) { *(*p)++ = (u8)v; *(*p)++ = (u8)(v >> 8); }
static void wr32le(u8 **p, u32 v)
{
    *(*p)++ = (u8)v; *(*p)++ = (u8)(v >> 8);
    *(*p)++ = (u8)(v >> 16); *(*p)++ = (u8)(v >> 24);
}

unsigned char *ppmd_text_compress(const unsigned char *in, unsigned int inlen,
                                  unsigned int *outlen)
{
    Ppm st;
    PpmEnc enc;
    u8 *payload = 0;
    u8 *wp;
    u32 i;
    u32 cap;
    u32 mem_mb = 20u;
    int order = 12;
    u32 header16;

    if (!outlen) return 0;
    *outlen = 0;
    if (!in && inlen != 0) return 0;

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

    /* Encode as escaped literals: 0x11, byte.  The text layer expands each
       pair back to the literal byte; flags bit 2 punctuation handling sees
       the following 0x11 rather than punctuation. */
    for (i = 0; i < inlen; ++i) {
        if (!enc_byte(&st, &enc, 0x11u) || !enc_byte(&st, &enc, in[i])) {
            if (enc.buf) free(enc.buf);
            ppmd_free(&st);
            return 0;
        }
    }
    if (!enc_byte(&st, &enc, 0x11u)) {
        if (enc.buf) free(enc.buf);
        ppmd_free(&st);
        return 0;
    }
    enc_flush(&enc);
    ppmd_free(&st);
    if (enc.fail || !enc.buf || enc.len > 0xFFFFFFFFu - 64u) {
        if (enc.buf) free(enc.buf);
        return 0;
    }

    header16 = (u32)((order - 1) << 10) | (mem_mb - 1u);
    cap = enc.len + 64u;
    payload = (u8 *)malloc((size_t)cap);
    if (!payload) { free(enc.buf); return 0; }
    wp = payload;
    wr16le(&wp, 2u);                 /* outer block type 2 */
    wr8(&wp, 14u);                   /* inner method 14 */
    wr16le(&wp, (u16)header16);      /* 20MB, order 12 -> 2c 13 */
    wr8(&wp, 3u);                    /* flags: fragments + punctuation */
    wr32le(&wp, 1u);                 /* one fragment */
    wr8(&wp, 0x80u);                 /* kind 0, compressed flag */
    wr32le(&wp, 4u);                 /* fragment field +4 */
    wr32le(&wp, 0u);                 /* fragment field +8 */
    wr32le(&wp, 1u);                 /* fragment field +c */
    wr32le(&wp, inlen);              /* fragment field +10: output size */
    wr8(&wp, 0x1Fu);                 /* side-channel header copied from stream */
    wr8(&wp, 0xFFu);
    wr8(&wp, 0xF8u);
    wr8(&wp, 0x00u);
    wr32le(&wp, 0u);                 /* auxiliary stream count 1 */
    wr32le(&wp, 0u);                 /* auxiliary stream count 2 */
    if ((u32)(wp - payload) + enc.len > cap) {
        free(payload); free(enc.buf); return 0;
    }
    memcpy(wp, enc.buf, enc.len);
    wp += enc.len;
    *outlen = (unsigned int)(wp - payload);
    free(enc.buf);
    return payload;
}
