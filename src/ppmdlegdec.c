#include <stdlib.h>
#include <string.h>
#include "ppmdlegdec.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef signed int i32;

/* Address space layout used by the ported model code.  All internal
   "pointers" are u32 offsets in one flat arena. */
#define A_BASE    0x00001000u   /* PPMDBase object */
#define OBJ_SIZE  0x00A679E0u
#define A_SMALL   0x00C00000u   /* small C++-object substitutes */
#define A_SMALL_SZ 0x00800000u
#define A_HEAP    0x02000000u   /* model heap memory starts here */

typedef struct {
    u32 code;
    u32 low;
    u32 range;
} Arith;

struct PpmdLegDec {
    u8 *mem;
    u32 mem_size;
    const u8 *src;
    u32 src_len;
    u32 src_pos;
    int error;
    u32 small_next;
    u32 heap_total;
    Arith ad;

    /* Encoder mode state (ppmdleg_enc_*). */
    int enc;
    int enc_want;
    u8 *enc_out;
    u32 enc_out_len;
    u32 enc_out_cap;
    int enc_out_err;
};

/* ---- little-endian arena access ---- */
static u8 rd8(PpmdLegDec *s, u32 a)
{
    if (a >= s->mem_size) { s->error = 1; return 0; }
    return s->mem[a];
}
static u16 rd16(PpmdLegDec *s, u32 a)
{
    if (a + 1u >= s->mem_size) { s->error = 1; return 0; }
    return (u16)((u16)s->mem[a] | ((u16)s->mem[a + 1u] << 8));
}
static u32 rd32(PpmdLegDec *s, u32 a)
{
    if (a + 3u >= s->mem_size) { s->error = 1; return 0; }
    return (u32)s->mem[a] | ((u32)s->mem[a + 1u] << 8)
         | ((u32)s->mem[a + 2u] << 16) | ((u32)s->mem[a + 3u] << 24);
}
static void wr8(PpmdLegDec *s, u32 a, u8 v)
{
    if (a >= s->mem_size) { s->error = 1; return; }
    s->mem[a] = v;
}
static void wr16(PpmdLegDec *s, u32 a, u16 v)
{
    if (a + 1u >= s->mem_size) { s->error = 1; return; }
    s->mem[a] = (u8)v;
    s->mem[a + 1u] = (u8)(v >> 8);
}
static void wr32(PpmdLegDec *s, u32 a, u32 v)
{
    if (a + 3u >= s->mem_size) { s->error = 1; return; }
    s->mem[a] = (u8)v;
    s->mem[a + 1u] = (u8)(v >> 8);
    s->mem[a + 2u] = (u8)(v >> 16);
    s->mem[a + 3u] = (u8)(v >> 24);
}

/* ---- constant lookup tables from WinRK114.exe ---- */
static const u16 g_logtab[512] = {
    65535, 0, 2048, 3246, 4096, 4755, 5294, 5749, 6144, 6492, 6803, 7085, 7342, 7579, 7797, 8001,
    8192, 8371, 8540, 8700, 8851, 8995, 9133, 9264, 9390, 9511, 9627, 9738, 9845, 9949, 10049, 10146,
    10240, 10331, 10419, 10505, 10588, 10669, 10748, 10825, 10899, 10972, 11043, 11113, 11181, 11247, 11312, 11376,
    11438, 11499, 11559, 11617, 11675, 11731, 11786, 11840, 11893, 11946, 11997, 12048, 12097, 12146, 12194, 12241,
    12288, 12334, 12379, 12423, 12467, 12510, 12553, 12595, 12636, 12677, 12717, 12757, 12796, 12834, 12873, 12910,
    12947, 12984, 13020, 13056, 13091, 13126, 13161, 13195, 13229, 13262, 13295, 13328, 13360, 13392, 13424, 13455,
    13486, 13517, 13547, 13577, 13607, 13636, 13665, 13694, 13723, 13751, 13779, 13807, 13834, 13861, 13888, 13915,
    13941, 13968, 13994, 14020, 14045, 14071, 14096, 14121, 14145, 14170, 14194, 14218, 14242, 14266, 14289, 14313,
    14336, 14359, 14382, 14404, 14427, 14449, 14471, 14493, 14515, 14537, 14558, 14580, 14601, 14622, 14643, 14663,
    14684, 14704, 14725, 14745, 14765, 14785, 14805, 14824, 14844, 14863, 14882, 14902, 14921, 14939, 14958, 14977,
    14995, 15014, 15032, 15050, 15068, 15086, 15104, 15122, 15139, 15157, 15174, 15192, 15209, 15226, 15243, 15260,
    15277, 15294, 15310, 15327, 15343, 15360, 15376, 15392, 15408, 15424, 15440, 15456, 15472, 15487, 15503, 15519,
    15534, 15549, 15565, 15580, 15595, 15610, 15625, 15640, 15655, 15669, 15684, 15699, 15713, 15728, 15742, 15756,
    15771, 15785, 15799, 15813, 15827, 15841, 15855, 15868, 15882, 15896, 15909, 15923, 15936, 15950, 15963, 15976,
    15989, 16003, 16016, 16029, 16042, 16055, 16068, 16080, 16093, 16106, 16119, 16131, 16144, 16156, 16169, 16181,
    16193, 16206, 16218, 16230, 16242, 16254, 16266, 16278, 16290, 16302, 16314, 16326, 16337, 16349, 16361, 16372,
    16384, 16396, 16407, 16418, 16430, 16441, 16452, 16464, 16475, 16486, 16497, 16508, 16519, 16530, 16541, 16552,
    16563, 16574, 16585, 16596, 16606, 16617, 16628, 16638, 16649, 16659, 16670, 16680, 16691, 16701, 16711, 16722,
    16732, 16742, 16752, 16763, 16773, 16783, 16793, 16803, 16813, 16823, 16833, 16843, 16853, 16862, 16872, 16882,
    16892, 16901, 16911, 16921, 16930, 16940, 16950, 16959, 16969, 16978, 16987, 16997, 17006, 17015, 17025, 17034,
    17043, 17053, 17062, 17071, 17080, 17089, 17098, 17107, 17116, 17125, 17134, 17143, 17152, 17161, 17170, 17179,
    17187, 17196, 17205, 17214, 17222, 17231, 17240, 17248, 17257, 17266, 17274, 17283, 17291, 17300, 17308, 17317,
    17325, 17333, 17342, 17350, 17358, 17367, 17375, 17383, 17391, 17400, 17408, 17416, 17424, 17432, 17440, 17448,
    17456, 17464, 17472, 17480, 17488, 17496, 17504, 17512, 17520, 17528, 17535, 17543, 17551, 17559, 17567, 17574,
    17582, 17590, 17597, 17605, 17613, 17620, 17628, 17635, 17643, 17650, 17658, 17665, 17673, 17680, 17688, 17695,
    17703, 17710, 17717, 17725, 17732, 17739, 17747, 17754, 17761, 17768, 17776, 17783, 17790, 17797, 17804, 17811,
    17819, 17826, 17833, 17840, 17847, 17854, 17861, 17868, 17875, 17882, 17889, 17896, 17903, 17909, 17916, 17923,
    17930, 17937, 17944, 17950, 17957, 17964, 17971, 17978, 17984, 17991, 17998, 18004, 18011, 18018, 18024, 18031,
    18037, 18044, 18051, 18057, 18064, 18070, 18077, 18083, 18090, 18096, 18103, 18109, 18116, 18122, 18128, 18135,
    18141, 18148, 18154, 18160, 18167, 18173, 18179, 18185, 18192, 18198, 18204, 18210, 18217, 18223, 18229, 18235,
    18241, 18247, 18254, 18260, 18266, 18272, 18278, 18284, 18290, 18296, 18302, 18308, 18314, 18320, 18326, 18332,
    18338, 18344, 18350, 18356, 18362, 18368, 18374, 18380, 18385, 18391, 18397, 18403, 18409, 18415, 18420, 18426,
};
static const u8 g_ctx060[256] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1,
    1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 1,
    1, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 0,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
    3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3,
};
static const u8 g_ctxf60[256] = {
    0, 1, 1, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
    4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4, 4,
};
static const u16 g_tab160[256] = {
    8, 16, 24, 32, 32, 40, 48, 56, 56, 64, 72, 80, 80, 88, 96, 104,
    104, 112, 120, 128, 128, 136, 144, 152, 152, 160, 168, 176, 176, 184, 192, 200,
    200, 208, 216, 224, 224, 232, 240, 248, 248, 256, 264, 272, 272, 280, 288, 296,
    296, 304, 312, 320, 320, 328, 336, 344, 344, 352, 360, 368, 368, 376, 384, 392,
    392, 400, 408, 416, 416, 424, 432, 440, 440, 448, 456, 464, 464, 472, 480, 488,
    488, 496, 504, 512, 512, 520, 528, 536, 536, 544, 552, 560, 560, 568, 576, 584,
    584, 592, 600, 608, 608, 616, 624, 632, 632, 640, 648, 656, 656, 664, 672, 680,
    680, 688, 696, 704, 704, 712, 720, 728, 728, 736, 744, 752, 752, 760, 768, 776,
    776, 784, 792, 800, 800, 808, 816, 824, 824, 832, 840, 848, 848, 856, 864, 872,
    872, 880, 888, 896, 896, 904, 912, 920, 920, 928, 936, 944, 944, 952, 960, 968,
    968, 976, 984, 992, 992, 1000, 1008, 1016, 1016, 1024, 1032, 1040, 1040, 1048, 1056, 1064,
    1064, 1072, 1080, 1088, 1088, 1096, 1104, 1112, 1112, 1120, 1128, 1136, 1136, 1144, 1152, 1160,
    1160, 1168, 1176, 1184, 1184, 1192, 1200, 1208, 1208, 1216, 1224, 1232, 1232, 1240, 1248, 1256,
    1256, 1264, 1272, 1280, 1280, 1288, 1296, 1304, 1304, 1312, 1320, 1328, 1328, 1336, 1344, 1352,
    1352, 1360, 1368, 1376, 1376, 1384, 1392, 1400, 1400, 1408, 1416, 1424, 1424, 1432, 1440, 1448,
    1448, 1456, 1464, 1472, 1472, 1480, 1488, 1496, 1496, 1504, 1512, 1520, 1520, 1528, 1536, 1544,
};
static const u16 g_tab360[256] = {
    4, 6, 8, 12, 12, 14, 16, 20, 20, 22, 24, 28, 28, 30, 32, 36,
    36, 38, 40, 44, 44, 46, 48, 52, 52, 54, 56, 60, 60, 62, 64, 68,
    68, 70, 72, 76, 76, 78, 80, 84, 84, 86, 88, 92, 92, 94, 96, 100,
    100, 102, 104, 108, 108, 110, 112, 116, 116, 118, 120, 124, 124, 126, 128, 132,
    132, 134, 136, 140, 140, 142, 144, 148, 148, 150, 152, 156, 156, 158, 160, 164,
    164, 166, 168, 172, 172, 174, 176, 180, 180, 182, 184, 188, 188, 190, 192, 196,
    196, 198, 200, 204, 204, 206, 208, 212, 212, 214, 216, 220, 220, 222, 224, 228,
    228, 230, 232, 236, 236, 238, 240, 244, 244, 246, 248, 252, 252, 254, 256, 260,
    260, 262, 264, 268, 268, 270, 272, 276, 276, 278, 280, 284, 284, 286, 288, 292,
    292, 294, 296, 300, 300, 302, 304, 308, 308, 310, 312, 316, 316, 318, 320, 324,
    324, 326, 328, 332, 332, 334, 336, 340, 340, 342, 344, 348, 348, 350, 352, 356,
    356, 358, 360, 364, 364, 366, 368, 372, 372, 374, 376, 380, 380, 382, 384, 388,
    388, 390, 392, 396, 396, 398, 400, 404, 404, 406, 408, 412, 412, 414, 416, 420,
    420, 422, 424, 428, 428, 430, 432, 436, 436, 438, 440, 444, 444, 446, 448, 452,
    452, 454, 456, 460, 460, 462, 464, 468, 468, 470, 472, 476, 476, 478, 480, 484,
    484, 486, 488, 492, 492, 494, 496, 500, 500, 502, 504, 508, 508, 510, 512, 514,
};


/* ---- small object allocator (sub_457860 substitutes) ---- */
static u32 sm_alloc(PpmdLegDec *s, u32 n)
{
    u32 a;
    if (n == 0u) n = 1u;
    a = (s->small_next + 7u) & ~7u;
    if (a > A_HEAP || n > A_HEAP - a) { s->error = 1; return 0; }
    s->small_next = a + n;
    memset(s->mem + a, 0, (size_t)n);
    return a;
}

/* ---- arithmetic decoder (ArithmeticDecoder.cpp) ---- */
static int ad_byte(PpmdLegDec *s)
{
    if (s->src_pos >= s->src_len) { s->error = 1; return 0; }
    return (int)s->src[s->src_pos++];
}

static void ad_norm(PpmdLegDec *s)
{
    for (;;) {
        u32 lo = s->ad.low;
        u32 rng = s->ad.range;
        if ((lo ^ (lo + rng)) < 0x1000000u) {
            /* fall through to read */
        } else {
            if (rng >= 0x10000u) return;
            s->ad.range = (u32)(-(i32)lo) & 0xFFFFu;
        }
        {
            int b = ad_byte(s);
            u32 c = s->ad.code;
            s->ad.range <<= 8;
            s->ad.low <<= 8;
            s->ad.code = (c << 8) | (u32)(u8)b;
        }
    }
}

static int arith_decode_split(PpmdLegDec *s, u32 a2, u32 a3)
{
    u32 unit = s->ad.range / (a2 + a3);
    u32 low0 = s->ad.low;
    u32 v6 = a2 * unit;
    u32 diff = s->ad.code - low0;
    s->ad.range = unit;
    if (diff >= v6) {
        s->ad.low = v6 + low0;
        s->ad.range = a3 * unit;
        ad_norm(s);
        return 1;
    }
    s->ad.range = v6;
    ad_norm(s);
    return 0;
}

static int arith_decode_thresh(PpmdLegDec *s, u32 a2, int bits)
{
    u32 rng, v4, v5, low0;
    s->ad.range >>= bits;
    v4 = s->ad.range;
    v5 = a2 * v4;
    low0 = s->ad.low;
    if (s->ad.code - low0 >= v5) {
        s->ad.low = v5 + low0;
        s->ad.range = v4 * ((1u << bits) - a2);
        ad_norm(s);
        return 1;
    }
    s->ad.range = v5;
    ad_norm(s);
    return 0;
}

static u32 arith_uniform(PpmdLegDec *s, u32 n)
{
    u32 unit;
    u32 v;
    if (!n || n > 0x10000u) { s->error = 1; return 0; }
    unit = s->ad.range / n;
    v = s->ad.code - s->ad.low;
    s->ad.range = unit;
    return v / unit;
}

static void arith_uniform_update(PpmdLegDec *s, u32 idx, u32 total)
{
    u32 rng = s->ad.range;
    (void)total;
    s->ad.low += idx * rng;
    s->ad.range = rng; /* frequency argument in original is always 1 */
    ad_norm(s);
}

static void arith_init(PpmdLegDec *s)
{
    u32 v = 0;
    int i;
    s->ad.low = 0;
    s->ad.range = 0xFFFFFFFFu;
    for (i = 0; i < 4; ++i)
        v = (v << 8) | (u32)(u8)ad_byte(s);
    s->ad.code = v;
}

/* ---- arithmetic encoder (mirror of the decoder above) ---- */
static void ae_put(PpmdLegDec *s, u8 b)
{
    if (s->enc_out_err) return;
    if (s->enc_out_len == s->enc_out_cap) {
        u32 nc = s->enc_out_cap ? s->enc_out_cap * 2u : 256u;
        u8 *nb = (u8 *)realloc(s->enc_out, (size_t)nc);
        if (!nb) { s->enc_out_err = 1; return; }
        s->enc_out = nb;
        s->enc_out_cap = nc;
    }
    s->enc_out[s->enc_out_len++] = b;
}

static void ae_norm(PpmdLegDec *s)
{
    for (;;) {
        u32 lo = s->ad.low;
        u32 rng = s->ad.range;
        if ((lo ^ (lo + rng)) < 0x1000000u) {
            /* need to emit a byte */
        } else {
            if (rng >= 0x10000u) return;
            s->ad.range = (u32)(-(i32)lo) & 0xFFFFu;
        }
        ae_put(s, (u8)(s->ad.low >> 24));
        s->ad.range <<= 8;
        s->ad.low <<= 8;
    }
}

static void arith_encode_split(PpmdLegDec *s, u32 a2, u32 a3, int bit)
{
    u32 unit = s->ad.range / (a2 + a3);
    if (bit) {
        s->ad.low += a2 * unit;
        s->ad.range = a3 * unit;
    } else {
        s->ad.range = a2 * unit;
    }
    ae_norm(s);
}

static void arith_encode_thresh(PpmdLegDec *s, u32 a2, int bits, int bit)
{
    s->ad.range >>= bits;
    if (bit) {
        s->ad.low += a2 * s->ad.range;
        s->ad.range = s->ad.range * ((1u << bits) - a2);
    } else {
        s->ad.range = a2 * s->ad.range;
    }
    ae_norm(s);
}

static void arith_encode_uniform(PpmdLegDec *s, u32 idx, u32 total)
{
    u32 unit;
    if (!total || total > 0x10000u) { s->error = 1; return; }
    unit = s->ad.range / total;
    if (idx >= total) { s->error = 1; return; }
    s->ad.low += idx * unit;
    s->ad.range = unit;
    ae_norm(s);
}

static int arith_choose_split(PpmdLegDec *s, u32 a2, u32 a3, int chosen)
{
    if (s->enc) {
        arith_encode_split(s, a2, a3, chosen);
        return chosen;
    }
    return arith_decode_split(s, a2, a3);
}

static int arith_choose_thresh(PpmdLegDec *s, u32 a2, int bits, int chosen)
{
    if (s->enc) {
        arith_encode_thresh(s, a2, bits, chosen);
        return chosen;
    }
    return (int)arith_decode_thresh(s, a2, bits);
}

/* ---- PPMHeap allocator (PPMHeap.cpp) ---- */
static int heap_coalesce(PpmdLegDec *s, u32 heap);

static u32 heap_alloc_size(PpmdLegDec *s, u32 heap, u32 size)
{
    u32 v2, v3, v4, v7, result, v11, v14, v18, v19, v20, v15;
    if ((i32)size <= 0) { s->error = 1; return 0; }
    v2 = rd32(s, heap + 0u);
    if (size > 8u * v2) { s->error = 1; return 0; }
    v3 = (size - 1u) / 8u;
    v4 = 8u * v3 + 8u;
    if (v3 >= v2) { s->error = 1; return 0; }
    v7 = rd32(s, heap + 28u);
    result = rd32(s, v7 + 4u * v3);
    if (result) {
        if (rd16(s, result + 2u) != (u16)v3) { s->error = 1; return 0; }
        wr32(s, v7 + 4u * v3, rd32(s, result + 4u));
        wr32(s, heap + 20u, rd32(s, heap + 20u) + v4);
        wr32(s, heap + 24u, rd32(s, heap + 24u) + 1u);
        return result;
    }
    v11 = rd32(s, heap + 12u);
    if (v11 <= v4 + rd32(s, heap + 16u)) {
        v14 = v3 + 1u;
        if (v14 < v2) {
            v15 = v7 + 4u * v14;
            if (v14 >= v2) { s->error = 1; return 0; }
            for (;;) {
                result = rd32(s, v15);
                if (result) break;
                ++v14;
                v15 += 4u;
                if (v14 >= v2) return 0;
            }
            wr32(s, v7 + 4u * v14, rd32(s, result + 4u));
            v18 = result + v4;
            v19 = 4u * (v14 - v3);
            v20 = rd32(s, v7 + v19 - 4u);
            wr16(s, v18 + 2u, (u16)(v14 - v3 - 1u));
            wr32(s, v18 + 4u, v20);
            wr16(s, v18, 0xFFFFu);
            wr32(s, v7 + v19 - 4u, v18);
            wr32(s, heap + 20u, rd32(s, heap + 20u) + v4);
            wr32(s, heap + 24u, rd32(s, heap + 24u) + 1u);
            return result;
        }
        return 0;
    } else {
        u32 v12, v13;
        wr32(s, heap + 20u, rd32(s, heap + 20u) + v4);
        v12 = rd32(s, heap + 4u);
        wr32(s, heap + 24u, rd32(s, heap + 24u) + 1u);
        v13 = v11 - v4;
        wr32(s, heap + 12u, v13);
        result = v12 + v13;
        return result;
    }
}

static int heap_coalesce(PpmdLegDec *s, u32 heap)
{
    i32 v2, v15;
    u32 v3, v4, result, v5, v6, v7, v8, v9, v14, v13, i, v11;
    v2 = (i32)rd32(s, heap + 0u) - 1;
    v15 = v2;
    if (v15 >= 0) {
        do {
            v3 = rd32(s, heap + 28u);
            v4 = rd32(s, v3 + 4u * (u32)v2);
            result = v3 + 4u * (u32)v2;
            wr32(s, result, 0);
            if (v4) {
                do {
                    v5 = rd32(s, v4 + 4u);
                    v6 = (u32)rd16(s, v4 + 2u) + 1u;
                    if ((i32)(v6 - 1u) == v2) {
                        v7 = v4 + 8u * v6;
                        if (rd16(s, v4 + 8u * v6) == 0xFFFFu) {
                            do {
                                v8 = rd16(s, v7 + 2u);
                                if (v8 == 0xFFFFu) break;
                                v9 = v8 + v6 + 1u;
                                if (v9 >= rd32(s, heap + 0u)) break;
                                v6 = v9;
                                wr16(s, v7 + 2u, 0xFFFFu);
                                v7 = v4 + 8u * v9;
                            } while (rd16(s, v4 + 8u * v9) == 0xFFFFu);
                            v2 = v15;
                        }
                        result = v6 - 1u;
                        wr16(s, v4 + 2u, (u16)result);
                        wr32(s, v4 + 4u, rd32(s, rd32(s, heap + 28u) + 4u * result));
                        wr32(s, rd32(s, heap + 28u) + 4u * result, v4);
                    }
                    v4 = v5;
                } while (v5);
            }
            v2 = --v15;
        } while (v2 >= 0);
    }
    for (i = rd32(s, heap + 0u) - 1u; ; --i) {
        if (i < 0x80000000u) { /* i>=0 */
            v11 = rd32(s, heap + 28u) + 4u * i;
            result = rd32(s, v11);
            wr32(s, v11, 0);
            if (result) {
                do {
                    v13 = rd32(s, result + 4u);
                    if (rd16(s, result + 2u) == (u16)i) {
                        v14 = rd32(s, heap + 12u);
                        if (v14 == result - rd32(s, heap + 4u)) {
                            wr32(s, heap + 12u, v14 + 8u * i + 8u);
                        } else {
                            wr32(s, result + 4u, rd32(s, rd32(s, heap + 28u) + 4u * i));
                            wr32(s, rd32(s, heap + 28u) + 4u * i, result);
                        }
                    }
                    result = v13;
                } while (v13);
            }
        }
        if (i == 0u) break;
    }
    wr32(s, heap + 32u, 100000u);
    return 0;
}

static int heap_free_block(PpmdLegDec *s, u32 heap, u32 ptr, u32 size)
{
    u32 v5, v6, v7, result, v9, v12, v13;
    if ((i32)size <= 0) { s->error = 1; return 0; }
    v5 = rd32(s, heap + 4u);
    v6 = rd32(s, heap + 12u);
    v7 = ptr;
    result = (size - 1u) / 8u;
    v9 = 8u * result + 8u;
    if (v6 == ptr - v5) {
        wr32(s, heap + 20u, rd32(s, heap + 20u) - v9);
        wr32(s, heap + 12u, v9 + v6);
    } else {
        if (ptr < v5 || ptr >= v5 + rd32(s, heap + 8u)) { s->error = 1; return 0; }
        if (result >= rd32(s, heap + 0u)) { s->error = 1; return 0; }
        wr32(s, heap + 20u, rd32(s, heap + 20u) - v9);
        v12 = rd32(s, rd32(s, heap + 28u) + 4u * result);
        wr16(s, v7 + 2u, (u16)result);
        wr32(s, v7 + 4u, v12);
        wr16(s, v7, 0xFFFFu);
        wr32(s, rd32(s, heap + 28u) + 4u * result, v7);
        wr32(s, heap + 24u, rd32(s, heap + 24u) - 1u);
        v13 = rd32(s, heap + 32u);
        wr32(s, heap + 32u, v13 - 1u);
        if (v13 == 1u)
            heap_coalesce(s, heap);
    }
    return 0;
}

/* heap manager at A_BASE+8 (mgr) */
static void heap_reset_entry(PpmdLegDec *s, u32 heap)
{
    u32 v4;
    wr32(s, heap + 12u, rd32(s, heap + 8u));
    wr32(s, heap + 16u, 0);
    wr32(s, heap + 20u, 0);
    wr32(s, heap + 24u, 0);
    wr32(s, heap + 32u, 100000u);
    v4 = rd32(s, heap + 28u);
    memset(s->mem + v4, 0, (size_t)(4u * rd32(s, heap + 0u)));
}

static void heap_reset_all(PpmdLegDec *s, u32 mgr)
{
    u32 i = 0, n = rd32(s, mgr + 8u);
    u32 arr = rd32(s, mgr + 12u);
    while (i < n) {
        heap_reset_entry(s, arr + 36u * i);
        ++i;
    }
}

static u32 heap_alloc(PpmdLegDec *s, u32 mgr, u32 size)
{
    i32 i;
    u32 arr = rd32(s, mgr + 12u);
    u32 n = rd32(s, mgr + 8u);
    for (i = (i32)n - 1; i >= 0; --i) {
        u32 r = heap_alloc_size(s, arr + 36u * (u32)i, size);
        if (r) return r;
        if (s->error) return 0;
    }
    return 0;
}

static void heap_rebuild_all(PpmdLegDec *s, u32 mgr)
{
    u32 i, n = rd32(s, mgr + 8u);
    u32 arr = rd32(s, mgr + 12u);
    for (i = 0; i < n; ++i)
        heap_coalesce(s, arr + 36u * i);
}

static u32 heap_stats_free(PpmdLegDec *s, u32 mgr)
{
    u32 i, n = rd32(s, mgr + 8u), arr = rd32(s, mgr + 12u), r = 0;
    for (i = 0; i < n; ++i) {
        u32 e = arr + 36u * i;
        r += rd32(s, e + 16u) + rd32(s, e + 20u);
    }
    return r;
}

static u32 heap_stats2(PpmdLegDec *s, u32 mgr)
{
    u32 i, n = rd32(s, mgr + 8u), arr = rd32(s, mgr + 12u), r = 0;
    for (i = 0; i < n; ++i) {
        u32 e = arr + 36u * i;
        r += (rd32(s, e + 8u) - rd32(s, e + 12u)) - rd32(s, e + 16u);
    }
    return r;
}

static void heap_free(PpmdLegDec *s, u32 mgr, u32 ptr, u32 size)
{
    i32 result;
    u32 arr = rd32(s, mgr + 12u);
    result = (i32)rd32(s, mgr + 8u) - 1;
    if (result >= 0) {
        u32 v5 = arr + 36u * (u32)result + 4u;
        for (;;) {
            if (ptr >= rd32(s, v5) && ptr < rd32(s, v5) + rd32(s, v5 + 4u)) {
                heap_free_block(s, arr + 36u * (u32)result, ptr, size);
                return;
            }
            --result;
            v5 -= 36u;
            if (result < 0) return;
        }
    }
}

/* heap manager init, replacing sub_50F8A0/50F590 */
static int heap_mgr_init(PpmdLegDec *s, u32 mgr, u32 total)
{
    u32 v4, num, arr, v10, off, i, max_units, fl;
    v4 = total;
    if (total > 0x10000000u) {
        v4 = total / 2u;
        if (total / 2u > 0x20000000u) v4 = 0x20000000u;
    }
    num = 1;
    if (total > v4)
        num = ((total - v4 - 1u) >> 27) + 2u;
    arr = sm_alloc(s, 36u * num);
    if (!arr) return 0;
    wr32(s, mgr + 8u, num);
    wr32(s, mgr + 12u, arr);
    v10 = total - (num << 27) + 0x8000000u;
    off = A_HEAP;
    /* first heap entry */
    max_units = (0x10000u + 15u) / 8u;
    wr32(s, arr + 0u, max_units);
    fl = sm_alloc(s, 4u * max_units);
    if (!fl) return 0;
    wr32(s, arr + 28u, fl);
    wr32(s, arr + 8u, v10);
    wr32(s, arr + 12u, v10);
    wr32(s, arr + 4u, off);
    wr32(s, arr + 16u, 0);
    wr32(s, arr + 20u, 0);
    wr32(s, arr + 24u, 0);
    wr32(s, arr + 32u, 100000u);
    memset(s->mem + fl, 0, (size_t)(4u * max_units));
    off += v10;
    for (i = 1; i < num; ++i) {
        u32 e = arr + 36u * i;
        wr32(s, e + 0u, max_units);
        fl = sm_alloc(s, 4u * max_units);
        if (!fl) return 0;
        wr32(s, e + 28u, fl);
        wr32(s, e + 8u, 0x8000000u);
        wr32(s, e + 4u, off);
        wr32(s, e + 12u, 0x8000000u);
        wr32(s, e + 16u, 0);
        wr32(s, e + 20u, 0);
        wr32(s, e + 24u, 0);
        wr32(s, e + 32u, 100000u);
        memset(s->mem + fl, 0, (size_t)(4u * max_units));
        off += 0x8000000u;
    }
    s->heap_total = total;
    return 1;
}

/* ---- PPMDBase helpers ---- */
static u32 logtab_498EA0(u32 a1)
{
    u32 v = a1, i = 0;
    while (v >= 512u) { v >>= 2; i += 4096u; }
    return i + (u32)g_logtab[v];
}

static u32 f_4A8500(PpmdLegDec *s, u32 a)
{
    u32 v1, v2;
    if (!rd16(s, a + 72u)) {
        v1 = rd32(s, a + 0u);
        if (v1) {
            if (rd8(s, v1 + 1u)) {
                wr16(s, a + 72u, rd16(s, v1 + 2u));
                v2 = 0;
                do {
                    wr16(s, a + 72u,
                         (u16)(rd16(s, a + 72u) - rd8(s, rd32(s, v1 + 4u) + 2u * v2)));
                    ++v2;
                } while (v2 <= (u32)rd8(s, rd32(s, a + 0u) + 1u));
            }
        }
    }
    return rd16(s, a + 72u);
}

static u32 f_4A8550(PpmdLegDec *s, u32 a, u32 a2)
{
    u32 result = rd16(s, a + 2u);
    u32 v3 = rd16(s, a + 0u);
    if (v3 + result > a2) {
        result = (result + 1u) >> 1;
        wr16(s, a, (u16)((v3 + 1u) >> 1));
        wr16(s, a + 2u, (u16)result);
    }
    return result;
}

static void f_4A8580(PpmdLegDec *s, u32 a, u32 a2)
{
    if (a2) {
        u32 v2 = rd32(s, a2 + 68u);
        if (v2 <= 514u) wr32(s, a2 + 68u, v2 + 1u);
        else wr32(s, a2 + 64u, rd32(s, a2 + 64u) - (rd32(s, a2 + 64u) >> 9));
    }
    if (rd32(s, a + 9722136u) < 32u) {
        u32 v3 = rd32(s, a + 9721092u);
        u32 v4;
        if (v3 <= 0x400u) wr32(s, a + 9721092u, v3 + 1u);
        else wr32(s, a + 9721088u, rd32(s, a + 9721088u) - (rd32(s, a + 9721088u) >> 10));
        v4 = rd32(s, a + 9721100u);
        if (v4 <= 0x10000u) wr32(s, a + 9721100u, v4 + 1u);
        else wr32(s, a + 9721096u, rd32(s, a + 9721096u) - (rd32(s, a + 9721096u) >> 16));
    }
}

static u32 f_4FCF60(PpmdLegDec *s, u32 a)
{
    u32 v1 = rd8(s, a + 1u);
    if (v1) return rd8(s, rd32(s, a + 4u) + 2u * v1 + 3u);
    return 32u;
}

static u32 f_4FCF80(PpmdLegDec *s, u32 a)
{
    i32 v1 = (i32)rd8(s, a + 1u);
    if (v1) {
        u32 v3, v2 = 0;
        u8 b;
        v3 = rd32(s, a + 4u);
        do {
            wr16(s, a + 2u, (u16)(rd16(s, a + 2u) - rd8(s, v3 + 2u * (u32)v1)));
            b = rd8(s, v3 + 2u * (u32)v1);
            wr8(s, v3 + 2u * (u32)v1, (u8)((b + 1u) >> 1));
            v3 = rd32(s, a + 4u);
            v2 += rd8(s, v3 + 2u * (u32)v1);
            --v1;
        } while (v1 >= 0);
        wr16(s, a + 2u, (u16)(v2 + ((rd16(s, a + 2u) + 1u) >> 1)));
    }
    return (u32)v1;
}

static u32 f_4FCFE0(PpmdLegDec *s, u32 a)
{
    i32 v2 = (i32)rd8(s, a + 1u);
    if (v2) {
        u32 v3 = 0, v4;
        u8 b;
        v4 = rd32(s, a + 4u);
        do {
            wr16(s, a + 2u, (u16)(rd16(s, a + 2u) - rd8(s, v4 + 2u * (u32)v2)));
            b = rd8(s, v4 + 2u * (u32)v2);
            wr8(s, v4 + 2u * (u32)v2, (u8)(b - (b >> 2)));
            v4 = rd32(s, a + 4u);
            v3 += rd8(s, v4 + 2u * (u32)v2);
            --v2;
        } while (v2 >= 0);
        v2 = (i32)((u32)v3 + rd16(s, a + 2u) - (rd16(s, a + 2u) >> 2));
        wr16(s, a + 2u, (u16)v2);
    }
    return (u32)v2 & 0xFFu;
}

static u32 f_4FD040(PpmdLegDec *s, u32 this_, u32 a2, u8 a3)
{
    wr32(s, this_ + 0u, 0);
    wr32(s, this_ + 36u, 0);
    wr32(s, this_ + 32u, 0);
    wr32(s, this_ + 28u, 0);
    wr32(s, this_ + 24u, 0);
    wr32(s, this_ + 20u, 0);
    wr32(s, this_ + 16u, 0);
    wr32(s, this_ + 44u, 0);
    wr32(s, this_ + 48u, 0);
    wr8(s, this_ + 52u, 0);
    wr8(s, this_ + 54u, 0);
    wr8(s, this_ + 55u, 0);
    wr8(s, this_ + 60u, 0);
    wr32(s, this_ + 8u, a2);
    wr32(s, this_ + 12u, 0xFFFFFFFFu);
    wr8(s, this_ + 40u, a3);
    wr8(s, this_ + 53u, 1);
    wr32(s, this_ + 56u, (u32)-33554432);
    wr32(s, this_ + 64u, 16u - a2);
    wr32(s, this_ + 68u, 5u);
    return this_;
}

static int f_4FD0A0(PpmdLegDec *s, u32 this_, u32 a2)
{
    u32 v2;
    if (!a2) return 0;
    v2 = rd32(s, this_ + 1080u);
    if (a2 < v2 || a2 > v2 + rd32(s, rd32(s, this_ + 20u) + 16u))
        return 1;
    return 0;
}

static u32 f_4FD120(PpmdLegDec *s, u32 a1, u32 a2, u8 a3)
{
    u32 v3 = rd8(s, a1 + 1u);
    i32 result = 0;
    (void)a3;
    if (v3 && a2) {
        if (a3) {
            u32 v5 = rd32(s, a1 + 4u);
            u16 v6 = rd16(s, v5 + 2u * a2);
            u32 v7 = v5 + (u32)(u16)(v3 < 256u ? g_tab360[v3] : 256u);
            u32 v8 = rd32(s, v7 + 4u * a2);
            result = (i32)a2;
            if ((i32)a2 > 0) {
                do {
                    u32 v9 = rd32(s, a1 + 4u);
                    int v10 = (u8)(v6 & 0xFFu) < rd8(s, v9 + 2u * (u32)result - 2u);
                    u32 v11 = v9 + 2u * (u32)result;
                    if (v10) break;
                    wr16(s, v11, rd16(s, v11 - 2u));
                    wr32(s, v7 + 4u * (u32)result, rd32(s, v7 + 4u * (u32)result - 4u));
                    --result;
                } while (result > 0);
            }
            wr16(s, rd32(s, a1 + 4u) + 2u * (u32)result, v6);
            wr32(s, v7 + 4u * (u32)result, v8);
        } else {
            u16 v12 = rd16(s, rd32(s, a1 + 4u) + 2u * a2);
            result = (i32)a2;
            if ((i32)a2 > 0) {
                do {
                    u32 v13 = rd32(s, a1 + 4u);
                    int v10 = (u8)(v12 & 0xFFu) < rd8(s, v13 + 2u * (u32)result - 2u);
                    u32 v14 = v13 + 2u * (u32)result;
                    if (v10) break;
                    --result;
                    wr16(s, v14, rd16(s, v14 - 2u));
                } while (result > 0);
            }
            wr16(s, rd32(s, a1 + 4u) + 2u * (u32)result, v12);
        }
    }
    return (u32)result;
}

static u32 f_4FD1D0(PpmdLegDec *s, u32 base, u32 a2, u32 a3, i32 a4)
{
    u32 v4, v5, v6, v7, v8, v9, v10, v11, v12, v13;
    u32 v14, v15, v16, v17, v18, v19, v20, v21, v22, v23, v24;
    u32 v25, v26, v29, v30, v31, v32, v33, v34, v35, v36, v37, v38, v39, v40, v41;
    v4 = a3;
    v6 = base;
    v30 = base;
    v5 = (u32)rd8(s, a3 + 1u);
    if ((u8)v5 == 0) return v5;
    v7 = rd32(s, a3 + 4u);
    v8 = (u32)(u8)v5;
    v40 = rd8(s, v7 + 2u * v8 + 3u);
    v29 = rd8(s, v7 + 2u * v8 + 2u);
    v9 = v8;
    if (!rd8(s, a2 + 40u)) {
        v16 = 8u * ((v8 + 5u) / 4u);
        v34 = 8u * ((v8 + 5u) / 4u);
        v32 = rd16(s, a3 + 2u);
        if (v8 > 0) {
            v36 = v7 + 2u * v8;
            do {
                v17 = rd8(s, v36);
                if (rd8(s, v36) >= 4u) break;
                v36 -= 2u;
                v32 = (u16)(v32 - (u8)v17);
                v16 = 8u * ((v8 + 5u) / 4u);
                --v9;
            } while (v9 > 0);
        }
        if (v9 >= v8) goto LABEL_30;
        if (!v9) {
            wr8(s, v4 + 1u, 0);
            wr16(s, v4 + 2u, rd16(s, v7));
            heap_free(s, v6 + 8u, v7, v16);
            wr32(s, v6 + 12u, rd32(s, v6 + 12u) + 1u);
            wr32(s, v6 + 8u, rd32(s, v6 + 8u) - 1u);
            goto LABEL_30;
        }
        v18 = 8u * ((v9 + 5u) / 4u);
        if ((i32)v18 < (i32)v34) {
            v19 = heap_alloc(s, v6 + 8u, v18);
            v38 = v19;
            if (v19) {
                memcpy(s->mem + v19, s->mem + rd32(s, v4 + 4u), (size_t)(2u * v9 + 2u));
                heap_free(s, v6 + 8u, rd32(s, v4 + 4u), v34);
                v6 = v30;
                wr16(s, v4 + 2u, (u16)v32);
                wr32(s, v4 + 4u, v38);
                goto LABEL_29;
            }
            wr8(s, v6 + 1072u, 1);
            goto LABEL_30;
        }
        v15 = v32;
        wr16(s, v4 + 2u, (u16)v15);
        goto LABEL_29;
    }
    /* complex branch */
    v31 = v7 + (u32)(u16)(v8 < 256u ? g_tab360[v8] : 256u);
    v35 = (u32)(u16)(v8 < 256u ? g_tab160[v8] : 4u);
    v33 = rd16(s, a3 + 2u);
    if ((i32)(u8)v5 > 0) {
        do {
            v10 = rd32(s, v31 + 4u * v9);
            if (!v10) break;
            v11 = rd32(s, v6 + 1080u);
            if (v10 >= v11 && rd32(s, v31 + 4u * v9) <= v11 + rd32(s, rd32(s, v6 + 20u) + 16u))
                break;
            v12 = rd8(s, v7 + 2u * v9);
            if ((i32)v12 >= a4) break;
            v33 = (u16)(v33 - v12);
            --v9;
        } while (v9 > 0);
    }
    if (v9 >= v8) goto LABEL_30;
    if (!v9) {
        v13 = rd32(s, v31);
        wr16(s, v4 + 2u, rd16(s, v7));
        heap_free(s, v6 + 8u, v7, v35);
        wr32(s, v4 + 4u, v13);
        wr8(s, v4 + 1u, 0);
        wr32(s, v6 + 12u, rd32(s, v6 + 12u) + 1u);
        wr32(s, v6 + 8u, rd32(s, v6 + 8u) - 1u);
        goto LABEL_30;
    }
    if ((u32)(u16)(v9 < 256u ? g_tab160[v9] : 4u) >= v35) {
        v15 = v33;
        wr16(s, v4 + 2u, (u16)v15);
        goto LABEL_29;
    }
    v14 = heap_alloc(s, v6 + 8u, (u32)(u16)(v9 < 256u ? g_tab160[v9] : 4u));
    v37 = v14;
    if (!v14) {
        wr8(s, v6 + 1072u, 1);
        goto LABEL_30;
    }
    memcpy(s->mem + v14, s->mem + rd32(s, v4 + 4u), (size_t)(2u * v9 + 2u));
    memcpy(s->mem + v14 + (u32)(u16)(v9 < 256u ? g_tab360[v9] : 256u),
           s->mem + v31, (size_t)(4u * v9 + 4u));
    heap_free(s, v30 + 8u, rd32(s, v4 + 4u), v35);
    v6 = v30;
    wr32(s, v4 + 4u, v37);
    wr16(s, v4 + 2u, (u16)v33);
LABEL_29:
    wr8(s, v4 + 1u, (u8)v9);
LABEL_30:
    if (rd8(s, a2 + 52u)) {
        if (rd32(s, a2 + 8u) < 8u) {
            v20 = rd32(s, v4 + 12u);
            if (v20) {
                if (a4 > 10) {
                    v21 = rd32(s, v20 + 4u);
                    v39 = v21;
                    v22 = v21;
                    if (v21 > 1u) {
                        v23 = v20 + 8u * v21 - 8u;
                        do {
                            u32 lim = rd32(s, v6 + 1080u) + (rd32(s, v6 + 1076u) >> 1);
                            if (rd32(s, v23) >= lim) break;
                            if (rd32(s, v23) < rd32(s, v6 + 1080u)) break;
                            --v22;
                            v23 -= 8u;
                        } while (v22 > 1u);
                    }
                    if (v22 == 1u) {
                        heap_free(s, v6 + 8u, rd32(s, v4 + 12u), 8u * v21);
                        wr32(s, v4 + 12u, 0);
                        if (rd32(s, a2 + 8u) < 8u && rd32(s, v6 + 1084u))
                            wr32(s, v6 + 1084u, v6 + 1088u);
                        wr32(s, a2 + 48u, 0);
                        wr8(s, a2 + 53u, 1);
                    } else if (v22 < v21) {
                        v24 = heap_alloc(s, v6 + 8u, 8u * v22);
                        v41 = v24;
                        if (v24) {
                            memcpy(s->mem + v24, s->mem + rd32(s, v4 + 12u),
                                   (size_t)(4u * ((8u * v22) >> 2)));
                            heap_free(s, v6 + 8u, rd32(s, v4 + 12u), 8u * v39);
                            wr32(s, v4 + 12u, v41);
                            wr32(s, v41 + 4u, v22);
                            v25 = rd32(s, a2 + 48u);
                            if (v25 < v22) {
                                wr32(s, v30 + 1084u, rd32(s, v4 + 12u) + 8u * v25 + 7u);
                            } else {
                                int v26 = (rd32(s, a2 + 8u) < 8u);
                                wr8(s, a2 + 53u, 1);
                                wr32(s, a2 + 48u, v22);
                                if (v26 && rd32(s, v30 + 1084u))
                                    wr32(s, v30 + 1084u, v30 + 1088u);
                            }
                        } else {
                            wr8(s, v6 + 1072u, 1);
                        }
                    }
                }
            }
        }
    }
    v5 = (u32)rd8(s, v4 + 1u);
    if ((u8)v5) {
        wr8(s, rd32(s, v4 + 4u) + 2u * (u8)v5 + 3u, (u8)v40);
        v5 = rd32(s, v4 + 4u);
        wr8(s, v5 + 2u * rd8(s, v4 + 1u) + 2u, (u8)v29);
    }
    return v5;
}

static u32 f_4FD5E0(PpmdLegDec *s, u32 base, u32 a2, u8 a3)
{
    u32 v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20, v21;
    if (a2) {
        v6 = rd8(s, a2 + 1u);
        if (a3) {
            if (!v6) {
                v7 = rd16(s, a2 + 2u);
                v8 = rd32(s, a2 + 4u);
                v9 = heap_alloc(s, base + 8u, (u32)(u16)g_tab160[1]);
                wr32(s, a2 + 4u, v9);
                if (v9) {
                    wr16(s, v9, (u16)v7);
                    v10 = rd32(s, a2 + 4u);
                    wr16(s, a2 + 2u, (u16)(u8)v7);
                    wr32(s, v10 + (u32)(u16)g_tab360[1], v8);
                    return a2;
                }
                return 0;
            }
            v11 = (u32)(u16)(v6 < 256u ? g_tab160[v6] : 4u);
            v12 = (u32)(u16)(v6 < 255u ? g_tab160[v6 + 1u] : (v6 == 255u ? g_tab360[0] : 256u));
            v19 = v11;
            if (v12 != v11) {
                v13 = heap_alloc(s, base + 8u, v12);
                if (v13) {
                    memcpy(s->mem + v13, s->mem + rd32(s, a2 + 4u),
                           (size_t)(2u * rd8(s, a2 + 1u) + 2u));
                    memcpy(s->mem + v13 + (u32)(u16)(v6 < 255u ? g_tab360[v6 + 1u] : 256u),
                           s->mem + rd32(s, a2 + 4u) + (u32)(u16)(v6 < 256u ? g_tab360[v6] : 256u),
                           (size_t)(4u * rd8(s, a2 + 1u) + 4u));
                    heap_free(s, base + 8u, rd32(s, a2 + 4u), v19);
                    wr32(s, a2 + 4u, v13);
                    return a2;
                }
                return 0;
            }
        } else {
            if (!v6) {
                v14 = rd16(s, a2 + 2u);
                v15 = heap_alloc(s, base + 8u, 8u);
                wr32(s, a2 + 4u, v15);
                if (v15) {
                    wr16(s, v15, (u16)v14);
                    wr16(s, a2 + 2u, (u16)(u8)v14);
                    return a2;
                }
                return 0;
            }
            v16 = v6 + 5u;
            v17 = 8u * ((v6 + 6u) / 4u);
            if (v17 != 8u * (v16 / 4u)) {
                v18 = heap_alloc(s, base + 8u, v17);
                v20 = v18;
                if (!v18) return 0;
                memcpy(s->mem + v18, s->mem + rd32(s, a2 + 4u),
                       (size_t)(2u * rd8(s, a2 + 1u) + 2u));
                heap_free(s, base + 8u, rd32(s, a2 + 4u), 8u * (v16 / 4u));
                wr32(s, a2 + 4u, v20);
            }
        }
        return a2;
    }
    v21 = heap_alloc(s, base + 8u, 16u);
    if (v21) {
        wr32(s, v21 + 0u, 0);
        wr32(s, v21 + 4u, 0);
        wr32(s, v21 + 8u, 0);
        wr32(s, v21 + 12u, 0);
        wr32(s, base + 12u, rd32(s, base + 12u) + 1u);
        wr8(s, v21, rd8(s, base + 1064u));
        return v21;
    }
    return 0;
}

static void f_4FD7D0(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v3, v4, v5, v6, v7, v8, v12, v13, v14, v15, v17;
    i32 i;
    v3 = a2;
    v4 = base;
    if (rd32(s, a2) == a3) wr32(s, a2, 0);
    if (rd8(s, a3 + 1u)) wr32(s, v4 + 8u, rd32(s, v4 + 8u) - 1u);
    else wr32(s, v4 + 12u, rd32(s, v4 + 12u) - 1u);
    v5 = rd32(s, a2 + 32u);
    if (v5) {
        v6 = rd32(s, a3 + 12u);
        if (v6 > rd32(s, v4 + 1080u) + rd32(s, rd32(s, v4 + 20u) + 16u)) {
            if (v6) f_4FD7D0(s, base, v5, rd32(s, a3 + 12u));
        }
    }
    if (rd8(s, a2 + 52u)) {
        v7 = rd32(s, a3 + 12u);
        if (v7) {
            v8 = rd32(s, v7 + 4u);
            for (i = 1; i < (i32)v8; ++i) {
                u32 v10 = rd32(s, rd32(s, a3 + 12u) + 8u * (u32)i);
                if (v10) {
                    u32 v11 = rd32(s, v4 + 1080u);
                    if (v10 < v11 || v10 > v11 + rd32(s, rd32(s, v4 + 20u) + 16u))
                        f_4FD7D0(s, base, rd32(s, a2 + 36u),
                                 rd32(s, rd32(s, a3 + 12u) + 8u * (u32)i));
                }
            }
            heap_free(s, v4 + 8u, rd32(s, a3 + 12u), 8u * v8);
            v3 = a2;
        }
    }
    v12 = rd8(s, a3 + 1u);
    if (rd8(s, v3 + 40u)) {
        if (v12) v13 = rd32(s, a3 + 4u) + (u32)(u16)(v12 < 256u ? g_tab360[v12] : 256u);
        else v13 = a3 + 4u;
        v14 = 0;
        do {
            v15 = rd32(s, v13 + 4u * v14);
            if (v15) {
                u32 v16 = rd32(s, v4 + 1080u);
                if (v15 < v16 || v15 > v16 + rd32(s, rd32(s, v4 + 20u) + 16u))
                    f_4FD7D0(s, base, rd32(s, a2 + 36u), rd32(s, v13 + 4u * v14));
            }
            ++v14;
        } while (v14 <= (u32)rd8(s, a3 + 1u));
        v17 = rd8(s, a3 + 1u);
        if (v17)
            heap_free(s, v4 + 8u, rd32(s, a3 + 4u),
                      (u32)(u16)(v17 < 256u ? g_tab160[v17] : 4u));
    } else if (v12) {
        heap_free(s, v4 + 8u, rd32(s, a3 + 4u), 8u * ((v12 + 4u) / 4u));
    }
    heap_free(s, v4 + 8u, a3, 16u);
}

static u32 f_4FD940(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 result = 0;
    wr32(s, base + 1092u, 0);
    if (a2 > 0x40u) {
        wr32(s, base + 1096u, a3);
        wr32(s, base + 1092u, a2);
        if (a3 < 0x40u) {
            u32 v4 = rd32(s, base + 1076u);
            u32 v5 = rd32(s, base + 1080u);
            u32 v6;
            do {
                v6 = rd32(s, base + 1096u);
                result = v5 - v6;
                if (rd32(s, v5 - v6 + a2 - 4u) != rd32(s, v5 - v6 + v4 - 4u)) break;
                v6 += 4u;
                wr32(s, base + 1096u, v6);
            } while (v6 < 0x40u);
        }
        if (rd32(s, base + 1096u) < 0x40u) {
            u32 v8 = rd32(s, base + 1076u);
            u32 v9 = rd32(s, base + 1080u);
            u32 v10;
            do {
                v10 = rd32(s, base + 1096u);
                result = v9 - v10;
                if (rd8(s, v9 - v10 + a2 - 1u) != rd8(s, v9 - v10 + v8 - 1u)) break;
                v10 += 1u;
                wr32(s, base + 1096u, v10);
            } while (v10 < 0x40u);
        }
    }
    return result;
}

static void f_4FDA30(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v3, v5, v6, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18;
    u32 v19, v20, v21, v22, v23, v24, v25, v26, v27, v28, v29, v30, v31, v32, v33, v34;
    u32 v35, v36, v37, v38, v39, v41, v42, v43, v44, v48;
    i32 v9s, v22s, v30s, v36s;
    v3 = a2;
    if (!rd8(s, a2 + 54u)) {
        v5 = rd32(s, v3 + 0u);
        wr8(s, v3 + 54u, 1);
        v6 = rd8(s, v5 + 1u);
        if (v6) {
            v13 = a3;
            v14 = rd32(s, v5 + 4u) + 2u * v6;
            v15 = rd8(s, v14 + 3u);
            if (v15 != rd8(s, a3)) {
                wr8(s, v14 + 2u, (u8)v15);
                wr8(s, rd32(s, v5 + 4u) + 2u * rd8(s, v5 + 1u) + 3u, rd8(s, a3));
            }
            v16 = rd32(s, v3 + 12u);
            if ((i32)v16 < 0 || v16 > (u32)rd8(s, v5 + 1u)) s->error = 1;
            v17 = rd32(s, v5 + 4u) + 2u * v16;
            if (rd8(s, v17) <= 1u) {
                wr8(s, v17, (u8)(rd8(s, v17) + 4u));
                wr16(s, v5 + 2u, (u16)(rd16(s, v5 + 2u) + 4u));
            } else {
                wr8(s, v17, (u8)(rd8(s, v17) + 8u));
                wr16(s, v5 + 2u, (u16)(rd16(s, v5 + 2u) + 8u));
            }
            v9 = rd8(s, v17);
            wr32(s, v3 + 12u, f_4FD120(s, v5, v16, rd8(s, v3 + 40u)));
        } else {
            if (rd8(s, v5 + 3u) != rd8(s, a3)) s->error = 1;
            v10 = rd8(s, v5 + 2u);
            if (v10 <= 1u) {
                v12 = v10 + 4u;
                wr8(s, v5 + 2u, (u8)v12);
                v9 = v12;
            } else {
                v11 = v10 + 8u;
                wr8(s, v5 + 2u, (u8)v11);
                v9 = v11;
            }
        }
        v18 = rd32(s, v3 + 16u);
        if (v18) {
            if (v9 < 120u) {
                v19 = rd32(s, v18 + 0u);
                v48 = v5;
                if (v19) {
                    v20 = rd8(s, v19 + 1u);
                    v21 = 255;
                    if (v20) {
                        v22 = rd32(s, v18 + 12u);
                        if (v22 == 0xFFFFFFFFu) {
                            v22s = (i32)v20 + 1;
                            v23 = 0;
                            if (v22s > 0) {
                                v24 = rd32(s, v19 + 4u) + 1u;
                                do {
                                    if (rd8(s, v24) == rd8(s, a3)) v22s = (i32)v23;
                                    ++v23;
                                    v24 += 2u;
                                } while ((i32)v23 < v22s);
                            }
                            v22 = (u32)v22s;
                            wr32(s, v18 + 12u, v22);
                        }
                        if (v22 <= (u32)rd8(s, v19 + 1u)) {
                            v25 = rd32(s, v19 + 4u) + 2u * v22;
                            if (rd16(s, v5 + 2u) >= rd16(s, v19 + 2u)) {
                                wr8(s, v25, (u8)(rd8(s, v25) + 3u));
                                v21 = rd8(s, rd32(s, v19 + 4u) + 2u * v22);
                                wr16(s, v19 + 2u, (u16)(rd16(s, v19 + 2u) + 3u));
                            } else {
                                wr8(s, v25, (u8)(rd8(s, v25) + 4u));
                                v21 = rd8(s, rd32(s, v19 + 4u) + 2u * v22);
                                wr16(s, v19 + 2u, (u16)(rd16(s, v19 + 2u) + 4u));
                            }
                            wr32(s, v18 + 12u, f_4FD120(s, v19, v22, rd8(s, v18 + 40u)));
                        }
                    } else if (rd8(s, v19 + 3u) == rd8(s, a3)) {
                        if (rd16(s, v5 + 2u) >= rd16(s, v19 + 2u)) {
                            wr8(s, v19 + 2u, (u8)(rd8(s, v19 + 2u) + 3u));
                            v21 = rd8(s, v19 + 2u);
                        } else {
                            wr8(s, v19 + 2u, (u8)(rd8(s, v19 + 2u) + 4u));
                            v21 = rd8(s, v19 + 2u);
                        }
                    }
                    v26 = rd32(s, v18 + 16u);
                    if (v26) {
                        if (v21 < 64u) {
                            v27 = rd32(s, v26 + 0u);
                            if (v27) {
                                v28 = rd8(s, v27 + 1u);
                                v29 = 255;
                                if (v28) {
                                    v30 = rd32(s, v26 + 12u);
                                    if (v30 == 0xFFFFFFFFu) {
                                        v30s = (i32)v28 + 1;
                                        v31 = 0;
                                        if (v30s > 0) {
                                            v32 = rd32(s, v27 + 4u) + 1u;
                                            do {
                                                if (rd8(s, v32) == rd8(s, a3)) v30s = (i32)v31;
                                                ++v31;
                                                v32 += 2u;
                                            } while ((i32)v31 < v30s);
                                        }
                                        v30 = (u32)v30s;
                                        wr32(s, v26 + 12u, v30);
                                    }
                                    if (v30 <= (u32)rd8(s, v27 + 1u)) {
                                        u32 st = rd32(s, v27 + 4u) + 2u * v30;
                                        if (rd32(s, v26 + 8u) <= 4u || rd16(s, v5 + 2u) >= rd16(s, v27 + 2u)) {
                                            wr8(s, st, (u8)(rd8(s, st) + 1u));
                                            v29 = rd8(s, rd32(s, v27 + 4u) + 2u * v30);
                                            wr16(s, v27 + 2u, (u16)(rd16(s, v27 + 2u) + 1u));
                                        } else {
                                            wr8(s, st, (u8)(rd8(s, st) + 2u));
                                            v29 = rd8(s, rd32(s, v27 + 4u) + 2u * v30);
                                            wr16(s, v27 + 2u, (u16)(rd16(s, v27 + 2u) + 2u));
                                        }
                                        wr32(s, v26 + 12u, f_4FD120(s, v27, v30, rd8(s, v26 + 40u)));
                                    }
                                } else if (rd8(s, v27 + 3u) == rd8(s, a3)) {
                                    if (rd32(s, v26 + 8u) <= 4u || rd16(s, v5 + 2u) >= rd16(s, v27 + 2u)) {
                                        v29 = rd8(s, v27 + 2u) + 1u;
                                        wr8(s, v27 + 2u, (u8)v29);
                                    } else {
                                        wr8(s, v27 + 2u, (u8)(rd8(s, v27 + 2u) + 2u));
                                        v29 = rd8(s, v27 + 2u);
                                    }
                                }
                                v33 = rd32(s, v26 + 16u);
                                if (v33) {
                                    if (v29 < 16u) {
                                        v34 = rd32(s, v33 + 0u);
                                        if (v34) {
                                            if (rd16(s, v5 + 2u) <= rd16(s, v34 + 2u)) {
                                                v35 = rd8(s, v34 + 1u);
                                                if (v35) {
                                                    v36 = rd32(s, v33 + 12u);
                                                    if (v36 == 0xFFFFFFFFu) {
                                                        v36s = (i32)v35 + 1;
                                                        v37 = 0;
                                                        if (v36s > 0) {
                                                            v38 = rd32(s, v34 + 4u) + 1u;
                                                            do {
                                                                if (rd8(s, v38) == rd8(s, a3)) v36s = (i32)v37;
                                                                ++v37;
                                                                v38 += 2u;
                                                            } while ((i32)v37 < v36s);
                                                        }
                                                        v36 = (u32)v36s;
                                                        wr32(s, v33 + 12u, v36);
                                                    }
                                                    if (v36 <= (u32)rd8(s, v34 + 1u)) {
                                                        u32 st = rd32(s, v34 + 4u) + 2u * v36;
                                                        wr8(s, st, (u8)(rd8(s, st) + 1u));
                                                        wr16(s, v34 + 2u, (u16)(rd16(s, v34 + 2u) + 1u));
                                                        wr32(s, v33 + 12u, f_4FD120(s, v34, v36, rd8(s, v33 + 40u)));
                                                    }
                                                } else if (rd8(s, v34 + 3u) == rd8(s, a3)) {
                                                    wr8(s, v34 + 2u, (u8)(rd8(s, v34 + 2u) + 1u));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        v39 = rd32(s, v3 + 16u);
        {
            i32 i = 0;
            for (; v39; ++i) {
                if (i >= 4) break;
                v41 = rd32(s, v39 + 0u);
                if (v41) {
                    v42 = rd8(s, v41 + 1u);
                    if (v42) {
                        v43 = rd32(s, v41 + 4u) + 2u * v42;
                        if (rd8(s, v43 + 3u) != rd8(s, a3)) {
                            v44 = (u8)f_4FCF60(s, rd32(s, v39 + 0u));
                            wr8(s, v43 + 2u, (u8)v44);
                            wr8(s, rd32(s, v41 + 4u) + 2u * rd8(s, v41 + 1u) + 3u, rd8(s, a3));
                        }
                    }
                }
                v39 = rd32(s, v39 + 16u);
            }
        }
        (void)v48; (void)v9s;
    }
}

static u32 f_4FDEE0(PpmdLegDec *s, u32 base)
{
    u32 v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16;
    u32 v17, v18, v19, v20, v21, v22, v23, v24, v25, v26, v27, v28, v29, v30, v31, v32;
    u32 v33, v34, v35, v36, v37, v38, v39, v40, v41, v42, v43, v44, v45, v46, v47, v48, v49, v50;
    u32 v51, v52, v54, v55, v56;
    u32 result = 0;
    v1 = base;
    v2 = rd32(s, base + 1080u);
    v3 = v2 + rd32(s, base + 1076u);
    v54 = v3;
    if (rd8(s, base + 9720980u)) {
        v4 = rd32(s, base + 1092u);
        if (v4) {
            v5 = rd32(s, base + 1084u);
            if (v5) {
                int eq = (rd8(s, v4 + v2) == rd8(s, v3));
                v7 = rd32(s, base + 1096u);
                if (eq) {
                    if (v7 > rd32(s, base + 1100u)) {
                        u8 v9b = rd8(s, v5);
                        int v10;
                        if (v7 < 24u || v7 == 24u)
                            v10 = ((int)(v9b & 0xFu)) ^ (16 * ((int)rd8(s, base + 1096u) - (int)rd8(s, base + 1100u)));
                        else
                            v10 = ((int)(v9b & 0xFu)) ^ (16 * (-8 - (int)rd8(s, base + 1100u)));
                        wr8(s, v5, (u8)v10);
                        v11 = rd32(s, base + 1084u);
                        if ((rd8(s, v11) & 0xFu) < 0xFu) {
                            u8 x = rd8(s, v11);
                            wr8(s, v11, (u8)(x ^ ((x ^ (u8)(x + 1u)) & 0xFu)));
                        }
                    }
                    wr32(s, base + 1092u, rd32(s, base + 1092u) + 1u);
                    wr32(s, base + 1096u, rd32(s, base + 1096u) + 1u);
                    wr32(s, base + 9720960u, rd32(s, base + 9720960u) + 1u);
                } else {
                    v12 = rd32(s, base + 1100u);
                    if (v7 > v12) {
                        if (v7 - v12 + 4u >= 0xFu)
                            wr8(s, v5, (u8)(rd8(s, v5) | 0xF0u));
                        else
                            wr8(s, v5, (u8)(((u8)(rd8(s, v5) & 0xFu)) ^ (u8)(16u * (u8)(rd32(s, base + 1096u) - v12 + 4u))));
                    }
                    {
                        u32 p = rd32(s, base + 1084u);
                        wr8(s, p, (u8)(rd8(s, p) & 0xF0u));
                    }
                    wr32(s, base + 1096u, 0);
                    wr32(s, base + 1092u, 0);
                    wr32(s, base + 9720960u, 0);
                }
            }
        }
    }
    v13 = rd32(s, base + 9716844u);
    v46 = rd32(s, base + 9716844u);
    if (v13) {
        while (1) {
            if (rd8(s, v13 + 52u)) {
                if (rd8(s, v13 + 53u)) {
                    v18 = rd32(s, v13 + 0u);
                    v48 = rd32(s, v13 + 28u);
                    if (v18 && (rd32(s, v13 + 8u) < 8u ||
                                (rd32(s, v48) != 0u))) {
                        if (rd32(s, v18 + 12u)) {
                            v20 = rd32(s, v13 + 48u);
                            if ((i32)v20 < 200) {
                                u32 v21 = heap_alloc(s, base + 8u, 8u * v20 + 8u);
                                v56 = v21;
                                if (v21) {
                                    wr32(s, v21 + 0u, 0);
                                    wr32(s, v21 + 4u, rd32(s, v13 + 48u) + 1u);
                                    memcpy(s->mem + v21 + 16u, s->mem + rd32(s, v18 + 12u) + 8u,
                                           (size_t)(8u * rd32(s, v13 + 48u) - 8u));
                                    heap_free(s, base + 8u, rd32(s, v18 + 12u), 8u * rd32(s, v46 + 48u));
                                    v13 = v46;
                                    v3 = v54;
                                    wr32(s, v18 + 12u, v56);
                                } else {
                                    v56 = 0;
                                }
                            } else if (v20 > 200u) {
                                s->error = 1;
                            } else {
                                v56 = rd32(s, rd32(s, v18 + 12u) + 8u * v20 - 8u);
                                if ((u8)f_4FD0A0(s, v1, v56))
                                    f_4FD7D0(s, v1, v48, v56);
                                {
                                    u32 i;
                                    for (i = rd32(s, v13 + 48u) - 1u; i > 1u; --i) {
                                        u32 v24 = rd32(s, v18 + 12u) + 8u * i;
                                        wr32(s, v24, rd32(s, v24 - 8u));
                                        wr32(s, v24 + 4u, rd32(s, v24 - 4u));
                                    }
                                }
                            }
                        } else {
                            u32 v19 = heap_alloc(s, base + 8u, 16u);
                            wr32(s, v18 + 12u, v19);
                            if (!v19) break;
                            wr32(s, v19 + 0u, 0);
                            wr32(s, rd32(s, v18 + 12u) + 4u, 2u);
                        }
                        wr32(s, rd32(s, v18 + 12u) + 12u,
                             rd32(s, v3 - rd32(s, v48 + 8u)));
                        if (rd32(s, v13 + 8u) < 8u) {
                            wr8(s, rd32(s, v18 + 12u) + 15u, 0);
                            v25 = rd32(s, base + 1084u);
                            if (v25) {
                                wr8(s, rd32(s, v18 + 12u) + 15u, rd8(s, v25));
                                wr32(s, base + 1084u, rd32(s, v18 + 12u) + 15u);
                            }
                        }
                        if (rd32(s, v48 + 0u))
                            wr32(s, rd32(s, v18 + 12u) + 8u, rd32(s, v48 + 0u));
                        else
                            wr32(s, rd32(s, v18 + 12u) + 8u, v3);
                    }
                } else {
                    v26 = rd32(s, v13 + 0u);
                    if (v26) {
                        v27 = rd32(s, v26 + 12u);
                        if (v27) {
                            u32 v28 = rd32(s, v13 + 48u);
                            v51 = rd32(s, v27 + 8u * v28);
                            {
                                u32 j = rd32(s, v27 + 8u * v28 + 4u);
                                while (v28 > 1u) {
                                    u32 v29 = rd32(s, v26 + 12u);
                                    u32 v30 = rd32(s, v29 + 8u * v28 - 8u);
                                    u32 v31 = v29 + 8u * v28;
                                    wr32(s, v31, v30);
                                    wr32(s, v31 + 4u, rd32(s, v29 + 8u * v28 - 4u));
                                    --v28;
                                }
                                v32 = rd32(s, v26 + 12u);
                                wr32(s, v32 + 8u, v51);
                                wr32(s, v32 + 12u, j);
                            }
                        }
                    }
                }
            }
            if (rd32(s, v13 + 8u) >= 5u && rd32(s, v13 + 0u) && !rd8(s, v13 + 40u)
                && (rd8(s, base + 9720980u) || rd32(s, base + 28u) >= 8u)) {
                wr32(s, rd32(s, v13 + 0u) + 8u, rd32(s, base + 1076u));
            }
            v46 = rd32(s, v13 + 28u);
            if (!v46) break;
            v13 = rd32(s, v13 + 28u);
        }
    }
    wr32(s, base + 1076u, rd32(s, base + 1076u) + 1u);
    {
        u32 c = rd8(s, v3);
        wr32(s, base + 4u * c + 9719936u, rd32(s, base + 4u * c + 9718912u));
        wr32(s, base + 4u * c + 9718912u, rd32(s, base + 4u * c + 9717888u));
        wr32(s, base + 4u * c + 9717888u,
             rd32(s, base + 1076u) - rd32(s, base + 4u * c + 9716864u));
        wr32(s, base + 4u * c + 9716864u, rd32(s, base + 1076u));
        wr32(s, base + 9722132u, rd32(s, base + 9722132u) + (c >= 0x80u ? 1u : 0u));
    }
    {
        u32 v14b = rd32(s, base + 1076u);
        u32 v15 = rd32(s, base + 9722132u);
        u32 v17;
        if (v14b < 0x410u) {
            v17 = (v15 << 12) / (v14b - 16u);
        } else {
            u32 v16 = v15 - (rd8(s, rd32(s, base + 1080u) + v14b - 1024u) >= 0x80u ? 1u : 0u);
            wr32(s, base + 9722132u, v16);
            v17 = v16 << 12 >> 10;
        }
        wr32(s, base + 9720968u, v17);
    }
    v35 = rd32(s, base + 32u);
    if (v35 & 0x10u) wr32(s, base + 9720968u, 0);
    else if (v35 & 0x20u) wr32(s, base + 9720968u, 256u);
    if (rd32(s, base + 9720960u) <= 16u) wr32(s, base + 9722136u, 0);
    else wr32(s, base + 9722136u, rd32(s, base + 9722136u) + 1u);
    {
        u32 v36 = 1;
        u32 v37 = v3 - 1u;
        do {
            u32 v38 = v36 + 32u * (u32)rd8(s, v37);
            ++v36;
            --v37;
            wr8(s, base + v38 + 9722152u, rd8(s, v3));
        } while (v36 < 32u);
    }
    {
        u32 v39 = ((u32)rd8(s, v3 - 8u) << 8) | (u32)rd8(s, v3 - 4u);
        wr8(s, base + 2u * v39 + 9730345u, rd8(s, v3));
        wr8(s, base + 2u * (rd8(s, v3 - 12u) ^ (u32)(32u * (rd8(s, v3 - 8u) ^ (rd8(s, v3 - 4u) << 6)))) + 9861416u,
            rd8(s, v3));
        wr8(s, base + 2u * (rd8(s, v3 - 5u) ^ (u32)(32u * (rd8(s, v3 - 4u) ^ (rd8(s, v3 - 1u) << 6)))) + 9861417u,
            rd8(s, v3));
    }
    wr32(s, base + 10909992u, rd32(s, base + 10909996u));
    {
        u32 v40 = 1, v52 = 4, v49 = 4, v55 = 1, v56v = 1;
        u32 v41 = base + 10910004u;
        u32 v47 = v3 - 1u;
        wr32(s, base + 10909996u, 0);
        do {
            u32 v42 = rd32(s, v41) - (rd32(s, v41) >> 12);
            u32 v43;
            wr32(s, v41, v42);
            v43 = (u32)rd8(s, v47) * (u32)rd8(s, v3) + v42;
            wr32(s, v41, v43);
            if (v43 <= rd32(s, base + 10910000u + v49)) {
                if (v43 > rd32(s, base + 10910000u + v52)) {
                    v56v = v40;
                    v52 = (v41 - base) - 10910000u;
                }
            } else {
                v55 = v40;
                v49 = (v41 - base) - 10910000u;
            }
            --v47;
            ++v40;
            v41 += 4u;
        } while (v40 < 32u);
        result = v56v;
        wr32(s, base + 10910128u, v55);
        wr32(s, base + 10910132u, result);
    }
    if (rd8(s, v3) == 10u) {
        u32 v45 = rd32(s, base + 1076u);
        wr32(s, base + 10910140u, rd32(s, base + 10910144u));
        wr32(s, base + 10910144u, v45);
    }
    return result;
}

static u32 f_4FE4D0(PpmdLegDec *s, u32 base, u32 a2)
{
    u32 v3 = rd32(s, base + 1084u);
    u32 v6, v7, v8, v9, v10, v11, v12, v13, v14, result;
    if (!v3) { s->error = 1; return 0; }
    v6 = rd8(s, rd32(s, base + 1092u) + rd32(s, base + 1080u));
    v7 = rd8(s, a2 - 1u);
    v8 = (16u * ((v7 & 0x40u) > 0u)) | ((u32)(rd8(s, v3) & 0xFu) - 1u)
       | (32u * ((rd8(s, a2 - 2u) & 0x40u) > 0u));
    v9 = rd32(s, base + 9716848u);
    if (v9) {
        while (!rd32(s, v9 + 0u)) {
            v9 = rd32(s, v9 + 16u);
            if (!v9) goto LABEL11;
        }
        v8 |= (u32)((rd8(s, rd32(s, v9) + 1u) > 0u) << 6);
    }
LABEL11:
    v10 = (((rd32(s, base + 9720972u) > 12u) ? 1u : 0u) << 7) | v8;
    if (rd32(s, base + 9720968u) <= 32u)
        v11 = (u32)g_ctx060[v6];
    else
        v11 = (v6 & 0x40u) > 0u ? 1u : 0u;
    v12 = (v11 << 9) | v10;
    v13 = rd8(s, a2 - 2u);
    v14 = (rd8(s, 32u * v7 + base + 9722153u) == v6) ? 1u : 0u;
    result = (((rd8(s, 32u * v13 + base + 9722154u) == v6) ? 1u : 0u) << 11)
           | (v14 << 11) | v12;
    if (result >= 4096u) s->error = 1;
    return result;
}

static u32 f_4FE6A0(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v3, v4, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20;
    u32 v21, v22, v23, v24, v25, v26, v27, v28, v29, v30, v31, v32, v33, v34, v35, v36, v37;
    u32 v41, v42, v43, v44, v45, byte2;
    static const u32 thr[12] = { 1u, 3u, 5u, 7u, 9u, 13u, 17u, 24u, 40u, 56u, 128u, 200u };
    v3 = a2;
    v4 = rd32(s, a2 + 76u);
    if ((i32)v4 < 0) {
        v6 = rd32(s, a2 + 44u);
        v9 = rd32(s, a2 + 8u);
        v4 = 32u * (((i32)v6 > 0) ? 1u : 0u)
           | 16u * ((rd32(s, base + 9720972u) > 1u) ? 1u : 0u);
        if (v9 > 2u) {
            v10 = (rd32(s, base + 9720968u) >= 32u)
                ? (((rd8(s, a3 - 1u) & 0x40u) > 0u) ? 1u : 0u) << 7
                : ((u32)g_ctx060[rd8(s, a3 - 1u)] << 6);
            v4 |= v10;
            if (!rd32(s, a2 + 44u)) {
                v4 |= ((rd8(s, a3 - 2u) & 0x40u) > 0u ? 1u : 0u) << 8;
                if (v9 > 3u)
                    v4 |= ((rd8(s, a3 - 3u) & 0x40u) > 0u ? 1u : 0u) << 9;
            }
        }
        wr32(s, a2 + 76u, v4);
    }
    v12 = rd8(s, rd32(s, v3 + 0u) + 3u);
    byte2 = rd8(s, rd32(s, v3 + 0u) + 2u);
    if (rd32(s, base + 9720968u) < 32u)
        v13 = (u32)g_ctx060[v12] << 11;
    else
        v13 = (v12 >= 0x40u ? 1u : 0u) << 12;
    {
        u32 v14 = a3;
        u32 v15 = rd8(s, a3 - 1u);
        u32 v7 = (rd8(s, base + rd32(s, base + 10910128u)
                       + 32u * (u32)rd8(s, v14 - rd32(s, base + 10910128u)) + 9722152u) == v12) ? 1u : 0u;
        u32 v16;
        v16 = (((rd8(s, 32u * v15 + base + 9722153u) == v12) ? 1u : 0u) << 13)
            | (v7 << 13) | v13 | v4;
        v41 = ((i32)rd32(s, v3 + 44u) > 0) ? 1u : 0u;
        v18 = v3;
        while (1) {
            u32 vc = rd32(s, v18 + 16u);
            if (!vc) break;
            v18 = vc;
            if (rd32(s, v18 + 0u)) {
                v17 = (u32)g_ctxf60[rd8(s, rd32(s, v18 + 0u) + 1u)];
                if (v17 > 3u) v17 = 3u;
                v16 |= v17 << 14;
                while (!rd32(s, v18 + 0u) || !rd8(s, rd32(s, v18 + 0u) + 1u)) {
                    v18 = rd32(s, v18 + 16u);
                    if (!v18) goto LABEL31;
                }
                if (rd32(s, v18 + 8u) > 0u && (!v41 || rd32(s, base + 9720968u) > 32u)) {
                    u32 v19 = rd8(s, rd32(s, v18 + 0u) + 1u);
                    u32 v20;
                    if (v19)
                        v20 = rd8(s, rd32(s, rd32(s, v18 + 0u) + 4u) + 2u * v19 + 3u);
                    else
                        v20 = 32u;
                    v16 |= ((v20 == v12) ? 1u : 0u) << 13;
                }
                break;
            }
        }
LABEL31:
        {
            u32 idx = 0;
            u32 ratio;
            u32 result;
            while (idx < 10u && thr[idx + 1u] <= byte2) ++idx;
            ratio = ((byte2 - thr[idx]) << 8) / (thr[idx + 1u] - thr[idx]);
            wr32(s, base + 10910160u, ratio > 255u ? 255u : ratio);
            result = idx | v16;
            if (result >= 0x20000u) s->error = 1;
            {
                u32 a = (base + 541776u + 4u * result) & ~0xFu;
                (void)rd8(s, a);
            }
            return result;
        }
    }
}

static u32 f_4FE970(PpmdLegDec *s, u32 base, u32 a2, u32 a3, u32 a4, u32 a5, i32 a6)
{
    u32 v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20, v21, v22, v23;
    u32 v24, v25, v26, v27, v28, v29, v30, v31, v32, v33, v35, v36;
    u32 v40, v41, v42, v43, v44, v45, v47, counts[4];
    (void)a2; (void)v40; (void)v42; (void)v43; (void)v45;
    v40 = base;
    v6 = rd32(s, a4 + 0u);
    v7 = (u32)rd8(s, rd32(s, a4 + 0u) + 1u) - (u32)a6 + 1u;
    v8 = f_4A8500(s, a4);
    v9 = rd8(s, v6 + 1u);
    v10 = (u32)(u16)v8 + 2u * v7;
    v11 = rd32(s, v6 + 4u);
    v12 = v10 + 7u * ((rd8(s, v11 + 2u * v9) < 6u) ? 1u : 0u)
             + 6u * ((rd8(s, v11 + 2u * v9 - 2u) < 10u) ? 1u : 0u);
    if (v9 > 1u) {
        v12 += 6u * ((rd8(s, v11 + 2u * v9 - 4u) < 15u) ? 1u : 0u);
        if (v9 > 2u) {
            v13 = (rd8(s, v11 + 2u * v9 - 6u) < 20u) ? 1u : 0u;
            v12 += v13 + 4u * v13;
            if (v9 > 3u) {
                v12 += 4u * ((rd8(s, v11 + 2u * v9 - 8u) < 30u) ? 1u : 0u);
                if (v9 > 4u) {
                    v14 = (rd8(s, v11 + 2u * v9 - 10u) < 50u) ? 1u : 0u;
                    v12 += v14 + 2u * v14;
                }
            }
        }
    }
    v15 = (3840u * v12 + (v12 + a3) / 2u) / (v12 + a3);
    v16 = (u32)a6;
    wr32(s, base + 10910156u, (u32)(u8)v15);
    v17 = rd8(s, v6 + 1u);
    v18 = (v15 + 128u) >> 8;
    v41 = rd8(s, v6 + 1u);
    if ((i32)v16 > (i32)v17) {
        u32 cprev;
        v25 = a5;
        v23 = a4;
        cprev = rd8(s, a5 - 1u);
        v26 = (32u * ((cprev >= 0x40u) ? 1u : 0u)) | v18;
        if (!rd32(s, a4 + 44u) && rd32(s, a4 + 8u) >= 2u)
            v26 |= ((rd8(s, v25 - 2u) >= 0x40u) ? 1u : 0u) << 6;
        a6 = 0;
        if ((i32)v17 >= 0) {
            v47 = rd32(s, base + 1076u);
            v27 = rd32(s, v6 + 4u) + 1u;
            v28 = v17 + 1u;
            do {
                a6 += ((v47 - rd32(s, base + 9716864u + 4u * (u32)rd8(s, v27))) < 0x32u) ? 1 : 0;
                v27 += 2u;
                --v28;
            } while (v28);
            v17 = v41;
            v23 = a4;
        }
        v24 = (((2 * a6 > (i32)v17) ? 1u : 0u) << 7) | v26;
        v44 = cprev;
    } else {
        u32 cprev = rd8(s, a5 - 1u);
        v19 = cprev;
        v18 = (v18 & 0xFFFFFF00u) | ((v18 | 0x10u) & 0xFFu);
        if (rd32(s, base + 9720968u) < 32u)
            v22 = 32u * (u32)g_ctx060[v19];
        else
            v22 = ((v19 >= 0x40u) ? 1u : 0u) << 6;
        v23 = a4;
        v24 = (((v16 > 5u) ? 1u : 0u) << 7)
            | (((rd32(s, a4 + 8u) > 2u) ? 1u : 0u) << 8)
            | v22 | v18;
        v44 = cprev;
    }
    v29 = ((((i32)rd32(s, v23 + 44u) > 0) ? 1u : 0u) << 9) | v24;
    if (rd32(s, base + 9720968u) >= 32u) {
        v33 = ((rd32(s, v6 + 0u) & 0xFFu) >> 7);
    } else {
        counts[0] = counts[1] = counts[2] = counts[3] = 0;
        if ((i32)v17 >= 0) {
            v30 = rd32(s, v6 + 4u) + 1u;
            v31 = v17 + 1u;
            do {
                v32 = (u32)g_ctx060[rd8(s, v30)];
                ++counts[v32];
                v30 += 2u;
                --v31;
            } while (v31);
        }
        v33 = 0;
        if (counts[1] > counts[0]) v33 = 1;
        if (counts[2] > counts[v33]) v33 = 2;
        if (counts[3] > counts[v33]) v33 = 3;
    }
    {
        u32 result = (v33 << 10) | v29;
        if ((i32)rd32(s, v23 + 44u) > 0) {
            u32 v35 = rd32(s, v6 + 4u);
            u32 v36 = rd8(s, base + 9722152u + 32u * (u8)v44 + 1u);
            result |= ((v36 == rd8(s, v35 + 1u)) ? 1u : 0u) << 14;
        }
        while (1) {
            u32 vn = rd32(s, v23 + 16u);
            if (!vn) break;
            v23 = vn;
            if (rd32(s, v23 + 0u)) {
                i32 diff = (i32)rd8(s, rd32(s, v23 + 0u) + 1u) - (i32)v17;
                result |= ((diff > 0) ? 1u : 0u) << 12;
                result |= ((diff > 3) ? 1u : 0u) << 13;
                break;
            }
        }
        if (result >= 0x10000u) s->error = 1;
        {
            u32 a = (base + 541776u + 4u * result) & ~0xFu;
            (void)rd8(s, a);
        }
        return result;
    }
}

static u32 f_4FECF0(PpmdLegDec *s, u32 base, u32 a2, u32 a3, u32 a4, u32 a5, i32 a6)
{
    u32 v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20, v21;
    u32 v22, v23, v24, v25, v26, v27, v28, v29, v30b, v31, v32, v33, v41, v42, v43, v44, cprev;
    (void)v15; (void)v16; (void)v17;
    v6 = a4;
    v7 = rd32(s, a4 + 0u);
    v8 = base;
    v9 = rd32(s, rd32(s, a4 + 0u) + 4u) + 2u * a2;
    v10 = rd8(s, v9 + 1u);
    v11 = ((a3 >> 1) + 6144u * (u32)rd8(s, v9)) / a3;
    v42 = v10;
    v12 = (i32)(v11 + 128u) >> 8;
    wr32(s, base + 10910152u, (u32)(u8)v11);
    if (v12 < 0 || v12 > 31) s->error = 1;
    v13 = rd8(s, v7 + 1u);
    v14 = a5;
    v41 = v13;
    v18 = rd32(s, base + 9720968u);
    v19 = (32u * ((a6 <= (i32)v13) ? 1u : 0u)) | (u32)v12;
    cprev = rd8(s, a5 - 1u);
    if (rd32(s, base + 9720968u) < 32u)
        v21 = ((u32)g_ctx060[cprev] << 6) | v19;
    else
        v21 = (((cprev >= 0x40u) ? 1u : 0u) << 7) | v19;
    v22 = rd32(s, v6 + 8u);
    v43 = v10;
    v23 = (((v22 > 0u) ? 1u : 0u) << 8)
        | ((((u32)(rd32(s, base + 1076u) - rd32(s, base + 9716864u + 4u * v10)) < 0x32u) ? 1u : 0u) << 9)
        | v21;
    v44 = rd32(s, v6 + 44u);
    if (!v44 && v22 > 1u) {
        v24 = (rd32(s, base + 9720968u) >= 32u)
            ? ((((rd8(s, v14 - 2u) & 0x40u) > 0u) ? 1u : 0u) << 11)
            : ((u32)g_ctx060[rd8(s, v14 - 2u)] << 10);
        v23 |= v24;
        if (v22 > 2u)
            v23 |= (((rd8(s, v14 - 3u) & 0x40u) > 0u) ? 1u : 0u) << 12;
    }
    if (rd32(s, base + 9720968u) <= 32u) {
        u32 v26 = v10 & 0xE0u;
        u32 v27 = (((rd8(s, v14 - 2u) & 0xE0u) == v26)
                || ((rd8(s, v14 - 3u) & 0xE0u) == v26)
                || ((rd8(s, v14 - 4u) & 0xE0u) == v26)) ? 1u : 0u;
        u32 v15b = ((cprev & 0xE0u) == v26) ? 1u : 0u;
        v25 = ((u32)g_ctx060[v43] << 13) | ((v15b | v27) << 15);
    } else {
        v25 = ((v10 >= 0x40u) ? 1u : 0u) << 14;
    }
    v28 = rd8(s, v14 - 8u);
    v29 = rd8(s, v14 - 12u);
    v30b = rd8(s, v14 - 4u);
    v30b = (((v44 > 0u) ? 1u : 0u) << 16)
         | ((((rd8(s, base + 2u * (v30b | (v28 << 8)) + 9730345u) == (u8)v10) ? 1u : 0u) << 19))
         | ((((rd8(s, base + 9722152u + 32u * (u32)rd8(s, v14 - rd32(s, base + 10910128u))
                      + rd32(s, base + 10910128u)) == (u8)v10) ? 1u : 0u) << 18))
         | ((((rd8(s, base + 2u * (v29 ^ (32u * (v28 ^ (v30b << 6)))) + 9861416u) == (u8)v10) ? 1u : 0u) << 19))
         | v25 | v23;
    if (rd8(s, v7 + 1u))
        v31 = rd8(s, rd32(s, v7 + 4u) + 2u * v41 + 3u);
    else
        v31 = 32u;
    v32 = (((v31 == v10) ? 1u : 0u) << 19) | v30b;
    if (v32 >= 0x200000u) s->error = 1;
    v33 = (base + 1328208u + 4u * v32) & ~0xFu;
    (void)rd8(s, v33);
    return v32;
}

static int f_4FF010(PpmdLegDec *s, u32 base, u32 a2)
{
    u32 v3 = rd32(s, base + 1084u);
    if (!v3) { s->error = 1; return 0; }
    if (rd32(s, base + 9720960u) >= 16u || (rd8(s, v3) & 0xFu) >= 3u) {
        u32 v7 = rd32(s, base + 9716848u);
        u32 i;
        for (i = rd32(s, v7 + 16u); i; i = rd32(s, i + 16u)) {
            if (rd32(s, v7 + 0u)) break;
            v7 = i;
        }
        if (!rd32(s, v7 + 16u) || rd8(s, rd32(s, v7 + 0u) + 1u))
            return 1;
        {
            u32 v10 = f_4FE4D0(s, base, a2);
            u32 v11 = f_4FE6A0(s, base, v7, a2);
            return (rd16(s, base + 4u * v10 + 1106u) * (u32)rd16(s, base + 4u * v11 + 17488u)
                  > rd16(s, base + 4u * v10 + 1104u) * (u32)rd16(s, base + 4u * v11 + 17490u))
                  ? 1 : 0;
        }
    }
    return 0;
}

static i32 f_4FF150(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v3 = a2;
    u32 v5 = base;
    i32 v6 = -33554432;
    i32 v28 = 180 - 100 * ((rd32(s, base + 9720968u) > 32u) ? 1 : 0);
    if (rd32(s, a2 + 0u)) {
        u32 v4 = rd32(s, a2 + 0u);
        if (rd8(s, v4 + 1u)) {
            u32 v11 = f_4A8500(s, a2);
            i32 v12 = (i32)(u16)(rd16(s, v4 + 2u) - (u16)v11);
            u32 v27 = (u32)v12;
            u32 v13 = f_4FE970(s, base, 0u, (u32)v12, a2, a3, (i32)rd8(s, v4 + 1u) + 1);
            u16 v14 = rd16(s, base + 4u * v13 + 541776u);
            if (v14) {
                u32 v15 = v14;
                u32 v16 = logtab_498EA0(v15 + rd16(s, base + 4u * v13 + 541778u));
                u32 v17 = logtab_498EA0(v15) - v16;
                u32 v18 = f_4FECF0(s, base, 0u, (u32)v12, a2, a3, (i32)rd8(s, v4 + 1u) + 1);
                u16 v19 = rd16(s, base + 4u * v18 + 1328208u);
                if (v19) {
                    u32 v20 = v19;
                    u32 v29 = logtab_498EA0(v20 + rd16(s, base + 4u * v18 + 1328210u));
                    u32 v21 = logtab_498EA0((u32)v12) - v29;
                    u32 v22 = v21 - logtab_498EA0(v27 + 10u * (rd8(s, v4 + 1u) + 2u));
                    v6 = (i32)(v17 + logtab_498EA0(v20) + v22);
                } else {
                    u32 v23 = logtab_498EA0((u32)v12 + 10u * (rd8(s, v4 + 1u) + 2u));
                    v6 = (i32)(logtab_498EA0(rd8(s, rd32(s, v4 + 4u))) - v23 + v17);
                }
            } else {
                u32 v24 = logtab_498EA0((u32)rd16(s, v4 + 2u) + 10u * (rd8(s, v4 + 1u) + 2u));
                v6 = (i32)(logtab_498EA0(rd8(s, rd32(s, v4 + 4u))) - v24);
            }
            v3 = a2;
        } else {
            u32 v7 = f_4FE6A0(s, base, a2, a3);
            u16 v8 = rd16(s, base + 4u * v7 + 17488u);
            if (v8) {
                u32 v9 = rd16(s, base + 4u * v7 + 17490u);
                u32 v10 = logtab_498EA0(v9 + v8);
                v6 = (i32)(logtab_498EA0(v9) - v10);
            }
        }
    }
    {
        u32 v25;
        u32 avg = (rd32(s, v3 + 68u) + 2u * rd32(s, v3 + 64u))
                / (2u * rd32(s, v3 + 68u));
        u32 num = (u32)(v6 << 7) - (u32)v28 * avg;
        v25 = num >> 7;
        if (!rd32(s, v3 + 44u))
            v25 += 3000u * ((rd32(s, v5 + 9720968u) < 32u) ? 1u : 0u) + 1000u;
        return (i32)(v25 + 90u * rd32(s, v3 + 8u));
    }
}

static u32 f_4FF380(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v3 = rd32(s, a2 + 0u);
    u32 v4 = 0;
    if (rd32(s, a2 + 0u)) {
        wr32(s, a2 + 12u, (u32)rd8(s, v3 + 1u) + 1u);
        if (rd8(s, v3 + 1u)) {
            i32 v8 = 0;
            for (;;) {
                u32 v10 = rd32(s, base + 1060u);
                if (rd32(s, base + 4u * (u32)rd8(s, rd32(s, v3 + 4u) + 2u * (u32)v8 + 1u) + 36u) != v10) {
                    u32 v11 = rd32(s, v3 + 4u) + 2u * (u32)v8;
                    wr32(s, base + 4u * (u32)rd8(s, v11 + 1u) + 36u, v10);
                    v4 += rd8(s, v11);
                    if (rd8(s, v11 + 1u) == rd8(s, a3)) break;
                }
                ++v8;
                if (v8 > (i32)rd8(s, v3 + 1u)) goto LABEL17;
            }
            wr32(s, a2 + 12u, (u32)v8);
            {
                u32 v12 = rd8(s, v3 + 1u);
                u32 v16 = v4;
                if ((u32)v8 < v12) {
                    u32 v13 = rd32(s, v3 + 4u) + 2u * (u32)v8;
                    u32 v14 = v12 - (u32)v8;
                    do {
                        u32 v15 = rd8(s, v13 + 3u);
                        v13 += 2u;
                        if (rd32(s, base + 4u * v15 + 36u) != rd32(s, base + 1060u))
                            v16 += rd8(s, v13);
                        --v14;
                    } while (v14);
                    v4 = v16;
                }
            }
LABEL17:
            if (v4 && (i32)rd32(s, a2 + 12u) <= (i32)rd8(s, v3 + 1u))
                return 1;
        } else {
            u32 v6 = rd8(s, v3 + 3u);
            if (rd32(s, base + 4u * v6 + 36u) != rd32(s, base + 1060u) && v6 == rd8(s, a3)) {
                wr32(s, a2 + 12u, 0);
                return 1;
            }
        }
    }
    return 0;
}

static u32 f_5022D0(PpmdLegDec *s, u32 this_, u32 a2)
{
    u32 v2 = rd8(s, this_ + 1u);
    if (v2)
        return rd32(s, this_ + 4u) + (u32)(u16)(v2 < 256u ? g_tab360[v2] : 256u) + 4u * a2;
    return this_ + 4u * a2 + 4u;
}

static u32 f_502300(PpmdLegDec *s, u32 base, u32 a2)
{
    u32 result;
    (void)a2;
    result = heap_alloc(s, base + 8u, 16u);
    if (result) {
        wr32(s, result + 0u, 0);
        wr32(s, result + 4u, 0);
        wr32(s, result + 8u, 0);
        wr32(s, result + 12u, 0);
        wr32(s, base + 12u, rd32(s, base + 12u) + 1u);
        wr8(s, result, rd8(s, base + 1064u));
    }
    return result;
}

static u32 new_ctx(PpmdLegDec *s, u32 base, u32 order, u8 p40)
{
    u32 d = sm_alloc(s, 0x54u);
    (void)base;
    if (!d) return 0;
    f_4FD040(s, d, order, p40);
    return d;
}

static u32 init_4FF490(PpmdLegDec *s, u32 base, u32 model_size, u32 order, u32 flags)
{
    u32 v4, v5, v6, v7, v8, v9, v10, v11, v12, v14, v16, v17, v19, v21, v22, v24;
    u32 v25, v27, v29, v31, v32, v34, v35, v37, v38, v40, v42, v43, v45, v46, v48;
    u32 v49, v51, v52, v54, v56, v57, v59, v60, v62, v63, v65, v66, v68, v69, v71, v73, v74;
    u32 v77, v79, v80, v81, v83, v84, v85, v87, v88, v91, v93, v94, v96, v98, v99, v100;
    u32 v101, v102, v104, v105, v107, v109, v111, i, j;
    u32 v116, v117, v118, v119;
    v4 = base;
    v5 = base + 8u;
    wr32(s, v5 + 8u, 0);
    wr32(s, v5 + 12u, 0);
    wr32(s, base + 28u, order);
    wr32(s, base + 24u, model_size);
    wr32(s, base + 32u, flags);
    if (!heap_mgr_init(s, base + 8u, model_size)) return 0;
    v6 = rd32(s, base + 20u);
    wr32(s, base + 1076u, 32u);
    v7 = rd32(s, v6 + 4u);
    wr32(s, base + 1080u, v7);
    wr32(s, v7 + 0u, 0);
    wr32(s, v7 + 4u, 0);
    wr32(s, v7 + 8u, 0);
    wr32(s, v7 + 12u, 0);
    wr32(s, v7 + 16u, 0);
    wr32(s, v7 + 20u, 0);
    wr32(s, v7 + 24u, 0);
    wr32(s, v7 + 28u, 0);
    wr32(s, base + 1100u, 12u);
    wr8(s, base + 1064u, 0);
    memset(s->mem + base + 36u, 0, 0x400u);
    wr32(s, base + 1060u, 1u);
    wr32(s, base + 1068u, 0u);
    wr32(s, base + 8u, 0);
    wr32(s, base + 12u, 0);
    wr8(s, base + 1072u, 0);
    v8 = heap_alloc(s, base + 8u, 16u);
    if (v8) {
        wr32(s, v8 + 0u, 0);
        wr32(s, v8 + 4u, 0);
        wr32(s, v8 + 8u, 0);
        wr32(s, v8 + 12u, 0);
        {
            u8 v10 = rd8(s, base + 1064u);
            wr32(s, base + 12u, rd32(s, base + 12u) + 1u);
            wr8(s, v8, v10);
        }
        v9 = v8;
    } else {
        v9 = 0;
    }
    v11 = rd8(s, v9 + 1u);
    if (v11) v12 = rd32(s, v9 + 4u) + (u32)(u16)(v11 < 256u ? g_tab360[v11] : 256u);
    else v12 = v9 + 4u;
    wr32(s, v12, 0);
    wr8(s, v9 + 3u, 32);
    wr8(s, v9 + 2u, 0);
    wr8(s, base + 9720980u, 0);
    v14 = new_ctx(s, base, 0, 1);
    wr32(s, base + 9716844u, v14);
    wr32(s, base + 9716848u, v14);
    wr32(s, v14 + 4u, v9);
    wr32(s, v14 + 0u, v9);
    if (order >= 1u) {
        v16 = new_ctx(s, base, 1, 1);
        wr32(s, v16 + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v16);
        wr32(s, rd32(s, base + 9716848u) + 36u, v16);
        v17 = ((rd8(s, base + 32u) & 1u) == 0u);
        wr32(s, base + 9716848u, v16);
        if (!v17) {
            v19 = new_ctx(s, base, 1, 1);
            wr32(s, base + 9720992u, v19);
            wr32(s, v16 + 20u, v19);
            wr32(s, rd32(s, base + 9720992u) + 24u, v16);
            wr32(s, v16 + 32u, rd32(s, base + 9720992u));
            wr32(s, rd32(s, base + 9720992u) + 16u, rd32(s, base + 9716844u));
            wr32(s, rd32(s, base + 9720992u) + 44u, 1u);
            v21 = new_ctx(s, base, 1, 1);
            v22 = rd32(s, base + 9720992u);
            wr32(s, base + 9720996u, v21);
            wr32(s, v22 + 20u, v21);
            wr32(s, rd32(s, base + 9720996u) + 24u, rd32(s, base + 9720992u));
            wr32(s, rd32(s, base + 9720992u) + 32u, rd32(s, base + 9720996u));
            wr32(s, rd32(s, base + 9720996u) + 16u, rd32(s, base + 9716844u));
            wr32(s, rd32(s, base + 9720996u) + 44u, 1u);
            wr8(s, rd32(s, base + 9720996u) + 40u, 0);
            v24 = new_ctx(s, base, 1, 1);
            v25 = rd32(s, base + 9720996u);
            wr32(s, base + 9721000u, v24);
            wr32(s, v25 + 20u, v24);
            wr32(s, rd32(s, base + 9721000u) + 24u, rd32(s, base + 9720996u));
            wr32(s, rd32(s, base + 9720996u) + 32u, rd32(s, base + 9721000u));
            wr32(s, rd32(s, base + 9721000u) + 16u, rd32(s, base + 9716844u));
            wr32(s, rd32(s, base + 9721000u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721000u) + 40u, 0);
        }
    }
    if (order >= 2u) {
        v27 = new_ctx(s, base, 2, 1);
        wr32(s, v27 + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v27);
        wr32(s, rd32(s, base + 9716848u) + 36u, v27);
        v17 = ((rd8(s, base + 32u) & 1u) == 0u);
        wr32(s, base + 9716848u, v27);
        if (!v17) {
            v29 = new_ctx(s, base, 2, 1);
            wr32(s, base + 9721004u, v29);
            wr32(s, v27 + 32u, v29);
            wr32(s, v27 + 20u, rd32(s, base + 9721004u));
            wr32(s, rd32(s, base + 9721004u) + 24u, v27);
            wr32(s, rd32(s, base + 9721004u) + 16u, rd32(s, base + 9720992u));
            wr32(s, rd32(s, base + 9721004u) + 44u, 1u);
            v31 = new_ctx(s, base, 2, 1);
            v32 = rd32(s, base + 9721004u);
            wr32(s, base + 9721008u, v31);
            wr32(s, v32 + 32u, v31);
            wr32(s, rd32(s, base + 9721004u) + 20u, rd32(s, base + 9721008u));
            wr32(s, rd32(s, base + 9721008u) + 24u, rd32(s, base + 9721004u));
            wr32(s, rd32(s, base + 9721008u) + 16u, rd32(s, base + 9720996u));
            wr32(s, rd32(s, base + 9721008u) + 44u, 1u);
            v34 = new_ctx(s, base, 2, 1);
            v35 = rd32(s, base + 9720992u);
            wr32(s, base + 9721012u, v34);
            wr32(s, v35 + 36u, v34);
            wr32(s, rd32(s, base + 9721008u) + 20u, rd32(s, base + 9721012u));
            wr32(s, rd32(s, base + 9721012u) + 24u, rd32(s, base + 9721008u));
            wr32(s, rd32(s, base + 9721012u) + 16u, rd32(s, rd32(s, base + 9716844u) + 28u));
            wr32(s, rd32(s, base + 9721012u) + 44u, 2u);
            wr8(s, rd32(s, base + 9721012u) + 40u, 0);
            v37 = new_ctx(s, base, 2, 1);
            v38 = rd32(s, base + 9721012u);
            wr32(s, base + 9721016u, v37);
            wr32(s, v38 + 32u, v37);
            wr32(s, rd32(s, base + 9721012u) + 20u, rd32(s, base + 9721016u));
            wr32(s, rd32(s, base + 9721016u) + 24u, rd32(s, base + 9721012u));
            wr32(s, rd32(s, base + 9721016u) + 16u, rd32(s, base + 9720992u));
            wr32(s, rd32(s, base + 9721016u) + 44u, 2u);
        }
    }
    if (order >= 3u) {
        v40 = new_ctx(s, base, 3, 1);
        wr32(s, v40 + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v40);
        wr32(s, rd32(s, base + 9716848u) + 36u, v40);
        v17 = ((rd8(s, base + 32u) & 1u) == 0u);
        wr32(s, base + 9716848u, v40);
        if (!v17) {
            v42 = new_ctx(s, base, 3, 1);
            v43 = rd32(s, base + 9721008u);
            wr32(s, base + 9721020u, v42);
            wr32(s, v43 + 36u, v42);
            wr32(s, v40 + 20u, rd32(s, base + 9721020u));
            wr32(s, rd32(s, base + 9721020u) + 24u, v40);
            wr32(s, rd32(s, base + 9721020u) + 16u, rd32(s, rd32(s, base + 9716844u) + 28u));
            wr32(s, rd32(s, base + 9721020u) + 44u, 1u);
            v45 = new_ctx(s, base, 3, 1);
            v46 = rd32(s, base + 9721016u);
            wr32(s, base + 9721024u, v45);
            wr32(s, v46 + 36u, v45);
            wr32(s, rd32(s, base + 9721020u) + 20u, rd32(s, base + 9721024u));
            wr32(s, rd32(s, base + 9721024u) + 24u, rd32(s, base + 9721020u));
            wr32(s, rd32(s, base + 9721024u) + 16u, rd32(s, base + 9721012u));
            wr32(s, rd32(s, base + 9721024u) + 44u, 2u);
            wr8(s, rd32(s, base + 9721024u) + 40u, 0);
            v48 = new_ctx(s, base, 3, 1);
            v49 = rd32(s, base + 9721024u);
            wr32(s, base + 9721028u, v48);
            wr32(s, v49 + 32u, v48);
            wr32(s, rd32(s, base + 9721024u) + 20u, rd32(s, base + 9721028u));
            wr32(s, rd32(s, base + 9721028u) + 24u, rd32(s, base + 9721024u));
            wr32(s, rd32(s, base + 9721028u) + 16u, rd32(s, base + 9721016u));
            wr32(s, rd32(s, base + 9721028u) + 44u, 2u);
            v51 = new_ctx(s, base, 3, 1);
            v52 = rd32(s, base + 9721004u);
            wr32(s, base + 9721032u, v51);
            wr32(s, v52 + 36u, v51);
            wr32(s, rd32(s, base + 9721028u) + 20u, rd32(s, base + 9721032u));
            wr32(s, rd32(s, base + 9721032u) + 24u, rd32(s, base + 9721028u));
            wr32(s, rd32(s, base + 9721032u) + 16u, rd32(s, base + 9721012u));
            wr32(s, rd32(s, base + 9721032u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721032u) + 40u, 0);
        }
    }
    if (order >= 4u) {
        v54 = new_ctx(s, base, 4, 1);
        wr32(s, v54 + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v54);
        wr32(s, rd32(s, base + 9716848u) + 36u, v54);
        v17 = ((rd8(s, base + 32u) & 1u) == 0u);
        wr32(s, base + 9716848u, v54);
        if (!v17) {
            v56 = new_ctx(s, base, 4, 1);
            v57 = rd32(s, base + 9721020u);
            wr32(s, base + 9721036u, v56);
            wr32(s, v57 + 36u, v56);
            wr32(s, v54 + 20u, rd32(s, base + 9721036u));
            wr32(s, rd32(s, base + 9721036u) + 24u, v54);
            wr32(s, rd32(s, base + 9721036u) + 16u, rd32(s, rd32(s, rd32(s, base + 9716844u) + 28u) + 28u));
            wr32(s, rd32(s, base + 9721036u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721036u) + 40u, 0);
            v59 = new_ctx(s, base, 4, 1);
            v60 = rd32(s, base + 9721036u);
            wr32(s, base + 9721040u, v59);
            wr32(s, v60 + 32u, v59);
            wr32(s, rd32(s, base + 9721036u) + 20u, rd32(s, base + 9721040u));
            wr32(s, rd32(s, base + 9721040u) + 24u, rd32(s, base + 9721036u));
            wr32(s, rd32(s, base + 9721040u) + 16u, rd32(s, base + 9721004u));
            wr32(s, rd32(s, base + 9721040u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721040u) + 40u, 0);
            v62 = new_ctx(s, base, 4, 1);
            v63 = rd32(s, base + 9721040u);
            wr32(s, base + 9721044u, v62);
            wr32(s, v63 + 32u, v62);
            wr32(s, rd32(s, base + 9721040u) + 20u, rd32(s, base + 9721044u));
            wr32(s, rd32(s, base + 9721044u) + 24u, rd32(s, base + 9721040u));
            wr32(s, rd32(s, base + 9721044u) + 16u, rd32(s, base + 9721008u));
            wr32(s, rd32(s, base + 9721044u) + 44u, 1u);
            v65 = new_ctx(s, base, 4, 1);
            v66 = rd32(s, base + 9721028u);
            wr32(s, base + 9721048u, v65);
            wr32(s, v66 + 36u, v65);
            wr32(s, rd32(s, base + 9721044u) + 20u, rd32(s, base + 9721048u));
            wr32(s, rd32(s, base + 9721048u) + 24u, rd32(s, base + 9721044u));
            wr32(s, rd32(s, base + 9721048u) + 16u, rd32(s, base + 9721024u));
            wr32(s, rd32(s, base + 9721048u) + 44u, 2u);
            wr8(s, rd32(s, base + 9721048u) + 40u, 0);
            v68 = new_ctx(s, base, 4, 1);
            v69 = rd32(s, base + 9721048u);
            wr32(s, base + 9721052u, v68);
            wr32(s, v69 + 32u, v68);
            wr32(s, rd32(s, base + 9721048u) + 20u, rd32(s, base + 9721052u));
            wr32(s, rd32(s, base + 9721052u) + 24u, rd32(s, base + 9721048u));
            wr32(s, rd32(s, base + 9721052u) + 16u, rd32(s, base + 9721028u));
            wr32(s, rd32(s, base + 9721052u) + 44u, 2u);
            wr8(s, rd32(s, base + 9721052u) + 40u, 0);
        }
    }
    if (order >= 5u) {
        v71 = new_ctx(s, base, 5, 1);
        wr32(s, v71 + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v71);
        wr32(s, rd32(s, base + 9716848u) + 36u, v71);
        v17 = ((rd8(s, base + 32u) & 1u) == 0u);
        wr32(s, base + 9716848u, v71);
        if (!v17) {
            v73 = new_ctx(s, base, 5, 1);
            v74 = rd32(s, base + 9721044u);
            wr32(s, base + 9721056u, v73);
            wr32(s, v74 + 36u, v73);
            wr32(s, v71 + 20u, rd32(s, base + 9721056u));
            wr32(s, rd32(s, base + 9721056u) + 24u, v71);
            wr32(s, rd32(s, base + 9721056u) + 16u, rd32(s, base + 9721020u));
            wr32(s, rd32(s, base + 9721056u) + 44u, 1u);
            v71 = rd32(s, base + 9721056u);
        }
        wr8(s, base + 9720980u, 1);
        wr32(s, base + 1100u, 8u);
    } else {
        v71 = 0;
    }
    if (order >= 6u) {
        if (order < 8u) {
            v77 = new_ctx(s, base, 6, 1);
            wr32(s, v77 + 16u, rd32(s, base + 9716848u));
            wr32(s, rd32(s, base + 9716848u) + 28u, v77);
            wr32(s, rd32(s, base + 9716848u) + 36u, v77);
            wr32(s, base + 9716848u, v77);
            v71 = v77;
        }
        if (rd8(s, base + 32u) & 1u) {
            v79 = new_ctx(s, base, 6, 1);
            v80 = rd32(s, base + 9721056u);
            wr32(s, base + 9721060u, v79);
            wr32(s, v80 + 36u, v79);
            wr32(s, v71 + 20u, rd32(s, base + 9721060u));
            wr32(s, rd32(s, base + 9721060u) + 24u, v71);
            wr32(s, rd32(s, base + 9721060u) + 16u, rd32(s, base + 9721036u));
            wr32(s, rd32(s, base + 9721060u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721060u) + 40u, 0);
            v81 = rd32(s, base + 9721060u);
            v83 = new_ctx(s, base, 6, 1);
            v84 = rd32(s, base + 9721060u);
            wr32(s, base + 9721064u, v83);
            wr32(s, v84 + 32u, v83);
            wr32(s, v81 + 20u, rd32(s, base + 9721064u));
            wr32(s, rd32(s, base + 9721064u) + 24u, v81);
            wr32(s, rd32(s, base + 9721064u) + 16u, rd32(s, base + 9721040u));
            wr32(s, rd32(s, base + 9721064u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721064u) + 40u, 0);
            v85 = rd32(s, base + 9721064u);
            v87 = new_ctx(s, base, 6, 1);
            v88 = rd32(s, base + 9721064u);
            wr32(s, base + 9721068u, v87);
            wr32(s, v88 + 32u, v87);
            wr32(s, v85 + 20u, rd32(s, base + 9721068u));
            wr32(s, rd32(s, base + 9721068u) + 24u, v85);
            wr32(s, rd32(s, base + 9721068u) + 16u, rd32(s, base + 9721044u));
            wr32(s, rd32(s, base + 9721068u) + 44u, 1u);
            v71 = rd32(s, base + 9721068u);
        }
    }
    if (order >= 7u) {
        if (order < 8u) {
            v91 = new_ctx(s, base, 7, 1);
            wr32(s, v91 + 16u, rd32(s, base + 9716848u));
            wr32(s, rd32(s, base + 9716848u) + 28u, v91);
            wr32(s, rd32(s, base + 9716848u) + 36u, v91);
            wr32(s, base + 9716848u, v91);
            v71 = v91;
        }
        if (rd8(s, base + 32u) & 1u) {
            v93 = new_ctx(s, base, 7, 1);
            v94 = rd32(s, base + 9721068u);
            wr32(s, base + 9721072u, v93);
            wr32(s, v94 + 36u, v93);
            wr32(s, v71 + 20u, rd32(s, base + 9721072u));
            wr32(s, rd32(s, base + 9721072u) + 24u, v71);
            wr32(s, rd32(s, base + 9721072u) + 16u, rd32(s, base + 9721056u));
            wr32(s, rd32(s, base + 9721072u) + 44u, 1u);
        }
    }
    wr8(s, rd32(s, base + 9716848u) + 40u, 0);
    if (order >= 8u) {
        wr8(s, rd32(s, base + 9716848u) + 52u, 1);
        v96 = new_ctx(s, base, 8, 0);
        wr32(s, v96 + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v96);
        wr32(s, rd32(s, base + 9716848u) + 36u, v96);
        v17 = ((rd8(s, base + 32u) & 1u) == 0u);
        wr32(s, base + 9716848u, v96);
        wr8(s, base + 9720980u, 1);
        wr32(s, base + 1100u, 12u);
        if (!v17) {
            v98 = new_ctx(s, base, 8, 1);
            v99 = rd32(s, base + 9721072u);
            wr32(s, base + 9721076u, v98);
            wr32(s, v99 + 36u, v98);
            wr32(s, v96 + 20u, rd32(s, base + 9721076u));
            wr32(s, rd32(s, base + 9721076u) + 24u, v96);
            wr32(s, rd32(s, base + 9721076u) + 16u, rd32(s, base + 9721060u));
            wr32(s, rd32(s, base + 9721076u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721076u) + 40u, 0);
            v101 = new_ctx(s, base, 8, 1);
            v102 = rd32(s, base + 9721076u);
            wr32(s, base + 9721080u, v101);
            wr32(s, v102 + 32u, v101);
            wr32(s, rd32(s, base + 9721076u) + 20u, rd32(s, base + 9721080u));
            wr32(s, rd32(s, base + 9721080u) + 24u, rd32(s, base + 9721076u));
            wr32(s, rd32(s, base + 9721080u) + 16u, rd32(s, base + 9721064u));
            wr32(s, rd32(s, base + 9721080u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721080u) + 40u, 0);
            v104 = new_ctx(s, base, 8, 1);
            v105 = rd32(s, base + 9721080u);
            wr32(s, base + 9721084u, v104);
            wr32(s, v105 + 32u, v104);
            wr32(s, rd32(s, base + 9721080u) + 20u, rd32(s, base + 9721084u));
            wr32(s, rd32(s, base + 9721084u) + 24u, rd32(s, base + 9721080u));
            wr32(s, rd32(s, base + 9721084u) + 16u, rd32(s, base + 9721068u));
            wr32(s, rd32(s, base + 9721084u) + 44u, 1u);
            wr8(s, rd32(s, base + 9721084u) + 40u, 0);
        }
    }
    if (order >= 12u) {
        wr8(s, rd32(s, base + 9716848u) + 52u, 1);
        v107 = new_ctx(s, base, 12, 0);
        wr32(s, v107 + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v107);
        wr32(s, rd32(s, base + 9716848u) + 36u, v107);
        wr32(s, base + 9716848u, v107);
        wr8(s, base + 9720980u, 1);
        wr32(s, base + 1100u, 16u);
    }
    if (order >= 16u) {
        wr8(s, rd32(s, base + 9716848u) + 52u, 1);
        v109 = new_ctx(s, base, 16, 0);
        wr32(s, v109 + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v109);
        wr32(s, rd32(s, base + 9716848u) + 36u, v109);
        wr32(s, base + 9716848u, v109);
        wr8(s, base + 9720980u, 1);
        wr32(s, base + 1100u, 16u);
    }
    for (i = 20u; i <= order; i += 4u) {
        u32 v111d;
        wr8(s, rd32(s, base + 9716848u) + 52u, 1);
        v111d = sm_alloc(s, 0x54u);
        if (v111d) {
            wr32(s, v111d + 0u, 0);
            wr32(s, v111d + 8u, i);
            wr32(s, v111d + 12u, 0xFFFFFFFFu);
            wr32(s, v111d + 36u, 0);
            wr32(s, v111d + 32u, 0);
            wr32(s, v111d + 28u, 0);
            wr32(s, v111d + 24u, 0);
            wr32(s, v111d + 20u, 0);
            wr32(s, v111d + 16u, 0);
            wr8(s, v111d + 40u, 0);
            wr32(s, v111d + 44u, 0);
            wr32(s, v111d + 48u, 0);
            wr8(s, v111d + 52u, 0);
            wr8(s, v111d + 53u, 1);
            wr8(s, v111d + 54u, 0);
            wr8(s, v111d + 55u, 0);
            wr32(s, v111d + 56u, (u32)-33554432);
            wr8(s, v111d + 60u, 0);
            wr32(s, v111d + 64u, 16u - i);
            wr32(s, v111d + 68u, 5u);
        } else {
            v111d = 0;
        }
        wr32(s, v111d + 16u, rd32(s, base + 9716848u));
        wr32(s, rd32(s, base + 9716848u) + 28u, v111d);
        wr32(s, rd32(s, base + 9716848u) + 36u, v111d);
        wr32(s, base + 1100u, i);
        wr32(s, base + 9716848u, v111d);
        wr8(s, base + 9720980u, 1);
    }
    for (j = rd32(s, base + 9716844u); j; j = rd32(s, j + 28u)) {
        u32 k;
        for (k = rd32(s, j + 20u); k; k = rd32(s, k + 20u)) {
            u32 v114 = rd32(s, k + 16u);
            if (v114 && rd32(s, v114 + 24u))
                wr32(s, v114 + 28u, k);
        }
    }
    wr32(s, base + 9720960u, 0);
    for (i = 0; i < 4096u; ++i) {
        wr16(s, base + 1104u + 4u * i, 2u);
        wr16(s, base + 1104u + 4u * i + 2u, (u16)(6u * (i & 0xFu) + 4u));
    }
    memset(s->mem + base + 17488u, 0, 0x80000u);
    memset(s->mem + base + 541776u, 0, 0x40000u);
    for (i = 0; i < 0x10000u; ++i) {
        u32 v119 = base + 803920u + 8u * i;
        wr32(s, v119, 16u * ((i & 0x1Fu) + 1u));
        wr16(s, v119 + 4u, 7u);
        wr16(s, v119 + 6u, 3u);
    }
    memset(s->mem + base + 1328208u, 0, 0x800000u);
    wr32(s, base + 9716816u, 0);
    wr32(s, base + 9716820u, 0);
    wr32(s, base + 9716824u, 0);
    wr32(s, base + 9716828u, 0);
    wr32(s, base + 9716832u, 0);
    wr32(s, base + 9716836u, 0);
    wr32(s, base + 1096u, 0);
    wr32(s, base + 1092u, 0);
    wr32(s, base + 9716840u, 0);
    wr32(s, base + 9716852u, 0);
    wr32(s, base + 9716860u, 0);
    memset(s->mem + base + 9717888u, 0, 0x400u);
    memset(s->mem + base + 9718912u, 0, 0x400u);
    memset(s->mem + base + 9719936u, 0, 0x400u);
    memset(s->mem + base + 9716864u, 0, 0x400u);
    wr8(s, base + 9720964u, 0);
    wr32(s, base + 9720968u, 0);
    wr32(s, base + 9720972u, 0);
    wr32(s, base + 9720976u, 0);
    wr32(s, base + 9720984u, 0);
    wr32(s, base + 9720988u, 0);
    wr32(s, base + 9721092u, 0);
    wr32(s, base + 9721088u, 0);
    wr32(s, base + 9721100u, 0);
    wr32(s, base + 9721096u, 0);
    memset(s->mem + base + 9721104u, 0, 0x200u);
    memset(s->mem + base + 9721616u, 0, 0x200u);
    wr32(s, base + 9722144u, 0);
    wr32(s, base + 9722148u, 0x3FF00000u); /* 1.0 */
    wr32(s, base + 9722128u, 0);
    wr32(s, base + 9722132u, 0);
    wr32(s, base + 1084u, 0);
    wr8(s, base + 1088u, 0);
    wr32(s, base + 9722136u, 0);
    wr32(s, base + 10909996u, 0);
    wr32(s, base + 10909992u, 0);
    memset(s->mem + base + 9722152u, 0xAB, 0x2000u);
    memset(s->mem + base + 9730344u, 0xAB, 0x20000u);
    memset(s->mem + base + 9861416u, 0xAB, 0x100000u);
    memset(s->mem + base + 10910000u, 0, 0x80u);
    wr32(s, base + 10910144u, rd32(s, base + 1076u) - 1u);
    wr32(s, base + 10910128u, 0);
    wr32(s, base + 10910132u, 0);
    wr32(s, base + 10910140u, 0);
    wr32(s, base + 10910148u, 8u);
    wr32(s, base + 10910160u, 0);
    wr32(s, base + 10910156u, 0);
    wr32(s, base + 10910152u, 0);
    return v4;
}

static u32 f_502110(PpmdLegDec *s, u32 base, u32 a2);
static char f_500A00(PpmdLegDec *s, u32 base);

static u32 f_500590(PpmdLegDec *s, u32 base)
{
    u32 v1 = base, v2, i, j, v5, v6, v7, v8, v9, v10, v12, v13, v14, result;
    v2 = base + 8u;
    heap_stats2(s, v2);
    heap_stats2(s, v2);
    heap_reset_all(s, v2);
    for (i = rd32(s, base + 9716848u); i; i = rd32(s, i + 16u)) {
        for (j = i; j; j = rd32(s, j + 20u)) {
            wr32(s, j + 4u, 0);
            wr32(s, j + 0u, 0);
            wr32(s, j + 12u, 0xFFFFFFFFu);
        }
    }
    v5 = heap_alloc(s, v2, 16u);
    if (v5) {
        wr32(s, v5 + 0u, 0);
        wr32(s, v5 + 4u, 0);
        wr32(s, v5 + 8u, 0);
        wr32(s, v5 + 12u, 0);
        v6 = (u32)rd8(s, base + 1064u);
        wr32(s, base + 12u, rd32(s, base + 12u) + 1u);
        wr8(s, v5, (u8)v6);
    } else {
        v5 = 0;
    }
    v7 = rd8(s, v5 + 1u);
    if (v7) v8 = rd32(s, v5 + 4u) + (u32)(u16)(v7 < 256u ? g_tab360[v7] : 256u);
    else v8 = v5 + 4u;
    wr32(s, v8, 0);
    wr8(s, v5 + 3u, 32);
    wr8(s, v5 + 2u, 0);
    wr32(s, rd32(s, base + 9716844u) + 0u, v5);
    wr32(s, rd32(s, base + 9716844u) + 4u, v5);
    memset(s->mem + base + 36u, 0, 0x400u);
    wr32(s, base + 9722144u, 0);
    wr32(s, base + 9722148u, 0x3FF00000u);
    wr32(s, base + 1060u, 1u);
    wr8(s, base + 1072u, 0);
    wr32(s, v2, 0);
    wr32(s, base + 12u, 0);
    wr8(s, base + 1064u, 0);
    wr32(s, base + 9716852u, 0);
    wr32(s, base + 9716840u, 0);
    wr8(s, base + 9720964u, 1);
    wr32(s, base + 9716836u, 0);
    wr32(s, base + 1096u, 0);
    wr32(s, base + 1092u, 0);
    memset(s->mem + base + 9717888u, 0, 0x400u);
    memset(s->mem + base + 9718912u, 0, 0x400u);
    memset(s->mem + base + 9719936u, 0, 0x400u);
    memset(s->mem + base + 9716864u, 0, 0x400u);
    v9 = ((rd8(s, base + 32u) & 4u) == 0u);
    v10 = rd32(s, base + 1076u);
    result = v10 - 1u;
    wr32(s, base + 10910140u, 0);
    wr32(s, base + 10910144u, v10 - 1u);
    wr32(s, base + 10910160u, 0);
    wr32(s, base + 10910156u, 0);
    wr32(s, base + 10910152u, 0);
    if (v9) {
        wr32(s, rd32(s, base + 20u) + 16u, 33u);
        wr32(s, base + 1076u, 32u);
        wr32(s, base + 1092u, 0);
        return result;
    }
    v12 = (4u * v10 - 64u) / 5u;
    memcpy(s->mem + rd32(s, base + 1080u),
           s->mem + rd32(s, base + 1080u) + v12, (size_t)(v10 - v12 + 1u));
    result = rd32(s, base + 20u);
    v13 = rd32(s, base + 1076u) - v12;
    v14 = 32u;
    wr32(s, result + 16u, v13 + 1u);
    if (v13 <= 0x20u) {
        wr32(s, base + 1092u, 0);
        return result;
    }
    do {
        result = f_502110(s, base, v14);
        ++v14;
    } while (v14 < v13);
    wr32(s, base + 1092u, 0);
    return result;
}

static void f_500780(PpmdLegDec *s, u32 base, u32 a2, u32 a3);

static void f_500940(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v3 = rd32(s, a2 + 32u);
    if (v3) {
        f_500940(s, base, v3, a3);
        f_500780(s, base, v3, a3);
        if (!rd32(s, v3 + 0u)) {
            u32 v5 = rd32(s, a2 + 4u);
            if (v5) {
                u32 v6 = rd32(s, v5 + 12u);
                if (f_4FD0A0(s, base, rd32(s, v5 + 12u))) {
                    wr32(s, v3 + 0u, v6);
                } else if (v6 && v6 < a3 && v6 >= rd32(s, base + 1080u)) {
                    u32 v7 = f_502300(s, base, 1u);
                    if (v7) {
                        wr32(s, v3 + 0u, v7);
                        wr32(s, v5 + 12u, v7);
                        wr8(s, v7 + 3u, rd8(s, v6));
                        if (rd32(s, v3 + 32u))
                            wr32(s, v7 + 12u, v6 + 1u);
                        wr32(s, f_5022D0(s, v7, 0u), v6 + 1u);
                    } else {
                        wr8(s, base + 1072u, 1);
                    }
                } else {
                    wr32(s, v5 + 12u, a3);
                }
            }
        }
    }
}

static void f_500780(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v3 = rd32(s, a2 + 36u);
    if (v3) {
        if (!rd8(s, a2 + 40u)) s->error = 1;
        f_500940(s, base, v3, a3);
        f_500780(s, base, v3, a3);
        if (!rd32(s, v3 + 0u)) {
            u32 v8 = rd32(s, a2 + 4u);
            if (v8) {
                i32 v9 = (i32)rd32(s, a2 + 12u);
                if (v9 == -1) {
                    u32 v10 = rd8(s, v8 + 1u);
                    if (v10) {
                        i32 v9s = (i32)v10 + 1;
                        u32 v11 = 0;
                        if (v9s > 0) {
                            u32 v12 = rd32(s, v8 + 4u) + 1u;
                            do {
                                if (rd8(s, v12) == rd8(s, a3 - 1u)) v9s = (i32)v11;
                                ++v11;
                                v12 += 2u;
                            } while ((i32)v11 < v9s);
                        }
                        v9 = v9s;
                    } else {
                        v9 = (rd8(s, v8 + 3u) != rd8(s, a3 - 1u)) ? 1 : 0;
                    }
                }
                if (v9 <= (i32)rd8(s, v8 + 1u)) {
                    u32 v13 = f_5022D0(s, v8, (u32)v9);
                    u32 v14 = rd32(s, v13);
                    if ((u8)f_4FD0A0(s, base, rd32(s, v13))) {
                        wr32(s, v3 + 0u, v14);
                    } else if (v14 && v14 < a3 && v14 >= rd32(s, base + 1080u)) {
                        u32 v15 = f_502300(s, base, 1u);
                        if (v15) {
                            wr32(s, v3 + 0u, v15);
                            wr32(s, v13, v15);
                            wr8(s, v15 + 3u, rd8(s, v14));
                            if (rd32(s, v3 + 32u))
                                wr32(s, v15 + 12u, v14 + 1u);
                            wr32(s, f_5022D0(s, v15, 0u), v14 + 1u);
                        } else {
                            wr8(s, base + 1072u, 1);
                        }
                    } else {
                        wr32(s, v13, a3);
                    }
                }
            }
        }
    }
}

static void f_501CE0(PpmdLegDec *s, u32 base, u32 a2, u32 a3, u8 a4)
{
    u32 v4 = a2;
    while (v4) {
        u32 v5 = rd32(s, v4 + 0u);
        if (v5 && !rd8(s, v4 + 54u)) {
            u32 v6 = rd8(s, v5 + 1u);
            if (v6) {
                u32 v7 = rd32(s, v5 + 4u) + 2u * v6;
                u32 v8 = rd8(s, v7 + 3u);
                if (v8 != rd8(s, a3)) {
                    wr8(s, v7 + 2u, (u8)v8);
                    wr8(s, rd32(s, v5 + 4u) + 2u * rd8(s, v5 + 1u) + 3u, rd8(s, a3));
                }
            }
            {
                i32 v9 = (i32)rd32(s, v4 + 12u);
                wr8(s, v4 + 54u, 1);
                if (v9 == -1) {
                    u32 v10 = rd8(s, v5 + 1u);
                    if (v10) {
                        i32 v9s = (i32)v10 + 1;
                        u32 v11 = 0;
                        if (v9s > 0) {
                            u32 v12 = rd32(s, v5 + 4u) + 1u;
                            do {
                                if (rd8(s, v12) == rd8(s, a3)) v9s = (i32)v11;
                                ++v11;
                                v12 += 2u;
                            } while ((i32)v11 < v9s);
                        }
                        v9 = v9s;
                    } else {
                        v9 = (rd8(s, v5 + 3u) != rd8(s, a3)) ? 1 : 0;
                    }
                    wr32(s, v4 + 12u, (u32)v9);
                }
                {
                    u32 v13 = rd8(s, v5 + 1u);
                    i32 v14 = (i32)v13;
                    if (v9 == v14 + 1) {
                        u32 v23 = v5;
                        u32 v15, v24;
                        if (v13) v15 = rd8(s, rd32(s, v5 + 4u) + 2u * (u32)v14 + 3u);
                        else v15 = 32u;
                        if (v13) v24 = rd8(s, rd32(s, v5 + 4u) + 2u * (u32)v14 + 2u);
                        else v24 = 32u;
                        {
                            u32 v16 = f_4FD5E0(s, base, v5, rd8(s, v4 + 40u));
                            if (v16 || (heap_rebuild_all(s, base + 8u),
                                        (v16 = f_4FD5E0(s, base, v23, rd8(s, v4 + 40u))) != 0)) {
                                u32 nb = (u32)rd8(s, v16 + 1u) + 1u;
                                wr8(s, v16 + 1u, (u8)nb);
                                wr8(s, rd32(s, v16 + 4u) + 2u * nb + 3u, (u8)v15);
                                wr8(s, rd32(s, v16 + 4u) + 2u * nb + 2u, (u8)v24);
                                wr32(s, v4 + 0u, v16);
                                {
                                    u8 v18 = rd8(s, a3);
                                    u32 st = rd32(s, v16 + 4u);
                                    wr8(s, st + 2u * (u32)v9 + 1u, v18);
                                    wr8(s, st + 2u * (u32)v9, 0);
                                    wr8(s, v16, (u8)(rd8(s, v16) | (u8)((((v18 & 0x40u) != 0u) ? 1u : 0u) << 7)));
                                }
                                if (rd8(s, v16 + 1u) == 1u) {
                                    wr32(s, base + 8u, rd32(s, base + 8u) + 1u);
                                    wr32(s, base + 12u, rd32(s, base + 12u) - 1u);
                                }
                                if (rd8(s, v4 + 40u)) {
                                    u32 v20 = rd8(s, v16 + 1u);
                                    if (v20)
                                        wr32(s, rd32(s, v16 + 4u)
                                                 + (u32)(u16)(v20 < 256u ? g_tab360[v20] : 256u)
                                                 + 4u * (u32)v9, a3 + 1u);
                                    else
                                        wr32(s, v16 + 4u + 4u * (u32)v9, a3 + 1u);
                                }
                            } else {
                                wr8(s, base + 1072u, 1);
                            }
                        }
                    } else {
                        if (rd8(s, v5 + 1u)) {
                            u32 st = rd32(s, v5 + 4u) + 2u * (u32)v9;
                            wr8(s, st, (u8)(rd8(s, st) + 8u));
                            wr16(s, v5 + 2u, (u16)(rd16(s, v5 + 2u) + 8u));
                        } else {
                            wr8(s, v5 + 2u, (u8)(rd8(s, v5 + 2u) + 8u));
                        }
                        wr32(s, v4 + 12u, f_4FD120(s, v5, (u32)v9, rd8(s, v4 + 40u)));
                    }
                    wr32(s, v4 + 12u, 0xFFFFFFFFu);
                }
            }
        }
        if (!a4) break;
        if (rd32(s, v4 + 24u)) {
            v4 = rd32(s, v4 + 24u);
        } else {
            v4 = rd32(s, v4 + 28u);
            if (!v4) return;
            while (1) {
                u32 v21 = rd32(s, v4 + 20u);
                if (!v21) break;
                v4 = v21;
                if (!v21) return;
            }
        }
    }
}

static u32 f_501F10(PpmdLegDec *s, u32 base, u32 a2)
{
    u32 v2 = a2, v3 = base, v4, v5, v6, v7, v8, v9, v10, i, v12, v13, v14, v15, v17, v19;
    u32 v16;
    v4 = rd32(s, base + 9716860u) - (rd32(s, base + 9716860u) >> 7);
    wr32(s, base + 9716860u, v4);
    if (a2) wr32(s, base + 9716860u, v4 + rd32(s, a2 + 8u));
    else wr32(s, base + 9716860u, v4 - 1u);
    v5 = rd32(s, base + 1076u) + rd32(s, base + 1080u);
    wr32(s, base + 1060u, rd32(s, base + 1060u) + 1u);
    v19 = v5;
    wr32(s, base + 9716852u, a2);
    wr32(s, base + 9716840u, 0);
    if (a2) {
        v6 = rd32(s, base + 9716848u);
        wr32(s, base + 9716840u, rd32(s, a2 + 0u));
        if (v6) {
            for (;;) {
                v7 = rd32(s, v6 + 0u);
                if (rd32(s, v6 + 0u)) break;
                v6 = rd32(s, v6 + 16u);
                if (!v6) goto LABEL17;
            }
            while (1) {
                if (rd32(s, v6 + 12u) == 0xFFFFFFFFu) {
                    v8 = rd8(s, v7 + 1u);
                    if (v8) {
                        v9 = (u32)v8 + 1u;
                        v10 = 0;
                        wr32(s, v6 + 12u, v9);
                        if (v9 <= 0) goto LABEL15;
                        do {
                            if (rd8(s, rd32(s, v7 + 4u) + 2u * v10 + 1u) == rd8(s, v5))
                                wr32(s, v6 + 12u, v10);
                            ++v10;
                        } while (v10 < rd32(s, v6 + 12u));
                    } else {
                        wr32(s, v6 + 12u, (rd8(s, v7 + 3u) != rd8(s, v5)) ? 1u : 0u);
                    }
                    v2 = a2;
                }
LABEL15:
                if ((i32)rd32(s, v6 + 12u) <= (i32)rd8(s, v7 + 1u))
                    break;
                v6 = rd32(s, v6 + 16u);
                if (!v6) goto LABEL17;
                while (!rd32(s, v6 + 0u)) {
                    v6 = rd32(s, v6 + 16u);
                    if (!v6) goto LABEL17;
                }
                v7 = rd32(s, v6 + 0u);
            }
        }
LABEL17:
        f_4FDA30(s, base, v2, v5);
        for (i = rd32(s, a2 + 24u); i; i = rd32(s, i + 24u))
            v2 = i;
        f_501CE0(s, base, v2, v5, 1);
        v12 = a2;
        v13 = rd32(s, v2 + 20u);
        v14 = rd32(s, a2 + 56u) - 9900u;
        if (!rd32(s, a2 + 44u))
            v14 += 2000u * ((rd32(s, base + 9720968u) < 32u) ? 1u : 0u) + 1200u;
        for (; v13; v13 = rd32(s, v13 + 20u)) {
            if (v13 != v12 && rd32(s, v13 + 56u) > v14) {
                f_501CE0(s, base, v13, v19, 0);
                v12 = a2;
            }
        }
        if (v6) {
            if (v6 != v12)
                f_501CE0(s, base, v6, v19, 1);
        } else {
            f_501CE0(s, base, rd32(s, base + 9716844u), v19, 1);
        }
    } else {
        f_501CE0(s, base, rd32(s, base + 9716844u), v5, 1);
    }
    v15 = rd32(s, base + 9716840u);
    if (v15) {
        v16 = (rd8(s, v15 + 1u) == 0u);
        v17 = rd32(s, base + 9720976u);
        if (v16) {
            wr32(s, base + 9720972u, rd32(s, base + 9720972u) + 1u);
            wr32(s, base + 9720976u, v17 + ((4096u - v17) >> 4));
            return f_4FDEE0(s, base);
        }
        wr32(s, base + 9720972u, 0);
        wr32(s, base + 9720976u, v17 - (v17 >> 4));
    }
    return f_4FDEE0(s, base);
}

static u32 f_502110(PpmdLegDec *s, u32 base, u32 a2)
{
    u32 v2 = base;
    u32 v3, v4;
    wr32(s, base + 1076u, a2);
    f_500A00(s, base);
    v3 = rd32(s, base + 1076u) + rd32(s, base + 1080u);
    if (rd8(s, base + 9720980u)
        && rd32(s, base + 1092u)
        && (v4 = rd32(s, base + 1084u)) != 0
        && rd32(s, base + 1096u) >= rd32(s, base + 1100u) + ((u32)rd8(s, v4) >> 4)
        && rd32(s, base + 9720960u) >= 2u
        && f_4FF010(s, base, v3)
        && rd8(s, v3) == rd8(s, rd32(s, base + 1092u) + rd32(s, base + 1080u))) {
        return f_4FDEE0(s, base);
    } else {
        u32 v6 = rd32(s, base + 9716848u);
        u32 v10 = rd32(s, base + 9716848u);
        if (v6) {
            while (1) {
                wr32(s, v6 + 56u, (u32)f_4FF150(s, base, v6, v3));
                while (1) {
                    u32 v7 = 0;
                    if (!(rd8(s, base + 32u) & 1u) || !rd32(s, v6 + 0u))
                        break;
                    {
                        u32 v8 = rd32(s, v6 + 56u);
                        u32 v11 = v6;
                        do {
                            u32 ii;
                            for (ii = rd32(s, v11 + 20u); ii; ii = rd32(s, ii + 20u)) {
                                if (rd32(s, ii + 0u) && !rd8(s, ii + 55u) && !rd8(s, ii + 60u)) {
                                    if (rd32(s, ii + 56u) == (u32)-33554432)
                                        wr32(s, ii + 56u, (u32)f_4FF150(s, base, ii, v3));
                                    if (rd32(s, ii + 56u) > v8) {
                                        v7 = ii;
                                        v8 = rd32(s, ii + 56u);
                                    }
                                }
                            }
                            v11 = rd32(s, v11 + 28u);
                        } while (v11);
                        if (!v7) {
                            v6 = v10;
                            v3 = v3;
                            break;
                        }
                        if (f_4FF380(s, base, v7, v3))
                            return f_501F10(s, base, v7);
                        v6 = v10;
                        wr8(s, v7 + 60u, 1);
                    }
                }
                if (f_4FF380(s, base, v6, v3)) {
                    return f_501F10(s, base, v6);
                }
                wr8(s, v6 + 60u, 1);
                v10 = rd32(s, v6 + 16u);
                if (v10) {
                    v6 = v10;
                    continue;
                }
                return f_501F10(s, base, 0u);
            }
        } else {
            return f_501F10(s, base, 0u);
        }
    }
    (void)v2;
}

static double rd_dbl(PpmdLegDec *s, u32 a)
{
    double d;
    if (a + 8u > s->mem_size) { s->error = 1; return 0.0; }
    memcpy(&d, s->mem + a, 8);
    return d;
}

static void wr_dbl(PpmdLegDec *s, u32 a, double d)
{
    if (a + 8u > s->mem_size) { s->error = 1; return; }
    memcpy(s->mem + a, &d, 8);
}

static char f_500A00(PpmdLegDec *s, u32 base)
{
    u32 v1, v2, v3, v4, v5, v6, v12, v13, v16, v17, v20, v23, v26, v27, v28, v32, v33;
    u32 v34, v35, v36, v37, v38, v39, v40, v41, v42, v43, v44, v45, v47, v48, v49;
    u32 v55, v56, v57, v62, v64, v65, v66, v67, v68, v69, v70, v71, v72, v73, v74, v75;
    u32 v76, v77, v78, v79, v80, v81, v82, v83, v84, v85, v86, v87, v88, v89, v90, v91;
    u32 v92, v93, v94, v95, v96, v97, v98, v99, v100, v101, v102, v103, v104, v105, v106;
    u32 v108, v109, v110, v111, v114, v118, v119, v120, v121, v122, v123, v125, v126, v127;
    u32 v128, v129, v130, v131, v132, v133, v134, v135, v136, v137, v138, v139, v140, v141;
    u32 v142, v143, v144, v145, v146, v147, v148;
    u32 i, j, k, l, n, m;
    i32 v28s, v50, v51, v52, v53, v54, v63, v107;
    (void)v1; (void)v12; (void)v13; (void)v142; (void)v129; (void)v130; (void)v134; (void)v145; (void)v147; (void)v148;
    v130 = base;
    v1 = base;
    v2 = rd32(s, base + 1076u);
    v3 = v2 + rd32(s, base + 1080u);
    v131 = v3;
    if (rd8(s, base + 1072u)
        || (rd32(s, rd32(s, base + 20u) + 12u) - rd32(s, rd32(s, base + 20u) + 16u)) < 1024u) {
        f_500590(s, base);
        v2 = rd32(s, base + 1076u);
        v3 = v2 + rd32(s, base + 1080u);
        v131 = v3;
    }
    if (!(v2 & 0x1FFFFFu)) {
        heap_stats_free(s, base + 8u);
        heap_stats_free(s, base + 8u);
    }
    if (rd8(s, base + 32u) & 2u) {
        v4 = rd32(s, base + 1076u);
        if (!(v4 & 0x7Fu) && rd32(s, base + 9722136u) < 32u) {
            v5 = rd32(s, base + 9722128u);
            v6 = rd32(s, base + 9721096u);
            {
                double v7 = (double)(u32)rd32(s, base + 9721088u)
                          / ((double)(u32)rd32(s, base + 9721092u) * 32.0);
                double v146 = rd_dbl(s, base + 8u * v5 + 9721104u);
                double v8 = (double)(i32)rd32(s, base + 9721096u);
                double v9;
                double prev;
                if ((i32)v6 < 0) v8 += 4294967296.0;
                v9 = v8 / ((double)(u32)rd32(s, base + 9721100u) * 32.0);
                prev = rd_dbl(s, base + 8u * v5 + 9721616u);
                if (v4 > 0x400u)
                    wr_dbl(s, base + 9722144u, v7 / v146);
                if (((v146 > 4.0 && v7 > v146 * 1.1)
                     || (v146 > 0.4 && v7 > v146 * 1.9)
                     || (v146 > 0.1 && v7 > v146 * 2.3))
                    && v4 >= 0x4000u
                    && (i32)(v4 - rd32(s, base + 9716836u)) > 0xEA60) {
                    if (v7 <= prev + prev)
                        wr8(s, base + 1064u, (u8)(rd8(s, base + 1064u) + 1u));
                    else
                        wr8(s, base + 1064u, (u8)(rd8(s, base + 1064u) + 2u));
                    wr32(s, base + 9716836u, v4);
                }
                wr8(s, base + 1064u, (u8)(rd8(s, base + 1064u) & 0x3Fu));
                wr_dbl(s, base + 8u * v5 + 9721104u, v7);
                {
                    u32 idx = rd32(s, base + 9722128u);
                    wr_dbl(s, base + 8u * idx + 9721616u, v9);
                    ++idx;
                    if (idx == 8u) idx = 0;
                    wr32(s, base + 9722128u, idx);
                }
            }
        }
    }
    v125 = (rd32(s, base + 1096u) > 0x400u);
    if (rd32(s, base + 1096u) <= 0x400u) {
        for (i = rd32(s, rd32(s, base + 9716844u) + 28u); i; i = rd32(s, i + 28u)) {
            for (j = i; j; j = rd32(s, j + 20u)) {
                wr32(s, j + 4u, rd32(s, j + 0u));
                wr32(s, j + 0u, 0);
            }
        }
        if (rd8(s, base + 32u) & 1u) {
            v20 = rd32(s, rd32(s, base + 9716844u) + 28u);
            if (v20) {
                if (rd32(s, v20 + 8u) != 1u) s->error = 1;
                f_500940(s, base, v20, v3);
            }
            v23 = rd32(s, v20 + 28u);
            if (v23) {
                if (rd32(s, v23 + 8u) != 2u) s->error = 1;
                f_500940(s, base, v23, v3);
            }
        }
        v26 = rd32(s, base + 9716848u);
        v128 = v26;
        if (!rd8(s, v26 + 40u)) {
            do {
                wr32(s, v26 + 0u, 0);
                v26 = rd32(s, v26 + 16u);
            } while (!rd8(s, v26 + 40u));
            v128 = v26;
        }
        wr32(s, base + 9716856u, rd32(s, v26 + 28u));
        while (1) {
            v27 = rd32(s, v26 + 4u);
            if (!v27) goto L113;
            v28 = rd32(s, v128 + 12u);
            if (v28 == 0xFFFFFFFFu) {
                u32 v29 = rd8(s, v27 + 1u);
                if (v29) {
                    v28s = (i32)v29 + 1;
                    {
                        u32 v30 = 0;
                        if (v28s > 0) {
                            u32 v31 = rd32(s, v27 + 4u) + 1u;
                            do {
                                if (rd8(s, v31) == rd8(s, v131 - 1u)) v28s = (i32)v30;
                                ++v30;
                                v31 += 2u;
                            } while ((i32)v30 < v28s);
                        }
                    }
                    v28 = (u32)v28s;
                } else {
                    v28 = (rd8(s, v27 + 3u) != rd8(s, v131 - 1u)) ? 1u : 0u;
                }
            }
            v32 = rd8(s, v27 + 1u);
            if (v28 > v32) goto L113;
            if (rd8(s, v27 + 1u))
                v33 = rd32(s, v27 + 4u) + (u32)(u16)(v32 < 256u ? g_tab360[v32] : 256u);
            else
                v33 = v27 + 4u;
            v34 = rd32(s, v33 + 4u * v28);
            v142 = v33;
            if (!v34) goto L112;
            v35 = rd32(s, base + 1080u);
            if (v34 >= v35 && v34 <= v35 + rd32(s, rd32(s, base + 20u) + 16u))
                break;
            v36 = rd32(s, rd32(s, v128 + 28u) + 28u);
            if (v36) {
                if (v36 != rd32(s, base + 9716856u)) {
                    v37 = rd32(s, v36);
                    if (v37) wr32(s, v37 + 8u, v34);
                }
            }
            v38 = rd32(s, v128 + 36u);
            if (v38 == rd32(s, base + 9716856u)) {
                wr32(s, rd32(s, v128 + 28u) + 0u, v34);
                goto L113;
            }
            wr32(s, v38 + 0u, v34);
            v26 = rd32(s, v128 + 16u);
            v128 = rd32(s, v128 + 16u);
L114:
            if (!v26) {
                v44 = rd32(s, base + 9716856u);
                wr8(s, base + 1088u, 0);
                wr32(s, base + 1084u, 0);
                if (!rd32(s, v44 + 0u) || !rd8(s, v44 + 52u))
                    goto L32;
                for (;;) {
                    v45 = rd32(s, v44 + 0u);
                    {
                        int v46 = (v45 == 0u);
                        wr8(s, v44 + 53u, 1);
                        wr32(s, v44 + 48u, 1);
                        if (v46) goto L32;
                    }
                    v47 = rd32(s, v45 + 12u);
                    if (!v47) goto L32;
                    v48 = rd32(s, v44 + 28u);
                    v138 = v48;
                    if (!v48) { s->error = 1; goto L32; }
                    v49 = rd32(s, v131 - rd32(s, v48 + 8u));
                    v144 = rd32(s, v47 + 4u);
                    v50 = (i32)v144;
                    wr32(s, v44 + 48u, 1);
                    if (v50 > 1) {
                        for (;;) {
                            v51 = (i32)rd32(s, v44 + 48u);
                            if (rd32(s, v44 + 8u) >= 8u)
                                v52 = (rd32(s, rd32(s, v45 + 12u) + 8u * (u32)v51 + 4u) == v49);
                            else
                                v52 = (((v49 ^ rd32(s, rd32(s, v45 + 12u) + 8u * (u32)v51 + 4u)) & 0xFFFFFFu) == 0u);
                            if (v52) break;
                            v53 = v51 + 1;
                            wr32(s, v44 + 48u, (u32)v53);
                            if (v53 >= v50) goto L136;
                        }
                        {
                            u32 v54u = rd32(s, v44 + 48u);
                            wr8(s, v44 + 53u, 0);
                            v55 = rd32(s, rd32(s, v45 + 12u) + 8u * v54u);
                            v56 = rd32(s, base + 1080u);
                            if (v55 && (v55 < v56 || v55 > v56 + rd32(s, rd32(s, base + 20u) + 16u))) {
                                wr32(s, v138 + 0u, v55);
L134:
                                if (rd32(s, v44 + 8u) < 8u)
                                    wr32(s, base + 1084u,
                                         rd32(s, v45 + 12u) + 8u * rd32(s, v44 + 48u) + 7u);
                            } else if (v55 != v131) {
                                v57 = heap_alloc(s, base + 8u, 16u);
                                if (v57) {
                                    wr32(s, v57 + 0u, 0);
                                    wr32(s, v57 + 4u, 0);
                                    wr32(s, v57 + 8u, 0);
                                    wr32(s, v57 + 12u, 0);
                                    wr32(s, base + 12u, rd32(s, base + 12u) + 1u);
                                    wr8(s, v57, rd8(s, base + 1064u));
                                    wr8(s, v57 + 3u, rd8(s, v55));
                                    wr32(s, rd32(s, v45 + 12u) + 8u * rd32(s, v44 + 48u), v57);
                                    wr32(s, v138 + 0u, v57);
                                    wr32(s, v57 + 12u, 0);
                                    wr32(s, v57 + 8u, v55 - rd32(s, base + 1080u));
                                } else {
                                    wr8(s, base + 1072u, 1);
                                }
                                goto L134;
                            }
                        }
                    }
L136:
                    v44 = v138;
                    if (!rd8(s, v138 + 52u)) goto L32;
                    continue;
                }
            }
        }
        if (v34 >= v131) {
L112:
            wr32(s, v33 + 4u * v28, v131);
        } else {
            v39 = f_502300(s, base, 1u);
            if (v39) {
                v40 = rd32(s, rd32(s, v128 + 28u) + 28u);
                if (v40) {
                    if (v40 != rd32(s, base + 9716856u)) {
                        v41 = rd32(s, v40);
                        if (v41) wr32(s, v41 + 8u, v39);
                    }
                }
                wr32(s, rd32(s, v128 + 28u), v39);
                wr32(s, v142 + 4u * v28, v39);
                wr8(s, v39 + 3u, rd8(s, v34));
                wr32(s, f_5022D0(s, v39, 0u), v34 + 1u);
                v42 = rd32(s, v128 + 28u);
                if (v42 == rd32(s, base + 9716856u) && rd8(s, v42 + 52u)) {
                    wr32(s, base + 9720988u, rd32(s, base + 9720988u) + 1u);
                    if (rd8(s, rd32(s, v128 + 28u) + 52u)) {
                        v43 = heap_alloc(s, base + 8u, 16u);
                        wr32(s, v39 + 12u, v43);
                        if (v43) {
                            wr32(s, v43 + 12u,
                                 rd32(s, v34 - rd32(s, rd32(s, rd32(s, v128 + 28u) + 28u) + 8u)));
                            if (rd32(s, rd32(s, v128 + 28u) + 8u) < 8u)
                                wr8(s, v43 + 15u, 0);
                            wr32(s, v43 + 8u, v34);
                            wr32(s, v43 + 0u, 0);
                            wr32(s, v43 + 4u, 2u);
                            wr32(s, v39 + 8u, v34 - rd32(s, base + 1080u));
                            goto L113;
                        }
                        wr8(s, base + 1072u, 1);
                    }
                    wr32(s, v39 + 8u, v34 - rd32(s, base + 1080u));
                } else {
                    wr32(s, v39 + 12u, v34 + 1u);
                }
            } else {
                wr8(s, base + 1072u, 1);
            }
        }
L113:
        v128 = rd32(s, v128 + 16u);
        v26 = v128;
        goto L114;
    } else {
        for (k = rd32(s, rd32(s, base + 9716844u) + 28u); k; k = rd32(s, k + 28u)) {
            for (l = k; l; l = rd32(s, l + 20u)) {
                wr32(s, l + 4u, 0);
                wr32(s, l + 0u, 0);
            }
        }
    }
L32:
    if (!rd8(s, base + 9720980u))
        goto L155;
    if (v125) {
L152:
        if (!rd32(s, base + 1092u))
            goto L155;
        goto L153;
    }
    v12 = rd32(s, base + 9716856u);
    v13 = rd32(s, v12 + 28u);
    if (v13) {
        if (rd32(s, v13 + 0u)) {
            if (rd32(s, base + 1092u)) {
L42:
                for (m = rd32(s, base + 9716848u); rd32(s, m + 8u) >= 8u; m = rd32(s, m + 16u)) {
                    if (!rd32(s, m + 0u) && rd32(s, base + 1096u) >= rd32(s, m + 8u)) {
                        v16 = heap_alloc(s, base + 8u, 16u);
                        if (v16) {
                            wr32(s, v16 + 0u, 0);
                            wr32(s, v16 + 4u, 0);
                            wr32(s, v16 + 8u, 0);
                            wr32(s, v16 + 12u, 0);
                            v17 = (u32)rd8(s, base + 1064u);
                            wr32(s, base + 12u, rd32(s, base + 12u) + 1u);
                            wr8(s, v16, (u8)v17);
                            wr8(s, v16 + 3u,
                                rd8(s, rd32(s, base + 1092u) + rd32(s, base + 1080u)));
                            wr32(s, v16 + 12u, 0);
                            wr32(s, v16 + 8u, rd32(s, base + 1092u));
                            wr32(s, m + 0u, v16);
                        } else {
                            wr8(s, base + 1072u, 1);
                        }
                    }
                }
                goto L152;
            }
            for (n = rd32(s, v13 + 28u); n; n = rd32(s, n + 28u)) {
                if (!rd32(s, n + 0u)) break;
                v13 = n;
            }
            f_4FD940(s, base, rd32(s, rd32(s, v13) + 8u), rd32(s, v13 + 8u));
        }
        if (!rd32(s, base + 1092u))
            goto L155;
        goto L42;
    }
    if (!rd32(s, v12 + 0u))
        goto L152;
    if (!rd32(s, base + 1092u)) {
        if (rd32(s, v12 + 8u) < 4u) s->error = 1;
        f_4FD940(s, base, rd32(s, rd32(s, v12) + 8u), 4u);
        goto L152;
    }
L153:
    if (!rd32(s, base + 1084u))
        wr32(s, base + 1084u, base + 1088u);
L155:
    v62 = 0;
    v63 = 0;
    v137 = 0;
    v132 = 0;
    v139 = 0;
    v133 = 0;
    v143 = rd32(s, base + 9716844u);

    if (rd32(s, base + 9716844u)) {
        while (1) {
            v64 = v143;
            v129 = v143;
            if (!v143) goto L277;
            do {
                v65 = rd32(s, v64 + 0u);
                {
                    int v46z = (v65 == 0u);
                    wr32(s, v64 + 12u, 0xFFFFFFFFu);
                    wr8(s, v64 + 60u, 0);
                    wr8(s, v64 + 54u, 0);
                    wr32(s, v64 + 56u, (u32)-33554432);
                    wr16(s, v64 + 72u, 0);
                    wr32(s, v64 + 76u, 0xFFFFFFFFu);
                    wr32(s, v64 + 80u, 0xFFFFFFFFu);
                    if (v46z) goto L275;
                }
                v66 = rd8(s, v65 + 1u);
                if (v66) v126 = rd16(s, rd32(s, v65 + 4u) + 2u * v66);
                else v126 = rd16(s, v65 + 2u);
                if ((v126 & 0xFFu) == 0u) {
                    if (!rd32(s, v64 + 8u)) {
                        if (v66) {
                            wr8(s, rd32(s, v65 + 4u) + 2u * v66, 8);
                            wr16(s, v65 + 2u, (u16)(rd16(s, v65 + 2u) + 14u));
                            wr16(s, v64 + 72u, 0);
                        } else {
                            wr8(s, v65 + 2u, 8);
                        }
                        f_4FD120(s, v65, (u32)rd8(s, v65 + 1u), rd8(s, v64 + 40u));
                        goto L258;
                    }
                    v67 = rd32(s, v64 + 16u);
                    if (!v67) {
LAB178:
                        v72 = rd8(s, v65 + 1u);
                        if (v72) {
                            wr8(s, rd32(s, v65 + 4u) + 2u * v72, 8);
                            wr16(s, v65 + 2u, (u16)(rd16(s, v65 + 2u) + 14u));
                            wr16(s, v64 + 72u, 0);
                        } else {
                            wr8(s, v65 + 2u, 8);
                        }
                        f_4FD120(s, v65, (u32)rd8(s, v65 + 1u), rd8(s, v64 + 40u));
                        v133 = 0;
                        goto L258;
                    }
                    while (1) {
                        v68 = rd32(s, v67 + 0u);
                        v133 = rd32(s, v67 + 0u);
                        if (rd32(s, v67 + 0u)) {
                            u32 hi = (v126 >> 8) & 0xFFu;
                            if ((u32)rd8(s, v68 + 1u) >= (u32)rd8(s, v65 + 1u)) {
                                v70 = 0;
                                if (rd8(s, v68 + 1u)) {
                                    u32 lim = (u32)rd8(s, v68 + 1u);
                                    u32 v71b = rd32(s, v68 + 4u) + 1u;
                                    do {
                                        if (rd8(s, v71b) == hi) break;
                                        ++v70;
                                        v71b += 2u;
                                    } while (v70 <= lim);
                                    v68 = rd32(s, v67 + 0u);
                                } else {
                                    v70 = (rd8(s, v68 + 3u) != hi) ? 1u : 0u;
                                }
                                if (v70 <= (u32)rd8(s, v68 + 1u)) break;
                            }
                        }
                        v67 = rd32(s, v67 + 16u);
                        if (!v67) goto LAB178;
                    }
                    v139 = rd8(s, v68 + 1u);
                    if (rd8(s, v68 + 1u)) {
                        v137 = rd8(s, rd32(s, v68 + 4u) + 2u * v70);
                        v132 = rd16(s, v68 + 2u);
                        if (!rd16(s, v67 + 72u)) {
                            v74 = rd32(s, v67 + 0u);
                            if (rd32(s, v67 + 0u)) {
                                if (rd8(s, v74 + 1u)) {
                                    u32 v75b = 0;
                                    wr16(s, v67 + 72u, rd16(s, v74 + 2u));
                                    do {
                                        wr16(s, v67 + 72u,
                                             (u16)(rd16(s, v67 + 72u)
                                                   - rd8(s, rd32(s, v74 + 4u) + 2u * v75b)));
                                        ++v75b;
                                    } while (v75b <= (u32)rd8(s, rd32(s, v67 + 0u) + 1u));
                                }
                            }
                        }
                        v73 = v137;
                        v140 = rd16(s, v67 + 72u);
                    } else {
                        v73 = rd8(s, v133 + 2u);
                        v137 = v73;
                        v132 = v73;
                        v140 = 0;
                    }
                    v76 = rd8(s, v65 + 1u);
                    if ((u8)v76 == 0u) {
                        if (v139) {
                            i32 denom = (i32)v132 - (i32)v73;
                            u32 v77;
                            if (denom == 0) denom = 1;
                            v77 = (u32)((((i32)v132 - (i32)v73) / 2 + 14 * (i32)v73) / denom + 4);
                            if ((i32)v77 <= 0) s->error = 1;
                            if (v77 >= 50u) wr8(s, v65 + 2u, 50);
                            else wr8(s, v65 + 2u, (u8)v77);
                        } else {
                            wr8(s, v65 + 2u, (u8)(v73 + 2u * (v73 < 128u ? 1u : 0u)));
                        }
                        goto L224;
                    }
                    if ((u8)v76 == 1u) {
                        v78 = f_4FE6A0(s, base, v64, v131);
                        v79 = rd16(s, base + 4u * v78 + 17488u);
                        v80 = rd16(s, base + 4u * v78 + 17490u);
                        v81 = 16u * ((v80 == 0u ? 1u : 0u) + v80);
                        v82 = 16u * ((v80 == 0u ? 1u : 0u) + v80);
                        v83 = ((((i32)v82) >> 1)
                               + 72u * ((v79 == 0u ? 1u : 0u) + v79) * ((u32)rd8(s, rd32(s, v65 + 4u)) + 2u))
                              / v81 + 5u;
                        if ((i32)v83 <= 32) wr16(s, v65 + 2u, (u16)(rd16(s, v65 + 2u) + v83));
                        else wr16(s, v65 + 2u, (u16)(rd16(s, v65 + 2u) + 32u));
                    } else {
                        if ((u8)v76 <= v139) wr16(s, v65 + 2u, (u16)(rd16(s, v65 + 2u) + 1u));
                        if (2u * (u8)v76 <= v139) wr16(s, v65 + 2u, (u16)(rd16(s, v65 + 2u) + 1u));
                        if (3u * (u8)v76 < v139) wr16(s, v65 + 2u, (u16)(rd16(s, v65 + 2u) + 1u));
                        if (5u * (u8)v76 + 2u < v139) wr16(s, v65 + 2u, (u16)(rd16(s, v65 + 2u) + 1u));
                    }
                    wr16(s, v64 + 72u, 0);
                    v84 = rd32(s, v64 + 8u);
                    if ((i32)v84 <= 3) {
                        v85 = rd16(s, v65 + 2u);
                        v90 = (i32)v132 + (i32)rd16(s, v65 + 2u) - (i32)rd8(s, v65 + 1u) - (i32)v140 - (i32)v73;
                        if (v90 == 0) v90 = 1;
                        v86 = (u32)(((v90 / 2) + (i32)v73 * (i32)rd16(s, v65 + 2u)) / v90 + 2);
                        if ((i32)v86 > 14) {
                            v86 &= 0xFFFFFF00u;
                            v86 |= 14u;
                            v126 = (v126 & 0xFFFFFF00u) | 14u;
                            goto L223;
                        }
                    } else if ((i32)v84 < (i32)((rd32(s, base + 9716860u) + 64u) >> 7)) {
                        v87 = f_4A8500(s, v129);
                        v85 = rd16(s, v65 + 2u);
                        {
                            i32 v88 = (i32)rd8(s, v65 + 1u);
                            i32 v89 = (i32)v85 + 2 * ((i32)v132 - (i32)v73) - 8 - 7 * v88 - (i32)(u16)v87;
                            if (v89 <= 0) v89 = 1;
                            v86 = (u32)((2 * (i32)v73 * (i32)v85 + v89 / 2) / v89 + 1);
                            if ((i32)v86 > 20) {
                                v86 &= 0xFFFFFF00u;
                                v86 |= 20u;
                                v126 = (v126 & 0xFFFFFF00u) | 20u;
                                goto L223;
                            }
                        }
                    } else {
                        v85 = rd16(s, v65 + 2u);
                        if ((i32)v132 - (i32)v73 <= 0) s->error = 1;
                        {
                            i32 denom = (i32)v132 - (i32)v73;
                            if (denom == 0) denom = 1;
                            v86 = (u32)(((i32)v73 * (i32)rd16(s, v65 + 2u) + denom / 2) / denom + 1);
                            if ((i32)v86 <= 0) s->error = 1;
                            if ((i32)v86 > 240) {
                                v86 &= 0xFFFFFF00u;
                                v86 |= 0xF0u;
                                v126 = (v126 & 0xFFFFFF00u) | 0xF0u;
                                goto L223;
                            }
                        }
                    }
                    v126 = (v126 & 0xFFFFFF00u) | ((u8)v86);
                    if (!(u8)v86 || (u8)v86 > 0xF0u) s->error = 1;
L223:
                    {
                        u32 v91 = rd8(s, v65 + 1u);
                        u32 v92 = rd32(s, v65 + 4u);
                        wr16(s, v65 + 2u, (u16)(v85 + (u8)v86));
                        wr16(s, v92 + 2u * v91, (u16)v126);
                        f_4FD120(s, v65, v91, rd8(s, v129 + 40u));
                        v64 = v129;
                    }
L224:
                    if (rd8(s, v65 + 1u) && rd32(s, v64 + 8u) > 1u) {
                        v135 = rd32(s, v64 + 16u);
                        v136 = 1;
                        do {
                            v93 = v135;
                            v94 = rd32(s, v135 + 16u);
                            v95 = 0;
                            if (v94) {
                                do {
                                    if (v95) {
                                        v135 = v93;
                                        v134 = v95;
                                        goto L233;
                                    }
                                    v95 = rd32(s, v93 + 0u);
                                    v93 = v94;
                                    v94 = rd32(s, v94 + 16u);
                                } while (v94);
                                v135 = v93;
                                v134 = v95;
                                if (!v95) goto L249;
L233:
                                if (rd8(s, v95 + 1u)) {
                                    v96 = rd16(s, v95 + 2u);
                                    v145 = rd16(s, v65 + 2u);
                                    v146 = v136 * v145;
                                    if (v136 * v145 < v96) {
                                        u32 v97 = 0;
                                        u32 v141 = 0;
                                        do {
                                            u32 v98 = rd32(s, v65 + 4u);
                                            u32 v99 = rd8(s, v98 + 2u * v97);
                                            u32 v100 = rd8(s, v98);
                                            u32 stptr = rd32(s, v65 + 4u);
                                            u32 v101, v102;
                                            if (6u * v99 < v100) break;
                                            v101 = rd8(s, v134 + 1u);
                                            v102 = 0;
                                            v144 = rd8(s, v134 + 1u);
                                            if ((i32)v101 >= 0) {
                                                u32 v127v = rd8(s, v98 + 2u * v97 + 1u);
                                                u32 v103 = rd32(s, v134 + 4u) + 1u;
                                                do {
                                                    v101 = v144;
                                                    if (rd8(s, v103) == v127v) break;
                                                    ++v102;
                                                    v103 += 2u;
                                                } while ((i32)v102 <= (i32)v144);
                                            }
                                            if (v102 <= v101) {
                                                u32 v104 = rd8(s, rd32(s, v134 + 4u) + 2u * v102);
                                                if (v136 * v96 * v99 > v145 * v104) {
                                                    v97 = v141;
                                                } else {
                                                    u32 v105;
                                                    if (v96 == v104) v105 = 240u;
                                                    else {
                                                        v105 = ((v146 + v96) / 2u
                                                             + v96 * ((v104 * (v145 - v99) + (v96 - v104) / 2u)
                                                                      / (v96 - v104))
                                                             + v146 * v99) / (v146 + v96);
                                                        if (v105 > 240u) v105 = 240u;
                                                    }
                                                    if (v105 == 0u) s->error = 1;
                                                    v97 = v141;
                                                    wr16(s, v65 + 2u,
                                                         (u16)(rd16(s, v65 + 2u) + v105
                                                               - rd8(s, stptr + 2u * v141)));
                                                    wr8(s, stptr + 2u * v141, (u8)v105);
                                                    f_4FD120(s, v65, v141, rd8(s, v129 + 40u));
                                                }
                                            }
                                            v141 = ++v97;
                                        } while (v97 <= (u32)rd8(s, v65 + 1u));
                                    }
                                }
                            }
L249:
                            v107 = ((i32)(v136 + (v136 >> 1)) < 0) ? 1 : 0;
                            v136 += (v136 >> 1) + 1u;
                        } while (((u8)(v107 ^ (((i32)(v136 - 1u) < 0) ? 1 : 0))) | (v136 == 1u));
                        v64 = v129;
                    }
                    {
                        i32 v108 = 300 - (i32)(rd_dbl(s, base + 9722144u) * 150.0);
                        if (rd32(s, base + 9720968u) > 32u) v108 -= 50;
                        if (v108 < 60) v108 = 60;
                        if ((u32)rd8(s, v65 + 1u) > 4u
                            && (i32)rd8(s, rd32(s, v65 + 4u)) > v108) {
                            f_4FCFE0(s, v65);
                            wr16(s, v64 + 72u, 0);
                        }
                    }
                    goto L258;
                }
L258:
                if ((rd8(s, v65) & 0x3Fu) == rd8(s, base + 1064u))
                    goto L267;
                if (rd8(s, v65 + 1u)) {
                    v109 = rd8(s, rd32(s, v65 + 4u));
                    if (v109 > 0x28u) {
                        v110 = v65;
                        if (v109 < 0x50u)
                            goto L264;
                        f_4FCF80(s, v65);
                        if (((u8)(rd8(s, base + 1064u) - rd8(s, v65)) & 0x3Fu) > 1u) {
                            v110 = v65;
L264:
                            f_4FCFE0(s, v110);
                        }
                        f_4FD1D0(s, base, v64, v65, 8);
                        wr16(s, v64 + 72u, 0);
                        goto L266;
                    }
                }
L266:
                wr8(s, v65, (u8)(rd8(s, base + 1064u) | (rd8(s, v65) & 0xC0u)));
L267:
                if (rd8(s, v65 + 1u)) {
                    if (rd8(s, rd32(s, v65 + 4u)) < 0xF0u) {
                        if (rd16(s, v65 + 2u) < 0x7FBCu)
                            goto L275;
                        f_4FCF80(s, v65);
                    } else {
                        f_4FCFE0(s, v65);
                    }
                    f_4FD1D0(s, base, v64, v65, 3);
                    wr16(s, v64 + 72u, 0);
                } else if (rd8(s, v65 + 2u) > 0xC8u) {
                    wr8(s, v65 + 2u, 0xC8u);
                }
L275:
                v64 = rd32(s, v64 + 20u);
                v129 = v64;
            } while (v64);
            v1 = v130;
L277:
            v143 = rd32(s, v143 + 28u);
            if (!v143) {
                v62 = v137;
                v63 = v132;
                break;
            }
        }
    }
    if (rd32(s, base + 1092u)) {
        v111 = rd32(s, base + 1084u);
        if (v111) {
            if (!(rd8(s, v111) & 0xFu)
                && rd32(s, base + 1096u) >= rd32(s, base + 1100u) + ((u32)rd8(s, v111) >> 4)) {
                if (v133 && v62) {
                    if (v139) {
                        v63 = (v62 - 1u) / (4u * (v63 - v62 + 1u)) + 1u;
                        if (v63 >= 10u) {
                            wr8(s, v111, (u8)((rd8(s, v111) & 0xFAu) | 0x0Au));
                        } else {
                            wr8(s, v111, (u8)(rd8(s, v111)
                                ^ ((v63 ^ (u32)rd8(s, v111)) & 0xFu)));
                        }
                    } else {
                        v63 = (v62 + 7u) >> 3;
                        if (v63 > 15u) v63 = 15u;
                        wr8(s, v111, (u8)(rd8(s, v111)
                            ^ ((v63 ^ (u32)rd8(s, v111)) & 0xFu)));
                    }
                } else {
                    wr8(s, v111, (u8)((rd8(s, v111) & 0xF1u) | 1u));
                }
                if (!(rd8(s, rd32(s, base + 1084u)) & 0xFu))
                    s->error = 1;
            }
        }
    }
    return (char)v63;
}

static int f_4A9E20(PpmdLegDec *s, u32 base, u32 a2)
{
    u32 v3, v5, v6, v7, v8, v9, v10, v11, v12;
    i32 v9s, v11s;
    u16 v13;
    int v14;
    if (rd32(s, base + 1092u)
        && (v3 = rd32(s, base + 1084u)) != 0u
        && rd32(s, base + 1096u) >= rd32(s, base + 1100u) + ((u32)rd8(s, v3) >> 4)
        && rd32(s, base + 9720960u) >= 2u) {
        if (!f_4FF010(s, base, a2))
            return 0;
        v5 = f_4FE4D0(s, base, a2);
        v6 = base + 4u * v5 + 1104u;
        f_4A8550(s, v6, 0xFA0u);
        v7 = (u32)arith_choose_split(s, rd16(s, v6),
            rd16(s, base + 4u * v5 + 1106u),
            (s->enc && rd8(s, rd32(s, base + 1080u) + rd32(s, base + 1092u))
                       == (u8)s->enc_want) ? 1 : 0);
        v14 = (v7 != 0u);
        if (v7) {
            v8 = logtab_498EA0((u32)rd16(s, base + 4u * v5 + 1106u) + (u32)rd16(s, v6));
            v9s = (i32)v8 - (i32)logtab_498EA0(rd16(s, base + 4u * v5 + 1106u));
            if (rd32(s, base + 9722136u) < 32u) {
                wr32(s, base + 9721088u, rd32(s, base + 9721088u) + (u32)(v9s / 64));
                wr32(s, base + 9721096u, rd32(s, base + 9721096u) + (u32)(v9s / 64));
            }
            wr32(s, base + 10909996u, rd32(s, base + 10909996u) + (u32)v9s);
            f_4A8580(s, base, 0);
            wr16(s, base + 4u * v5 + 1106u,
                 (u16)(rd16(s, base + 4u * v5 + 1106u) + 5u));
            wr8(s, a2, rd8(s, rd32(s, base + 1080u) + rd32(s, base + 1092u)));
            wr32(s, base + 9720972u, rd32(s, base + 9720972u) + 1u);
        } else {
            v10 = logtab_498EA0((u32)rd16(s, v6) + (u32)rd16(s, base + 4u * v5 + 1106u));
            v11s = (i32)v10 - (i32)logtab_498EA0(rd16(s, v6));
            if (rd32(s, base + 9722136u) < 32u) {
                wr32(s, base + 9721088u, rd32(s, base + 9721088u) + (u32)(v11s / 64));
                wr32(s, base + 9721096u, rd32(s, base + 9721096u) + (u32)(v11s / 64));
            }
            wr32(s, base + 10909996u, rd32(s, base + 10909996u) + (u32)v11s);
            wr16(s, v6, (u16)(rd16(s, v6) + 5u));
            wr32(s, base + 4u * (u32)rd8(s, rd32(s, base + 1080u) + rd32(s, base + 1092u)) + 36u,
                 rd32(s, base + 1060u));
        }
        v12 = (u32)rd16(s, base + 4u * v5 + 1106u) + (u32)rd16(s, v6);
        if (v12 < 500u) {
            v13 = 3;
            if (v12 > 100u) v13 = 2;
            if (v12 >200u) --v13;
            if ((v5 & 0xFu) > 0u) {
                if (v14)
                    wr16(s, base + 4u * v5 + 1102u,
                         (u16)(rd16(s, base + 4u * v5 + 1102u) + v13));
                else
                    wr16(s, base + 4u * v5 + 1100u,
                         (u16)(rd16(s, base + 4u * v5 + 1100u) + v13));
            }
            if ((v5 & 0xFu) < 15u) {
                if (v14) {
                    wr16(s, base + 4u * v5 + 1110u,
                         (u16)(rd16(s, base + 4u * v5 + 1110u) + v13));
                    return v14;
                }
                wr16(s, base + 4u * v5 + 1108u,
                     (u16)(rd16(s, base + 4u * v5 + 1108u) + v13));
            }
        }
        return v14;
    }
    return 0;
}

static int f_4AA040(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v17, v20, v21, v24;
    i32 i, j, k, l;
    int v16;
    v4 = f_4FE6A0(s, base, a2, a3);
    v5 = v4 + 1u;
    if (!rd16(s, base + 4u * v4 + 17488u) || !rd16(s, base + 4u * v5 + 17488u)) {
        v6 = (u32)rd8(s, rd32(s, a2) + 2u) + 8u;
        v7 = (((v6 >> 1) + 0x8000u) / v6);
        if (!rd16(s, base + 4u * v4 + 17488u)) {
            u32 x = ((((v6 >> 1) + 0x8000u) / v6) >> 8);
            u32 w = (4096u - v7) >> 8;
            wr16(s, base + 4u * v4 + 17488u, (u16)(x + (x == 0u ? 1u : 0u)));
            wr16(s, base + 4u * v4 + 17490u, (u16)(w + (w == 0u ? 1u : 0u)));
        }
        if (!rd16(s, base + 4u * v5 + 17488u)) {
            u32 x = v7 >> 8;
            u32 w = (4096u - v7) >> 8;
            wr16(s, base + 4u * v5 + 17488u, (u16)(x + (x == 0u ? 1u : 0u)));
            wr16(s, base + 4u * v5 + 17490u, (u16)(w + (w == 0u ? 1u : 0u)));
        }
    }
    v8 = rd16(s, base + 4u * v4 + 17490u);
    v9 = rd16(s, base + 4u * v4 + 17488u);
    if (v9 + v8 > 4000u) {
        wr16(s, base + 4u * v4 + 17488u, (u16)((v9 + 1u) >> 1));
        wr16(s, base + 4u * v4 + 17490u, (u16)((v8 + 1u) >> 1));
    }
    v10 = rd16(s, base + 4u * v5 + 17490u);
    v11 = rd16(s, base + 4u * v5 + 17488u);
    if (v11 + v10 > 4000u) {
        wr16(s, base + 4u * v5 + 17488u, (u16)((v11 + 1u) >> 1));
        wr16(s, base + 4u * v5 + 17490u, (u16)((v10 + 1u) >> 1));
    }
    v12 = rd32(s, base + 10910160u);
    v13 = (v12 * (u32)rd16(s, base + 4u * v5 + 17490u)
           + (256u - v12) * (u32)rd16(s, base + 4u * v4 + 17490u) + 128u) >> 8;
    v14 = (v12 * (u32)rd16(s, base + 4u * v5 + 17488u)
           + (256u - v12) * (u32)rd16(s, base + 4u * v4 + 17488u) + 128u) >> 8;
    v15 = (u32)arith_choose_split(s, v14, v13,
        (s->enc && rd8(s, rd32(s, a2) + 3u) == (u8)s->enc_want) ? 1 : 0);
    v16 = (v15 == 1u);
    {
        v17 = 0;
        if (v15 == 1u) {
            i = (i32)(v13 + v14);
            while (i >= 512) { i >>= 2; v17 += 4096u; }
            j = 0;
            while (v13 >= 512u) { v13 >>= 2; j += 4096; }
            v20 = (i32)(v17 + (u32)g_logtab[(u32)i] - (u32)(u16)g_logtab[v13] - (u32)j);
            if (a2) wr32(s, a2 + 64u, rd32(s, a2 + 64u) + v20);
            if (rd32(s, base + 9722136u) < 32u) {
                wr32(s, base + 9721088u, rd32(s, base + 9721088u) + ((u32)((i32)v20 / 64)));
                wr32(s, base + 9721096u, rd32(s, base + 9721096u) + ((u32)((i32)v20 / 64)));
            }
            wr32(s, base + 10909996u, rd32(s, base + 10909996u) + v20);
            v21 = v4 + 1u;
            wr16(s, base + 4u * v4 + 17490u,
                 (u16)(rd16(s, base + 4u * v4 + 17490u)
                       + ((256u - rd32(s, base + 10910160u)) >> 6)));
            wr16(s, base + 4u * v21 + 17490u,
                 (u16)(rd16(s, base + 4u * v21 + 17490u)
                       + (rd32(s, base + 10910160u) >> 6)));
            wr8(s, a3, rd8(s, rd32(s, a2) + 3u));
            wr32(s, a2 + 12u, 0);
            f_4A8580(s, base, a2);
            v16 = (v15 == 1u);
        } else {
            k = (i32)(v14 + v13);
            while (k >= 512) { k >>= 2; v17 += 4096u; }
            l = 0;
            while (v14 >= 512u) { v14 >>= 2; l += 4096; }
            v24 = (i32)(v17 + (u32)(u16)g_logtab[(u32)k] - (u32)(u16)g_logtab[v14] - (u32)l);
            if (a2) wr32(s, a2 + 64u, rd32(s, a2 + 64u) + v24);
            if (rd32(s, base + 9722136u) < 32u) {
                wr32(s, base + 9721088u, rd32(s, base + 9721088u) + (u32)((i32)v24 / 64));
                wr32(s, base + 9721096u, rd32(s, base + 9721096u) + (u32)((i32)v24 / 64));
            }
            wr32(s, base + 10909996u, rd32(s, base + 10909996u) + v24);
            wr16(s, base + 4u * v4 + 17488u,
                 (u16)(rd16(s, base + 4u * v4 + 17488u)
                       + ((256u - rd32(s, base + 10910160u)) >> 6)));
            wr16(s, base + 4u * (v4 + 1u) + 17488u,
                 (u16)(rd16(s, base + 4u * (v4 + 1u) + 17488u)
                       + (rd32(s, base + 10910160u) >> 6)));
            v21 = v4 + 1u;
            wr32(s, base + 4u * (u32)rd8(s, rd32(s, a2) + 3u) + 36u,
                 rd32(s, base + 1060u));
        }
    }
    if (rd32(s, base + 10910160u) >= 128u)
        v4 = v21;
    if ((u32)rd16(s, base + 4u * v4 + 17490u)
        + (u32)rd16(s, base + 4u * v4 + 17488u) < 200u) {
        if ((v4 & 0xFu) > 0u) {
            u16 v25 = rd16(s, base + 4u * v4 + 17484u);
            if (v25) {
                if (v16)
                    wr16(s, base + 4u * v4 + 17486u,
                         (u16)(rd16(s, base + 4u * v4 + 17486u) + 2u));
                else
                    wr16(s, base + 4u * v4 + 17484u, (u16)(v25 + 2u));
            }
        }
        if ((v4 & 0xFu) < 9u) {
            u16 v26 = rd16(s, base + 4u * v4 + 17492u);
            if (v26) {
                if (v16) {
                    wr16(s, base + 4u * v4 + 17494u,
                         (u16)(rd16(s, base + 4u * v4 + 17494u) + 2u));
                    return v16;
                }
                wr16(s, base + 4u * v4 + 17492u, (u16)(v26 + 2u));
            }
        }
    }
    return v16;
}

static int f_4AA420(PpmdLegDec *s, u32 base, u32 a2, u32 a3, u32 a4, u32 a5, i32 a6,
                    int enc_bit)
{
    u32 v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20, v21, v23;
    u32 v26, v29, v30, v31, v32, v33, v35, v36;
    int v22;
    i32 i, j, k, l;
    (void)v6;
    v7 = f_4FE970(s, base, a2, a3, a4, a5, a6);
    v8 = v7; v9 = v7; v35 = v7; v36 = v7;
    if (rd32(s, base + 10910156u) < 128u) {
        v36 = v7 + 1u;
        v9 = v7 + 1u;
    } else {
        v8 = v7 - 1u;
    }
    if (!rd16(s, base + 4u * v8 + 541776u)
        || !rd16(s, base + 4u * v9 + 541776u)) {
        v10 = (u32)rd16(s, a4 + 72u) + 2u * ((u32)rd8(s, rd32(s, a4) + 1u) - (u32)a6) + 2u;
        /* sub_4A8500 computes cached sumfreq at a4+72 */
        v10 = (u32)f_4A8500(s, a4) + 2u * ((u32)rd8(s, rd32(s, a4) + 1u) - (u32)a6) + 2u;
        v12 = (((v10 << 12) + ((v10 + a3) >> 1)) / (v10 + a3));
        if (!rd16(s, base + 4u * v8 + 541776u)) {
            u32 x = (4096u - v12) >> 7;
            u32 y = v12 >> 7;
            wr16(s, base + 4u * v8 + 541776u, (u16)(x + (x == 0u ? 1u : 0u)));
            wr16(s, base + 4u * v8 + 541778u, (u16)(y + (y == 0u ? 1u : 0u)));
        }
        if (!rd16(s, base + 4u * v9 + 541776u)) {
            u32 x = (4096u - v12) >> 7;
            u32 y = v12 >> 7;
            wr16(s, base + 4u * v9 + 541776u, (u16)(x + (x == 0u ? 1u : 0u)));
            wr16(s, base + 4u * v9 + 541778u, (u16)(y + (y == 0u ? 1u : 0u)));
        }
    }
    {
        u32 hi8 = rd16(s, base + 4u * v8 + 541778u);
        u32 lo8 = rd16(s, base + 4u * v8 + 541776u);
        if (lo8 + hi8 > 3000u) {
            wr16(s, base + 4u * v8 + 541776u, (u16)((lo8 + 1u) >> 1));
            wr16(s, base + 4u * v8 + 541778u, (u16)((hi8 + 1u) >> 1));
        }
        {
            u32 hi9 = rd16(s, base + 4u * v9 + 541778u);
            u32 lo9 = rd16(s, base + 4u * v9 + 541776u);
            if (lo9 + hi9 > 3000u) {
                wr16(s, base + 4u * v9 + 541776u, (u16)((lo9 + 1u) >> 1));
                wr16(s, base + 4u * v9 + 541778u, (u16)((hi9 + 1u) >> 1));
            }
        }
    }
    v17 = rd32(s, base + 10910156u);
    v18 = (256u - v17) * (u32)rd16(s, base + 4u * v8 + 541776u)
        + v17 * (u32)rd16(s, base + 4u * v9 + 541776u) + 128u;
    v19 = (v17 * (u32)rd16(s, base + 4u * v9 + 541778u)
        + (256u - v17) * (u32)rd16(s, base + 4u * v8 + 541778u) + 128u) >> 8;
    v20 = v18 >> 8;
    v21 = (u32)arith_choose_split(s, v20, v19, s->enc ? enc_bit : 0);
    {
        v22 = (v21 != 0u);
        v23 = 0;
        if (v21) {
            i = (i32)(v19 + v20);
            while (i >= 512) { i >>= 2; v23 += 4096u; }
            j = 0;
            while (v19 >= 512u) { v19 >>= 2; j += 4096; }
            v26 = v23 + (u32)(u16)g_logtab[(u32)i] - (u32)(u16)g_logtab[v19] - (u32)j;
            if (a4) wr32(s, a4 + 64u, rd32(s, a4 + 64u) + v26);
            if (rd32(s, base + 9722136u) < 32u) {
                wr32(s, base + 9721088u, rd32(s, base + 9721088u) + (u32)((i32)v26 / 64));
                wr32(s, base + 9721096u, rd32(s, base + 9721096u) + (u32)((i32)v26 / 64));
            }
            wr32(s, base + 10909996u, rd32(s, base + 10909996u) + v26);
            wr16(s, base + 4u * v8 + 541778u,
                 (u16)(rd16(s, base + 4u * v8 + 541778u) + ((256u - v17) >> 5)));
            wr16(s, base + 4u * v36 + 541778u,
                 (u16)(rd16(s, base + 4u * v36 + 541778u) + (v17 >> 5)));
        } else {
            k = (i32)(v20 + v19);
            while (k >= 512) { k >>= 2; v23 += 4096u; }
            l = 0;
            while (v20 >= 512u) { v20 >>= 2; l += 4096; }
            v29 = v23 + (u32)(u16)g_logtab[(u32)k] - (u32)(u16)g_logtab[v20] - (u32)l;
            if (a4) wr32(s, a4 + 64u, rd32(s, a4 + 64u) + v29);
            if (rd32(s, base + 9722136u) < 32u) {
                wr32(s, base + 9721088u, rd32(s, base + 9721088u) + (u32)((i32)v29 / 64));
                wr32(s, base + 9721096u, rd32(s, base + 9721096u) + (u32)((i32)v29 / 64));
            }
            wr32(s, base + 10909996u, rd32(s, base + 10909996u) + v29);
            wr16(s, base + 4u * v8 + 541776u,
                 (u16)(rd16(s, base + 4u * v8 + 541776u) + ((256u - v17) >> 5)));
            wr16(s, base + 4u * v36 + 541776u,
                 (u16)(rd16(s, base + 4u * v36 + 541776u) + (v17 >> 5)));
        }
        v30 = (u32)rd16(s, base + 4u * v35 + 541778u)
            + (u32)rd16(s, base + 4u * v35 + 541776u);
        if (v30 < 500u) {
            v31 = 3;
            if (v30 > 100u) v31 = 2;
            if (v30 > 200u) --v31;
            if ((v35 & 0xFu) > 0u) {
                v32 = rd16(s, base + 4u * v35 + 541772u);
                if (v32) {
                    if (v22)
                        wr16(s, base + 4u * v35 + 541774u,
                             (u16)(rd16(s, base + 4u * v35 + 541774u) + v31));
                    else
                        wr16(s, base + 4u * v35 + 541772u, (u16)(v31 + v32));
                }
            }
            if ((v35 & 0xFu) < 15u) {
                v33 = rd16(s, base + 4u * v35 + 541780u);
                if (v33) {
                    if (v22) {
                        wr16(s, base + 4u * v35 + 541782u,
                             (u16)(rd16(s, base + 4u * v35 + 541782u) + v31));
                        return v22;
                    }
                    wr16(s, base + 4u * v35 + 541780u, (u16)(v31 + v33));
                }
            }
        }
        return v22;
    }
}

static int f_4AA820(PpmdLegDec *s, u32 base, u32 a2, u32 a3, u32 a4, u32 a5, i32 a6)
{
    u32 v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20, v21, v23;
    u32 v24, v26, v27, v28, v29, v30, v32;
    i32 i, j;
    (void)v6; (void)v11; (void)v12; (void)v13; (void)v14;
    v7 = f_4FECF0(s, base, a2, a3, a4, a5, a6);
    v8 = v7; v9 = v7; v32 = v7;
    if (rd32(s, base + 10910152u) < 128u)
        v9 = v7 + 1u;
    else
        v8 = v7 - 1u;
    v10 = ((u32)rd8(s, rd32(s, rd32(s, a4) + 4u) + 2u * a2) << 12) / a3;
    if (!rd16(s, base + 4u * v8 + 1328208u)) {
        u32 x = v10 >> 7;
        u32 y = (rd32(s, base + 10910152u) >> 6) + ((4096u - v10) >> 7);
        wr16(s, base + 4u * v8 + 1328208u, (u16)x);
        wr16(s, base + 4u * v8 + 1328210u, (u16)y);
        {
            u32 hi = y;
            x = (v10 >> 7) + ((v10 >> 7) == 0u ? 1u : 0u);
            wr16(s, base + 4u * v8 + 1328208u, (u16)x);
            wr16(s, base + 4u * v8 + 1328210u, (u16)(hi + (hi == 0u ? 1u : 0u)));
        }
    }
    if (!rd16(s, base + 4u * v9 + 1328208u)) {
        u32 x = (v10 >> 7) + (rd32(s, base + 10910152u) >> 6);
        u32 y = (4096u - v10) >> 7;
        wr16(s, base + 4u * v9 + 1328208u, (u16)(x + (((u16)x) == 0u ? 1u : 0u)));
        wr16(s, base + 4u * v9 + 1328210u, (u16)(y + (y == 0u ? 1u : 0u)));
    }
    {
        u32 hi8 = rd16(s, base + 4u * v8 + 1328210u);
        u32 lo8 = rd16(s, base + 4u * v8 + 1328208u);
        if (hi8 + lo8 > 3000u) {
            wr16(s, base + 4u * v8 + 1328208u, (u16)(lo8 - (lo8 >> 2)));
            wr16(s, base + 4u * v8 + 1328210u, (u16)(hi8 - (hi8 >> 2)));
        }
        {
            u32 hi9 = rd16(s, base + 4u * v9 + 1328210u);
            u32 lo9 = rd16(s, base + 4u * v9 + 1328208u);
            if (hi9 + lo9 > 3000u) {
                wr16(s, base + 4u * v9 + 1328208u, (u16)(lo9 - (lo9 >> 2)));
                wr16(s, base + 4u * v9 + 1328210u, (u16)(hi9 - (hi9 >> 2)));
            }
        }
    }
    v15 = rd32(s, base + 10910152u);
    v16 = (256u - v15) * (u32)rd16(s, base + 4u * v8 + 1328208u)
        + v15 * (u32)rd16(s, base + 4u * v9 + 1328208u) + 128u;
    v17 = 7u * (((v16 >> 8) << 12)
        / ((v16 >> 8) + (((256u - v15) * (u32)rd16(s, base + 4u * v8 + 1328210u)
                        + v15 * (u32)rd16(s, base + 4u * v9 + 1328210u) + 128u) >> 8)));
    {
        u32 x = (v17 + v10 + 4u) >> 3;
        v18 = x + (x == 0u ? 1u : 0u);
    }
    v19 = v18 - (v18 == 4096u ? 1u : 0u);
    v20 = (u32)arith_choose_thresh(s, v19, 12,
        (s->enc && rd8(s, rd32(s, rd32(s, a4) + 4u) + 2u * a2 + 1u)
                    != (u8)s->enc_want) ? 1 : 0);
    v21 = (v20 == 0u) ? 1u : 0u;
    if (v20) {
        v24 = 4096u - v19;
        i = 0;
        while (v24 >= 512u) { v24 >>= 2; i += 4096; }
        v26 = (u32)((i32)24576 - (i32)(u16)g_logtab[v24] - i);
        wr32(s, a4 + 64u, rd32(s, a4 + 64u) + v26);
        if (rd32(s, base + 9722136u) < 32u) {
            wr32(s, base + 9721088u, rd32(s, base + 9721088u) + (u32)((i32)v26 / 64));
            wr32(s, base + 9721096u, rd32(s, base + 9721096u) + (u32)((i32)v26 / 64));
        }
        wr32(s, base + 10909996u, rd32(s, base + 10909996u) + v26);
        wr16(s, base + 4u * v8 + 1328210u,
             (u16)(rd16(s, base + 4u * v8 + 1328210u) + ((256u - rd32(s, base + 10910152u)) >> 6)));
        wr16(s, base + 4u * v9 + 1328210u,
             (u16)(rd16(s, base + 4u * v9 + 1328210u) + (rd32(s, base + 10910152u) >> 6)));
    } else {
        j = 0;
        while (v19 >= 512u) { v19 >>= 2; j += 4096; }
        v23 = (u32)((i32)24576 - (i32)(u16)g_logtab[v19] - j);
        wr32(s, a4 + 64u, rd32(s, a4 + 64u) + v23);
        if (rd32(s, base + 9722136u) < 32u) {
            wr32(s, base + 9721088u, rd32(s, base + 9721088u) + (u32)((i32)v23 / 64));
            wr32(s, base + 9721096u, rd32(s, base + 9721096u) + (u32)((i32)v23 / 64));
        }
        wr32(s, base + 10909996u, rd32(s, base + 10909996u) + v23);
        wr16(s, base + 4u * v8 + 1328208u,
             (u16)(rd16(s, base + 4u * v8 + 1328208u) + ((256u - rd32(s, base + 10910152u)) >> 6)));
        wr16(s, base + 4u * v9 + 1328208u,
             (u16)(rd16(s, base + 4u * v9 + 1328208u) + (rd32(s, base + 10910152u) >> 6)));
    }
    v27 = (u32)rd16(s, base + 4u * v32 + 1328210u)
        + (u32)rd16(s, base + 4u * v32 + 1328208u);
    if (v27 < 2000u) {
        v28 = 3;
        if (v27 > 200u) v28 = 2;
        if (v27 > 400u) --v28;
        if ((v32 & 0x1Fu) > 0u) {
            v29 = rd16(s, base + 4u * v32 + 1328204u);
            if (v29) {
                if (v21)
                    wr16(s, base + 4u * v32 + 1328204u, (u16)(v28 + v29));
                else
                    wr16(s, base + 4u * v32 + 1328206u,
                         (u16)(rd16(s, base + 4u * v32 + 1328206u) + v28));
            }
        }
        if ((v32 & 0x1Fu) < 24u) {
            v30 = rd16(s, base + 4u * v32 + 1328212u);
            if (v30) {
                if (v21) {
                    wr16(s, base + 4u * v32 + 1328212u, (u16)(v28 + v30));
                    return (int)v21;
                }
                wr16(s, base + 4u * v32 + 1328214u,
                     (u16)(rd16(s, base + 4u * v32 + 1328214u) + v28));
            }
        }
    }
    return (int)v21;
}

static int f_4AAC20(PpmdLegDec *s, u32 base, u32 a2, u32 a3)
{
    u32 v3 = base, v4, v6, v7, v8, v10, v11, v12, v13 = 0, v14, v15;
    u32 v16[256];
    u32 v17[257];
    v4 = rd32(s, a2);
    if (!rd32(s, a2))
        return 0;
    wr32(s, a2 + 12u, (u32)rd8(s, v4 + 1u) + 1u);
    if (!rd8(s, v4 + 1u)) {
        if (rd32(s, base + 4u * (u32)rd8(s, v4 + 3u) + 36u) != rd32(s, base + 1060u))
            return f_4AA040(s, base, a2, a3);
        return 0;
    }
    v6 = 0; v7 = 0; v8 = 0;
    do {
        v10 = rd32(s, base + 1060u);
        if (rd32(s, base + 4u * (u32)rd8(s, rd32(s, v4 + 4u) + 2u * v6 + 1u) + 36u) != v10) {
            wr32(s, base + 4u * (u32)rd8(s, rd32(s, v4 + 4u) + 2u * v6 + 1u) + 36u, v10);
            v11 = rd8(s, rd32(s, v4 + 4u) + 2u * v6);
            v17[v8] = v7;
            v16[v8] = v6;
            v7 += v11;
            ++v8;
        }
        ++v6;
    } while (v6 <= (u32)rd8(s, v4 + 1u));
    v17[v8] = v7;
    if (!v7)
        return 0;
    if (s->enc) {
        u32 symtab;
        int found = 0;
        symtab = rd32(s, v4 + 4u);
        for (v14 = 0; v14 < v8; ++v14) {
            if (rd8(s, symtab + 2u * v16[v14] + 1u)
                == (u8)s->enc_want) {
                found = 1;
                break;
            }
        }
        if (rd8(s, v4 + 1u) < 0xFFu) {
            if (f_4AA420(s, base, v16[0], v7, a2, a3, (i32)v8,
                         found ? 0 : 1))
                return 0;
        }
        v14 = 0;
    } else if (rd8(s, v4 + 1u) < 0xFFu) {
        if (f_4AA420(s, base, v16[0], v7, a2, a3, (i32)v8, 0))
            return 0;
    }
    if (v8 == 1u) {
        v13 = v16[0];
    } else {
        v14 = 0;
        if (v8 > 1u) {
            for (;;) {
                v15 = v16[v14];
                if (f_4AA820(s, base, v16[v14], v7, a2, a3, (i32)v8))
                    break;
                ++v14;
                --v8;
                v7 -= rd8(s, rd32(s, v4 + 4u) + 2u * v15);
                if (v8 <= 1u)
                    goto LAB20;
            }
            v13 = v15;
            wr8(s, a3, rd8(s, rd32(s, v4 + 4u) + 2u * v15 + 1u));
            goto LAB22;
        }
LAB20:
        v13 = v16[v14];
    }
    wr8(s, a3, rd8(s, rd32(s, v4 + 4u) + 2u * v13 + 1u));
LAB22:
    wr32(s, a2 + 12u, v13);
    f_4A8580(s, base, a2);
    return 1;
}

static int f_4AADE0(PpmdLegDec *s, u32 base)
{
    u32 v1, v2, v3, v5, v6, v7, v8, v9, v10, v11, v12, v13, v15, v16, v17, v18, v19, v20;
    u32 v21, v22, v23, v25, v26, v27, v28, v29, v30, v31, v32, v33, v34, v35, v36, v37, v38, v39;
    u32 v40, v41, v42, v43, v44, v45, v46, v47;
    u32 i;
    i32 v9s, v12s, j, k;
    v1 = base;
    v2 = rd32(s, base + 1076u);
    wr32(s, rd32(s, base + 20u) + 16u, v2 + 1u);
    f_500A00(s, base);
    v3 = rd32(s, base + 1076u) + rd32(s, base + 1080u);
    v25 = v3;
    if (rd8(s, base + 9720980u) && f_4A9E20(s, base, v3)) {
        f_4FDEE0(s, base);
        return (int)rd8(s, v3);
    }
    v5 = rd32(s, base + 9716848u);
    v26 = v5;
    if (v5) {
        while (2) {
            wr32(s, v5 + 56u, (u32)f_4FF150(s, base, v5, v3));
            while (1) {
                v17 = 0;
                if (!(rd8(s, base + 32u) & 1u) || !rd32(s, v5 + 0u))
                    break;
                v18 = rd32(s, v5 + 56u);
                v29 = v5;
                do {
                    for (i = rd32(s, v29 + 20u); i; i = rd32(s, i + 20u)) {
                        if (rd32(s, i + 0u) && !rd8(s, i + 55u) && !rd8(s, i + 60u)) {
                            if (rd32(s, i + 56u) == (u32)-33554432)
                                wr32(s, i + 56u, (u32)f_4FF150(s, base, i, v25));
                            if (rd32(s, i + 56u) > v18) {
                                v17 = i;
                                v18 = rd32(s, i + 56u);
                            }
                        }
                    }
                    v29 = rd32(s, v29 + 28u);
                } while (v29);
                if (!v17) {
                    v3 = v25;
                    v5 = v26;
                    break;
                }
                if (f_4AAC20(s, base, v17, v25)) {
                    f_501F10(s, base, v17);
                    return (int)rd8(s, v25);
                }
                v3 = v25;
                v5 = v26;
                wr8(s, v17 + 60u, 1);
            }
            if (f_4AAC20(s, base, v5, v3)) {
                f_501F10(s, base, v5);
                return (int)rd8(s, v3);
            }
            wr8(s, v5 + 60u, 1);
            v26 = rd32(s, v5 + 16u);
            if (v26) {
                v5 = rd32(s, v5 + 16u);
                continue;
            }
            break;
        }
        v1 = base;
    }
    v6 = rd32(s, base + 1060u);
    v7 = base + 36u;
    v8 = 0;
    v28 = base + 36u;
    v9 = 64;
    do {
        v10 = (rd32(s, v7 + 4u) != v6 ? 1u : 0u)
            + (rd32(s, v7 + 8u) != v6 ? 1u : 0u)
            + (rd32(s, v7 + 12u) != v6 ? 1u : 0u);
        v11 = (rd32(s, v7) != v6 ? 1u : 0u);
        v7 += 16u;
        --v9;
        v8 += v11 + v10;
    } while (v9);
    if (s->enc) {
        u32 rank = 0;
        u32 idx;
        int found = 0;
        for (idx = 0; idx < 256u; ++idx) {
            if (rd32(s, base + 36u + 4u * idx) != v6) {
                if (idx == (u32)s->enc_want) { found = 1; break; }
                ++rank;
            }
        }
        if (!found || rank >= v8) {
            s->error = 1;
            return -1;
        }
        v12 = rank;
        arith_encode_uniform(s, v12, v8);
    } else {
        v12 = arith_uniform(s, v8);
        arith_uniform_update(s, v12, v8);
    }
    v13 = 0;
    j = (i32)v8;
    while (j >= 512) { j >>= 2; v13 += 4096u; }
    v15 = v13 + (u32)(u16)g_logtab[(u32)j];
    if (rd32(s, base + 9722136u) < 32u) {
        wr32(s, base + 9721088u, rd32(s, base + 9721088u) + (u32)((i32)v15 / 64));
        wr32(s, base + 9721096u, rd32(s, base + 9721096u) + (u32)((i32)v15 / 64));
    }
    wr32(s, base + 10909996u, rd32(s, base + 10909996u) + v15);
    if (rd32(s, base + 9722136u) < 32u) {
        v16 = rd32(s, base + 9721092u);
        if (v16 <= 0x400u) wr32(s, base + 9721092u, v16 + 1u);
        else wr32(s, base + 9721088u, rd32(s, base + 9721088u) - (rd32(s, base + 9721088u) >> 10));
        v20 = rd32(s, base + 9721100u);
        if (v20 <= 0x10000u) wr32(s, base + 9721100u, v20 + 1u);
        else wr32(s, base + 9721096u, rd32(s, base + 9721096u) - (rd32(s, base + 9721096u) >> 16));
    }
    v21 = rd32(s, base + 1060u);
    v22 = base + 36u;
    v23 = 0;
    k = ((rd32(s, v28) == v21) ? 1 : 0) + (i32)v12;
    while (k) {
        v22 += 4u;
        ++v23;
        k -= (rd32(s, v22) != v21) ? 1 : 0;
    }
    wr8(s, v25, (u8)v23);
    f_501F10(s, base, 0);
    return (int)v23;
}

/* ---- public API ---- */
PpmdLegDec *ppmdleg_open(const unsigned char *src, unsigned int len,
                         unsigned int model_size, int order, int flags)
{
    PpmdLegDec *d;
    size_t total;
    if (!src || len < 4u || model_size == 0u || model_size > 0x70000000u)
        return 0;
    if (order < 1 || order > 64)
        return 0;
    total = (size_t)A_HEAP + (size_t)model_size;
    d = (PpmdLegDec *)malloc(sizeof(PpmdLegDec));
    if (!d) return 0;
    memset(d, 0, sizeof(*d));
    d->mem = (u8 *)calloc(1, total);
    if (!d->mem) { free(d); return 0; }
    d->mem_size = (u32)total;
    d->src = src;
    d->src_len = len;
    d->src_pos = 0;
    d->small_next = A_SMALL;
    d->heap_total = model_size;
    if (!init_4FF490(d, A_BASE, model_size, (u32)order, (u32)flags)
        || d->error) {
        free(d->mem);
        free(d);
        return 0;
    }
    arith_init(d);
    if (d->error) {
        free(d->mem);
        free(d);
        return 0;
    }
    return d;
}

int ppmdleg_decode(PpmdLegDec *d)
{
    int c;
    if (!d || d->error) return -1;
    c = f_4AADE0(d, A_BASE);
    if (d->error) return -1;
    if (c < 0 || c > 255) return -1;
    return c;
}

PpmdLegDec *ppmdleg_enc_open(unsigned int model_size, int order, int flags)
{
    PpmdLegDec *d;
    size_t total;
    if (model_size == 0u || model_size > 0x70000000u) return 0;
    if (order < 1 || order > 64) return 0;
    total = (size_t)A_HEAP + (size_t)model_size;
    d = (PpmdLegDec *)malloc(sizeof(PpmdLegDec));
    if (!d) return 0;
    memset(d, 0, sizeof(*d));
    d->mem = (u8 *)calloc(1, total);
    if (!d->mem) { free(d); return 0; }
    d->mem_size = (u32)total;
    d->small_next = A_SMALL;
    d->heap_total = model_size;
    d->enc = 1;
    d->ad.low = 0;
    d->ad.range = 0xFFFFFFFFu;
    d->ad.code = 0;
    if (!init_4FF490(d, A_BASE, model_size, (u32)order, (u32)flags)
        || d->error) {
        free(d->mem);
        free(d->enc_out);
        free(d);
        return 0;
    }
    return d;
}

int ppmdleg_enc_put(PpmdLegDec *d, int ch)
{
    int c;
    if (!d || !d->enc || d->error) return 0;
    if (ch < 0 || ch > 255) return 0;
    d->enc_want = ch;
    c = f_4AADE0(d, A_BASE);
    if (d->error || c != ch) return 0;
    return 1;
}

unsigned char *ppmdleg_enc_finish(PpmdLegDec *d, unsigned int *outlen)
{
    u8 *res;
    int i;
    if (outlen) *outlen = 0;
    if (!d || !d->enc || d->error || d->enc_out_err) return 0;
    for (i = 0; i < 4; ++i) {
        ae_put(d, (u8)(d->ad.low >> 24));
        d->ad.low <<= 8;
    }
    if (d->error || d->enc_out_err) return 0;
    res = d->enc_out;
    if (!res) {
        res = (u8 *)malloc(1);
        if (!res) return 0;
    }
    if (outlen) *outlen = d->enc_out_len;
    d->enc_out = 0;
    d->enc_out_len = 0;
    d->enc_out_cap = 0;
    return res;
}

unsigned int ppmdleg_consumed(const PpmdLegDec *d)
{
    return d ? d->src_pos : 0u;
}

void ppmdleg_close(PpmdLegDec *d)
{
    if (!d) return;
    if (d->mem) free(d->mem);
    if (d->enc_out) free(d->enc_out);
    free(d);
}
