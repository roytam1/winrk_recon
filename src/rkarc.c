/*
 * rkarc.c - WinRK (.rk) archive creator and extractor
 * C89 source, suitable for MinGW gcc and Microsoft Visual C++ 6.0.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;

typedef struct { u32 lo, hi; } U64;

#ifndef INVALID_FILE_ATTRIBUTES
#define INVALID_FILE_ATTRIBUTES ((DWORD)0xFFFFFFFFu)
#endif

/* Suppress informational extraction/creation output during staged repack. */
static int g_rk_quiet = 0;
static int g_rk_preserve_meta = 0;
static int g_rk_detected_method = -1;
static int g_sfx_template_has_config = 0;

/* from fastdec.c */
extern void *rc_dec_open(const unsigned char *in, unsigned int inlen,
                         unsigned int mem, int mode, unsigned int a5, int has_hash);
extern int rc_dec_read(void *h, unsigned char *buf, unsigned int n);
extern void rc_dec_close(void *h);
extern unsigned char *rc_meta_compress(const unsigned char *data, unsigned int n,
                                       unsigned int *outn);
extern int fpw_decompress(const unsigned char *payload, unsigned int len,
                          unsigned char *out, unsigned int outlen);
extern int ppmd_text_decompress(const unsigned char *payload, unsigned int len,
                                unsigned char *out, unsigned int outlen);
extern int pwcm_decompress(const unsigned char *payload, unsigned int len,
                           unsigned char *out, unsigned int outlen);
extern unsigned char *pwcm_compress(const unsigned char *in, unsigned int inlen,
                                    unsigned int *outlen);
extern unsigned char *fpw_compress(int method, const unsigned char *in,
                                   unsigned int inlen, unsigned int *outlen);
extern unsigned char *ppmd_text_compress(const unsigned char *in,
                                         unsigned int inlen, unsigned int *outlen);
extern unsigned char *ppmd_text_compress_ex(const unsigned char *in,
                                            unsigned int inlen,
                                            unsigned int memory_mb,
                                            unsigned int order,
                                            unsigned int outer,
                                            const unsigned char *custom,
                                            unsigned int custom_count,
                                            const unsigned char *range_meta,
                                            unsigned int range_meta_len,
                                            int range_open_end,
                                            unsigned int *outlen);
extern unsigned char *ppmd_text_compress_side_ex(const unsigned char *in,
                                            unsigned int inlen,
                                            unsigned int memory_mb,
                                            unsigned int order,
                                            unsigned int outer,
                                            const unsigned char *custom,
                                            unsigned int custom_count,
                                            const unsigned char *range_meta,
                                            unsigned int range_meta_len,
                                            int range_open_end,
                                            unsigned int **chunk_sizes,
                                            unsigned int *chunk_count,
                                            unsigned int *outlen);
extern unsigned char *winrk_text_encode_tokens(const unsigned char *in,
                                               unsigned int inlen,
                                               unsigned int outer,
                                               unsigned int flags,
                                               const unsigned char *custom,
                                               unsigned int custom_count,
                                               unsigned int *outlen);
extern unsigned char *fast_compress(int method, const unsigned char *in,
                                    unsigned int inlen, unsigned int *outlen);
extern int winrk_text_decode_raw(unsigned int outer, unsigned int flags,
                                 const unsigned char *custom,
                                 unsigned int custom_count,
                                 unsigned int frag_count,
                                 const unsigned char *kinds,
                                 const unsigned char *compressed,
                                 const unsigned int *f4,
                                 const unsigned int *f8,
                                 const unsigned int *fc,
                                 const unsigned int *f10,
                                 const unsigned char *const *sides,
                                 const unsigned char *side_a,
                                 unsigned int side_a_len,
                                 const unsigned char *side_b,
                                 unsigned int side_b_len,
                                 int (*getbyte)(void *), void *ctx,
                                 unsigned char *out, unsigned int outlen);

#include "rolzlegdec.h"
#include "rolzlegenc.h"
#include "bslegdec.h"
#include "bslegenc.h"
#include "ppmdlegdec.h"
#include "ppmdlegenc.h"
#include "rkcrypt.h"
#include "textfmt.h"

static RkBlockCipher g_arc_cipher;
static int g_arc_encrypted = 0;

static void rk_random_bytes(u8 *buf, u32 n)
{
    static u32 state = 0;
    LARGE_INTEGER qpc;
    u32 i;
    if (!state) {
        state = (u32)GetTickCount() ^ ((u32)GetCurrentProcessId() << 16)
              ^ 0x9E3779B9u;
    }
    QueryPerformanceCounter(&qpc);
    state ^= (u32)qpc.LowPart;
    state ^= (u32)qpc.HighPart << 7;
    if (!state) state = 0xA5A5A5A5u;
    for (i = 0; i < n; i++) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        buf[i] = (u8)(state ^ (state >> 24));
    }
}

static void *xmalloc(size_t n)
{
    void *p = malloc(n ? n : 1);
    if (!p) { fprintf(stderr, "rkarc: out of memory\n"); exit(1); }
    return p;
}
static void *xrealloc(void *p, size_t n)
{
    void *q = realloc(p, n ? n : 1);
    if (!q) { fprintf(stderr, "rkarc: out of memory\n"); exit(1); }
    return q;
}
static char *xstrdup(const char *s)
{
    size_t n = strlen(s) + 1;
    char *p = (char*)xmalloc(n);
    memcpy(p, s, n);
    return p;
}

/* ---------------- UTF-8 / Unicode filesystem wrappers ---------------- */

typedef struct {
    DWORD dwFileAttributes;
    DWORD nFileSizeLow;
    DWORD nFileSizeHigh;
    FILETIME ftLastWriteTime;
    char cFileName[4096];
} RkFindData;

static WCHAR *rk_utf8_to_wide(const char *s)
{
    int n;
    WCHAR *w;
    if (!s) return 0;
    n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, 0, 0);
    if (n <= 0) n = MultiByteToWideChar(CP_ACP, 0, s, -1, 0, 0);
    if (n <= 0) {
        size_t i, len = strlen(s);
        w = (WCHAR*)xmalloc((len + 1u) * sizeof(WCHAR));
        for (i = 0; i <= len; ++i) w[i] = (WCHAR)(u8)s[i];
        return w;
    }
    w = (WCHAR*)xmalloc((size_t)n * sizeof(WCHAR));
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, w, n) <= 0)
        MultiByteToWideChar(CP_ACP, 0, s, -1, w, n);
    return w;
}

static char *rk_wide_to_utf8_dup(const WCHAR *w)
{
    int n;
    char *s;
    if (!w) return 0;
    n = WideCharToMultiByte(CP_UTF8, 0, w, -1, 0, 0, 0, 0);
    if (n <= 0) return xstrdup("");
    s = (char*)xmalloc((size_t)n);
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, 0, 0);
    return s;
}

static char *rk_utf8_to_acp_dup(const char *s)
{
    WCHAR *w = rk_utf8_to_wide(s);
    int n;
    char *out;
    if (!w) return 0;
    n = WideCharToMultiByte(CP_ACP, 0, w, -1, 0, 0, 0, 0);
    if (n <= 0) { free(w); return xstrdup(s); }
    out = (char*)xmalloc((size_t)n);
    WideCharToMultiByte(CP_ACP, 0, w, -1, out, n, 0, 0);
    free(w);
    return out;
}

static void rk_copy_wide_name(const WCHAR *w, char *out, size_t cap)
{
    if (!cap) return;
    if (!w) { out[0] = 0; return; }
    if (WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, 0, 0) <= 0)
        out[0] = 0;
    out[cap - 1u] = 0;
}

static FILE *rk_fopen(const char *path, const char *mode)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    WCHAR wm[16];
    size_t i = 0;
    FILE *f;
    if (!wp) return 0;
    while (mode && mode[i] && i + 1u < sizeof(wm) / sizeof(wm[0])) {
        wm[i] = (WCHAR)(u8)mode[i];
        ++i;
    }
    wm[i] = 0;
    f = _wfopen(wp, wm);
    free(wp);
    return f;
}

static HANDLE rk_find_first(const char *pattern, RkFindData *out)
{
    WCHAR *wp = rk_utf8_to_wide(pattern);
    WIN32_FIND_DATAW wfd;
    HANDLE h;
    if (!wp) return INVALID_HANDLE_VALUE;
    h = FindFirstFileW(wp, &wfd);
    free(wp);
    if (h != INVALID_HANDLE_VALUE && out) {
        out->dwFileAttributes = wfd.dwFileAttributes;
        out->nFileSizeLow = wfd.nFileSizeLow;
        out->nFileSizeHigh = wfd.nFileSizeHigh;
        out->ftLastWriteTime = wfd.ftLastWriteTime;
        rk_copy_wide_name(wfd.cFileName, out->cFileName,
                          sizeof(out->cFileName));
    }
    return h;
}

static BOOL rk_find_next(HANDLE h, RkFindData *out)
{
    WIN32_FIND_DATAW wfd;
    if (!FindNextFileW(h, &wfd)) return FALSE;
    if (out) {
        out->dwFileAttributes = wfd.dwFileAttributes;
        out->nFileSizeLow = wfd.nFileSizeLow;
        out->nFileSizeHigh = wfd.nFileSizeHigh;
        out->ftLastWriteTime = wfd.ftLastWriteTime;
        rk_copy_wide_name(wfd.cFileName, out->cFileName,
                          sizeof(out->cFileName));
    }
    return TRUE;
}

static DWORD rk_get_attr(const char *path)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    DWORD a;
    if (!wp) return INVALID_FILE_ATTRIBUTES;
    a = GetFileAttributesW(wp);
    free(wp);
    return a;
}

static BOOL rk_set_attr(const char *path, DWORD attr)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    BOOL r;
    if (!wp) return FALSE;
    r = SetFileAttributesW(wp, attr);
    free(wp);
    return r;
}

static BOOL rk_create_dir(const char *path, LPSECURITY_ATTRIBUTES sa)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    BOOL r;
    (void)sa;
    if (!wp) return FALSE;
    r = CreateDirectoryW(wp, 0);
    free(wp);
    return r;
}

static BOOL rk_remove_dir(const char *path)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    BOOL r;
    if (!wp) return FALSE;
    r = RemoveDirectoryW(wp);
    free(wp);
    return r;
}

static BOOL rk_delete_file(const char *path)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    BOOL r;
    if (!wp) return FALSE;
    r = DeleteFileW(wp);
    free(wp);
    return r;
}

static BOOL rk_remove_file(const char *path)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    BOOL r;
    if (!wp) return FALSE;
    r = DeleteFileW(wp);
    free(wp);
    return r;
}

static int rk_rename_file(const char *oldpath, const char *newpath)
{
    WCHAR *wo = rk_utf8_to_wide(oldpath);
    WCHAR *wn = rk_utf8_to_wide(newpath);
    int r = -1;
    if (wo && wn && MoveFileExW(wo, wn, 0)) r = 0;
    free(wo);
    free(wn);
    return r;
}

static BOOL rk_move_file(const char *src, const char *dst)
{
    WCHAR *ws = rk_utf8_to_wide(src);
    WCHAR *wd = rk_utf8_to_wide(dst);
    BOOL r = FALSE;
    if (ws && wd) r = MoveFileW(ws, wd);
    free(ws);
    free(wd);
    return r;
}

static BOOL rk_move_file_ex(const char *src, const char *dst, DWORD flags)
{
    WCHAR *ws = rk_utf8_to_wide(src);
    WCHAR *wd = rk_utf8_to_wide(dst);
    BOOL r = FALSE;
    if (ws && wd) r = MoveFileExW(ws, wd, flags);
    free(ws);
    free(wd);
    return r;
}

static BOOL rk_copy_file(const char *src, const char *dst, BOOL fail_if_exists)
{
    WCHAR *ws = rk_utf8_to_wide(src);
    WCHAR *wd = rk_utf8_to_wide(dst);
    BOOL r = FALSE;
    if (ws && wd) r = CopyFileW(ws, wd, fail_if_exists);
    free(ws);
    free(wd);
    return r;
}

static HANDLE rk_create_file(const char *path, DWORD access, DWORD share,
                             LPSECURITY_ATTRIBUTES sa, DWORD disp,
                             DWORD flags, HANDLE tmpl)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    HANDLE h = INVALID_HANDLE_VALUE;
    if (wp) {
        h = CreateFileW(wp, access, share, sa, disp, flags, tmpl);
        free(wp);
    }
    return h;
}

static DWORD rk_get_cwd(DWORD cap, char *buf)
{
    WCHAR wd[4096];
    DWORD n = GetCurrentDirectoryW(sizeof(wd) / sizeof(wd[0]), wd);
    int m;
    if (n == 0u || n >= sizeof(wd) / sizeof(wd[0])) return 0u;
    m = WideCharToMultiByte(CP_UTF8, 0, wd, -1, buf, (int)cap, 0, 0);
    if (m <= 0) return 0u;
    return (DWORD)(strlen(buf) + 1u);
}

static BOOL rk_set_cwd(const char *path)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    BOOL r;
    if (!wp) return FALSE;
    r = SetCurrentDirectoryW(wp);
    free(wp);
    return r;
}

static DWORD rk_get_temp(char *buf, DWORD cap)
{
    WCHAR wt[4096];
    DWORD n = GetTempPathW(sizeof(wt) / sizeof(wt[0]), wt);
    int m;
    if (n == 0u || n >= sizeof(wt) / sizeof(wt[0])) return 0u;
    m = WideCharToMultiByte(CP_UTF8, 0, wt, -1, buf, (int)cap, 0, 0);
    if (m <= 0) return 0u;
    return (DWORD)(strlen(buf) + 1u - 1u);
}

/* ---------------- little endian file helpers ---------------- */
static void fput16le(FILE *f, u16 v)
{
    fputc(v & 0xFF, f);
    fputc((v >> 8) & 0xFF, f);
}
static void fput32le(FILE *f, u32 v)
{
    fputc(v & 0xFF, f);
    fputc((v >> 8) & 0xFF, f);
    fputc((v >> 16) & 0xFF, f);
    fputc((v >> 24) & 0xFF, f);
}
static void fput64le(FILE *f, U64 v)
{
    fput32le(f, v.lo);
    fput32le(f, v.hi);
}
static u16 get16le(const u8 *p) { return (u16)((u16)p[0] | ((u16)p[1] << 8)); }
static u32 get32le(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}
static U64 get64le(const u8 *p)
{
    U64 v;
    v.lo = get32le(p);
    v.hi = get32le(p + 4);
    return v;
}

static int u64_is_zero(U64 a) { return a.lo == 0 && a.hi == 0; }
static U64 u64_add(U64 a, U64 b)
{
    U64 r;
    r.lo = a.lo + b.lo;
    r.hi = a.hi + b.hi + (r.lo < a.lo);
    return r;
}
static U64 u64_sub(U64 a, U64 b)
{
    U64 r;
    r.lo = a.lo - b.lo;
    r.hi = a.hi - b.hi - (a.lo < b.lo);
    return r;
}

/* ---------------- CRC32 (MSB-first, polynomial 04C11DB7) ---------------- */
typedef struct { u32 v; } RkCrc;
static void crc_init(RkCrc *c) { c->v = 0xFFFFFFFFu; }
static void crc_update(RkCrc *c, const u8 *p, u32 n)
{
    u32 v = c->v;
    u32 i;
    int b;
    for (i = 0; i < n; i++) {
        v ^= ((u32)p[i]) << 24;
        for (b = 0; b < 8; b++) {
            if (v & 0x80000000u) v = (v << 1) ^ 0x04C11DB7u;
            else v <<= 1;
        }
    }
    c->v = v;
}
static u32 crc_final(RkCrc *c) { return c->v ^ 0xFFFFFFFFu; }

/* ---------------- SHA-1 ---------------- */
typedef struct {
    u32 st[5];
    u32 cnt_lo, cnt_hi; /* number of bytes */
    u8 buf[64];
    u32 buflen;
} Sha1;

static u32 rol32(u32 x, int n) { return (x << n) | (x >> (32 - n)); }

static void sha1_init(Sha1 *s)
{
    s->st[0] = 0x67452301u;
    s->st[1] = 0xEFCDAB89u;
    s->st[2] = 0x98BADCFEu;
    s->st[3] = 0x10325476u;
    s->st[4] = 0xC3D2E1F0u;
    s->cnt_lo = s->cnt_hi = 0;
    s->buflen = 0;
}
static void sha1_block(Sha1 *s, const u8 *p)
{
    u32 w[80];
    u32 a, b, c, d, e, f, k, t;
    int i;
    for (i = 0; i < 16; i++) {
        w[i] = ((u32)p[i*4] << 24) | ((u32)p[i*4+1] << 16) |
               ((u32)p[i*4+2] << 8) | (u32)p[i*4+3];
    }
    for (i = 16; i < 80; i++)
        w[i] = rol32(w[i-3] ^ w[i-8] ^ w[i-14] ^ w[i-16], 1);
    a = s->st[0]; b = s->st[1]; c = s->st[2]; d = s->st[3]; e = s->st[4];
    for (i = 0; i < 80; i++) {
        if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
        t = rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol32(b, 30); b = a; a = t;
    }
    s->st[0] += a; s->st[1] += b; s->st[2] += c; s->st[3] += d; s->st[4] += e;
}
static void sha1_update(Sha1 *s, const u8 *p, u32 n)
{
    u32 old = s->cnt_lo;
    s->cnt_lo += n;
    if (s->cnt_lo < old) s->cnt_hi++;
    while (n > 0) {
        u32 take = 64 - s->buflen;
        if (take > n) take = n;
        memcpy(s->buf + s->buflen, p, take);
        s->buflen += take;
        p += take;
        n -= take;
        if (s->buflen == 64) {
            sha1_block(s, s->buf);
            s->buflen = 0;
        }
    }
}
static void sha1_final(Sha1 *s)
{
    u32 bit_lo, bit_hi;
    u8 pad[72];
    u32 padlen;
    bit_lo = s->cnt_lo << 3;
    bit_hi = (s->cnt_hi << 3) | (s->cnt_lo >> 29);
    memset(pad, 0, sizeof(pad));
    pad[0] = 0x80;
    {
        u32 rem = s->buflen;
        u32 padbytes = (rem < 56) ? (56 - rem) : (120 - rem);
        padlen = padbytes + 8;
        pad[padbytes + 0] = (u8)(bit_hi >> 24);
        pad[padbytes + 1] = (u8)(bit_hi >> 16);
        pad[padbytes + 2] = (u8)(bit_hi >> 8);
        pad[padbytes + 3] = (u8)(bit_hi);
        pad[padbytes + 4] = (u8)(bit_lo >> 24);
        pad[padbytes + 5] = (u8)(bit_lo >> 16);
        pad[padbytes + 6] = (u8)(bit_lo >> 8);
        pad[padbytes + 7] = (u8)(bit_lo);
        sha1_update(s, pad, padlen);
    }
}

/* ---------------- time helpers ---------------- */
static int days_from_civil(int y, int m, int d)
{
    int era, yoe, doy, doe;
    y -= m <= 2;
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 719468;
}
static u16 rk_date_word(const SYSTEMTIME *st)
{
    int days = days_from_civil(st->wYear, st->wMonth, st->wDay)
             - days_from_civil(1980, 1, 1);
    if (days < 0) days = 0;
    if (days > 65535) days = 65535;
    return (u16)days;
}
static u16 rk_time_word(const SYSTEMTIME *st)
{
    u32 sec = (u32)st->wHour * 3600u + (u32)st->wMinute * 60u + (u32)st->wSecond;
    sec >>= 1;
    if (sec > 65535) sec = 65535;
    return (u16)sec;
}

/* ---------------- growable byte buffer ---------------- */
typedef struct {
    u8 *p;
    u32 len, cap;
} MBuf;
static void mb_init(MBuf *b) { b->p = 0; b->len = 0; b->cap = 0; }
static void mb_free(MBuf *b) { free(b->p); b->p = 0; b->len = b->cap = 0; }
static void mb_reserve(MBuf *b, u32 extra)
{
    u32 need = b->len + extra;
    if (need > b->cap) {
        u32 nc = b->cap ? b->cap * 2 : 256;
        while (nc < need) nc *= 2;
        b->p = (u8*)xrealloc(b->p, nc);
        b->cap = nc;
    }
}
static void mb_putc(MBuf *b, int c)
{
    mb_reserve(b, 1);
    b->p[b->len++] = (u8)c;
}
static void mb_putmem(MBuf *b, const void *p, u32 n)
{
    if (!n) return;
    mb_reserve(b, n);
    memcpy(b->p + b->len, p, n);
    b->len += n;
}
static void mb_var32(MBuf *b, u32 v)
{
    if (v < 0x80u) {
        mb_putc(b, (int)v);
    } else if (v < 0x4000u) {
        mb_putc(b, (int)((v >> 8) | 0x80u));
        mb_putc(b, (int)(v & 0xFF));
    } else if (v < 0x200000u) {
        mb_putc(b, (int)((v >> 16) | 0xC0u));
        mb_putc(b, (int)((v >> 8) & 0xFF));
        mb_putc(b, (int)(v & 0xFF));
    } else if (v < 0x10000000u) {
        mb_putc(b, (int)((v >> 24) | 0xE0u));
        mb_putc(b, (int)((v >> 16) & 0xFF));
        mb_putc(b, (int)((v >> 8) & 0xFF));
        mb_putc(b, (int)(v & 0xFF));
    } else {
        mb_putc(b, 0xF0);
        mb_putc(b, (int)((v >> 24) & 0xFF));
        mb_putc(b, (int)((v >> 16) & 0xFF));
        mb_putc(b, (int)((v >> 8) & 0xFF));
        mb_putc(b, (int)(v & 0xFF));
    }
}
static void mb_var64(MBuf *b, U64 v)
{
    if (v.hi == 0) {
        if (v.lo < 0x80u) { mb_putc(b, (int)v.lo); return; }
        if (v.lo < 0x4000u) {
            mb_putc(b, (int)((v.lo >> 8) | 0x80u));
            mb_putc(b, (int)(v.lo & 0xFF));
            return;
        }
        if (v.lo < 0x200000u) {
            mb_putc(b, (int)((v.lo >> 16) | 0xC0u));
            mb_putc(b, (int)((v.lo >> 8) & 0xFF));
            mb_putc(b, (int)(v.lo & 0xFF));
            return;
        }
        if (v.lo < 0x10000000u) {
            mb_putc(b, (int)((v.lo >> 24) | 0xE0u));
            mb_putc(b, (int)((v.lo >> 16) & 0xFF));
            mb_putc(b, (int)((v.lo >> 8) & 0xFF));
            mb_putc(b, (int)(v.lo & 0xFF));
            return;
        }
        mb_putc(b, 0xF0);
        mb_putc(b, (int)((v.lo >> 24) & 0xFF));
        mb_putc(b, (int)((v.lo >> 16) & 0xFF));
        mb_putc(b, (int)((v.lo >> 8) & 0xFF));
        mb_putc(b, (int)(v.lo & 0xFF));
        return;
    }
    if (v.hi < 8u) {
        mb_putc(b, (int)(0xF0u | (v.hi & 0x0F)));
        mb_putc(b, (int)((v.lo >> 24) & 0xFF));
        mb_putc(b, (int)((v.lo >> 16) & 0xFF));
        mb_putc(b, (int)((v.lo >> 8) & 0xFF));
        mb_putc(b, (int)(v.lo & 0xFF));
    } else if (v.hi < 1024u) {
        mb_putc(b, (int)(0xF8u | ((v.hi >> 8) & 0x03u)));
        mb_putc(b, (int)(v.hi & 0xFF));
        mb_putc(b, (int)((v.lo >> 24) & 0xFF));
        mb_putc(b, (int)((v.lo >> 16) & 0xFF));
        mb_putc(b, (int)((v.lo >> 8) & 0xFF));
        mb_putc(b, (int)(v.lo & 0xFF));
    } else if (v.hi < 0x20000u) {
        mb_putc(b, (int)(0xFCu | ((v.hi >> 16) & 0x03u)));
        mb_putc(b, (int)((v.hi >> 8) & 0xFF));
        mb_putc(b, (int)(v.hi & 0xFF));
        mb_putc(b, (int)((v.lo >> 24) & 0xFF));
        mb_putc(b, (int)((v.lo >> 16) & 0xFF));
        mb_putc(b, (int)((v.lo >> 8) & 0xFF));
        mb_putc(b, (int)(v.lo & 0xFF));
    } else if (v.hi < 0x1000000u) {
        mb_putc(b, 0xFE);
        mb_putc(b, (int)((v.hi >> 16) & 0xFF));
        mb_putc(b, (int)((v.hi >> 8) & 0xFF));
        mb_putc(b, (int)(v.hi & 0xFF));
        mb_putc(b, (int)((v.lo >> 24) & 0xFF));
        mb_putc(b, (int)((v.lo >> 16) & 0xFF));
        mb_putc(b, (int)((v.lo >> 8) & 0xFF));
        mb_putc(b, (int)(v.lo & 0xFF));
    } else {
        mb_putc(b, 0xFF);
        mb_putc(b, (int)((v.hi >> 24) & 0xFF));
        mb_putc(b, (int)((v.hi >> 16) & 0xFF));
        mb_putc(b, (int)((v.hi >> 8) & 0xFF));
        mb_putc(b, (int)(v.hi & 0xFF));
        mb_putc(b, (int)((v.lo >> 24) & 0xFF));
        mb_putc(b, (int)((v.lo >> 16) & 0xFF));
        mb_putc(b, (int)((v.lo >> 8) & 0xFF));
        mb_putc(b, (int)(v.lo & 0xFF));
    }
}

/* ---------------- metadata reader ---------------- */
typedef struct {
    void *dec;
    int err;
} Sec;
static int sec_getc(Sec *s)
{
    u8 c;
    if (s->err) return 0;
    if (rc_dec_read(s->dec, &c, 1) != 1) { s->err = 1; return 0; }
    return (int)c;
}
static void sec_bytes(Sec *s, u8 *dst, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++) dst[i] = (u8)sec_getc(s);
}
static u32 sec_var32(Sec *s)
{
    int b0 = sec_getc(s);
    int b1, b2, b3;
    if (b0 < 0x80) return (u32)b0;
    if (b0 < 0xC0) { b1 = sec_getc(s); return (((u32)(b0 & 0x3F)) << 8) | (u32)(b1 & 0xFF); }
    if (b0 < 0xE0) {
        b1 = sec_getc(s); b2 = sec_getc(s);
        return (((u32)(b0 & 0x1F)) << 16) | (((u32)(b1 & 0xFF)) << 8) | (u32)(b2 & 0xFF);
    }
    if (b0 < 0xF0) {
        b1 = sec_getc(s); b2 = sec_getc(s); b3 = sec_getc(s);
        return (((u32)(b0 & 0x0F)) << 24) | (((u32)(b1 & 0xFF)) << 16) |
               (((u32)(b2 & 0xFF)) << 8) | (u32)(b3 & 0xFF);
    }
    if (b0 == 0xF0) {
        b1 = sec_getc(s); b2 = sec_getc(s); b3 = sec_getc(s);
        {
            int b4 = sec_getc(s);
            return (((u32)(b1 & 0xFF)) << 24) | (((u32)(b2 & 0xFF)) << 16) |
                   (((u32)(b3 & 0xFF)) << 8) | (u32)(b4 & 0xFF);
        }
    }
    return 0;
}
static U64 sec_var64(Sec *s)
{
    int b0 = sec_getc(s);
    int b1, b2, b3, b4, b5, b6, b7;
    U64 v;
    v.lo = v.hi = 0;
    if (b0 < 0x80) { v.lo = (u32)b0; return v; }
    if (b0 < 0xC0) {
        b1 = sec_getc(s);
        v.lo = (((u32)(b0 & 0x3F)) << 8) | (u32)(b1 & 0xFF);
        return v;
    }
    if (b0 < 0xE0) {
        b1 = sec_getc(s); b2 = sec_getc(s);
        v.lo = (((u32)(b0 & 0x1F)) << 16) | (((u32)(b1 & 0xFF)) << 8) | (u32)(b2 & 0xFF);
        return v;
    }
    if (b0 < 0xF0) {
        b1 = sec_getc(s); b2 = sec_getc(s); b3 = sec_getc(s);
        v.lo = (((u32)(b0 & 0x0F)) << 24) | (((u32)(b1 & 0xFF)) << 16) |
               (((u32)(b2 & 0xFF)) << 8) | (u32)(b3 & 0xFF);
        return v;
    }
    if (b0 < 0xF8) {
        b1 = sec_getc(s); b2 = sec_getc(s); b3 = sec_getc(s); b4 = sec_getc(s);
        v.hi = (u32)(b0 & 0x0F);
        v.lo = (((u32)(b1 & 0xFF)) << 24) | (((u32)(b2 & 0xFF)) << 16) |
               (((u32)(b3 & 0xFF)) << 8) | (u32)(b4 & 0xFF);
        return v;
    }
    if (b0 < 0xFC) {
        b1 = sec_getc(s); b2 = sec_getc(s); b3 = sec_getc(s); b4 = sec_getc(s); b5 = sec_getc(s);
        v.hi = (((u32)(b0 & 0x03)) << 8) | (u32)(b1 & 0xFF);
        v.lo = (((u32)(b2 & 0xFF)) << 24) | (((u32)(b3 & 0xFF)) << 16) |
               (((u32)(b4 & 0xFF)) << 8) | (u32)(b5 & 0xFF);
        return v;
    }
    if (b0 < 0xFE) {
        b1 = sec_getc(s); b2 = sec_getc(s); b3 = sec_getc(s);
        b4 = sec_getc(s); b5 = sec_getc(s); b6 = sec_getc(s);
        v.hi = (((u32)(b0 & 0x01)) << 16) | (((u32)(b1 & 0xFF)) << 8) | (u32)(b2 & 0xFF);
        v.lo = (((u32)(b3 & 0xFF)) << 24) | (((u32)(b4 & 0xFF)) << 16) |
               (((u32)(b5 & 0xFF)) << 8) | (u32)(b6 & 0xFF);
        return v;
    }
    b1 = sec_getc(s); b2 = sec_getc(s); b3 = sec_getc(s); b4 = sec_getc(s);
    b5 = sec_getc(s); b6 = sec_getc(s); b7 = sec_getc(s);
    if (b0 == 0xFF) {
        v.hi = (((u32)(b1 & 0xFF)) << 24) | (((u32)(b2 & 0xFF)) << 16) |
               (((u32)(b3 & 0xFF)) << 8) | (u32)(b4 & 0xFF);
        v.lo = (((u32)(b5 & 0xFF)) << 24) | (((u32)(b6 & 0xFF)) << 16) |
               (((u32)(b7 & 0xFF)) << 8) | (u32)(sec_getc(s) & 0xFF);
    }
    return v;
}

/* ---------------- legacy metadata reader ---------------- */
typedef struct {
    RolzLegDec *dec;
    int err;
} LegSec;

static int leg_getc(LegSec *s)
{
    int c;
    if (s->err) return 0;
    c = rolzleg_decode_byte(s->dec);
    if (c < 0) { s->err = 1; return 0; }
    return c;
}
static U64 leg_be64(LegSec *s, u32 n)
{
    U64 v;
    u32 i;
    v.lo = 0;
    v.hi = 0;
    for (i = 0; i < n; i++) {
        u32 c = (u32)leg_getc(s) & 0xFFu;
        v.hi = (v.hi << 8) | (v.lo >> 24);
        v.lo = (v.lo << 8) | c;
    }
    return v;
}

/* ---------------- archive structures ---------------- */
typedef struct {
    char *name;
    u32 attr;
    u8 t4[4];
    U64 size;
    u32 crc;
} RkFile;

typedef struct {
    u32 file;
    u32 block;
    U64 start;
    U64 size;
    U64 field24;
    u32 crc;
    u8 flags;
} RkFrag;

typedef struct {
    u32 field0; /* volume index */
    U64 offset; /* offset relative to that volume's start */
} RkBlock;

typedef struct {
    u8 *data;
    u32 len;
    U64 base; /* volume_start_offset from footer */
    u32 index;
} RkVolume;

typedef struct {
    RkVolume *vols;
    u32 nvols;
} RkVolSet;

/* ---------------- create ---------------- */
static int write_section(FILE *out, u8 marker, const MBuf *raw,
                         const RkBlockCipher *cipher)
{
    u32 clen = 0;
    u8 *comp = rc_meta_compress(raw->p, raw->len, &clen);
    if (!comp && clen) return 0;
    if (cipher) {
        u32 elen = 0;
        u8 *enc = rk_encrypt_zeros(cipher, comp, clen, &elen);
        free(comp);
        if (!enc) return 0;
        comp = enc;
        clen = elen;
        marker = (u8)(marker | 0x10u);
    }
    fputc(marker, out);
    fput32le(out, clen);
    if (clen && fwrite(comp, 1, clen, out) != clen) { free(comp); return 0; }
    fput32le(out, clen);
    free(comp);
    return 1;
}

#define RK_METHOD_LEGACY_ROLZ   100
#define RK_METHOD_LEGACY_BSLSB  101
#define RK_METHOD_LEGACY_BSMSB  102
#define RK_METHOD_LEGACY_PPMD   103
#define RK_METHOD_LEGACY_PPMZ   104

static int u64_be_width(U64 v)
{
    int n = 1;
    if (v.hi == 0) {
        u32 x = v.lo;
        n = 0;
        do { n++; x >>= 8; } while (x != 0);
        return n;
    }
    n = 4;
    while (v.hi != 0) { n++; v.hi >>= 8; }
    if (n > 8) n = 8;
    return n;
}

static void mb_put_be(MBuf *b, U64 v, int n)
{
    int i;
    for (i = n - 1; i >= 0; i--) {
        u32 byte;
        if (i >= 4) byte = (v.hi >> ((i - 4) * 8)) & 0xFFu;
        else byte = (v.lo >> (i * 8)) & 0xFFu;
        mb_putc(b, (int)byte);
    }
}

#define LEGACY_MAX_FRAGS 256

#define RK_PROFILE_NONE   0
#define RK_PROFILE_STORE  1
#define RK_PROFILE_FAST   2
#define RK_PROFILE_NORMAL 3
#define RK_PROFILE_HIGH   4
#define RK_PROFILE_MAX    5

typedef struct {
    int used;
    int text_outer;       /* 0 = generic outer type 1; 2/3/4 = text wrapper */
    u8 custom[256];
    u32 custom_count;
    u8 range_meta[512];   /* encoded custom charset range pairs */
    u32 range_meta_len;
    int range_open_end;   /* last range encoded as end=0 (through 0xFF) */
    u8 frags[LEGACY_MAX_FRAGS];
    u32 frag_count;
    u32 ppmd_memory_mb;   /* modern method 14 profile; 0 = default 20 MiB */
    u32 ppmd_order;       /* modern method 14 profile; 0 = default 12 */
    int ppmd_model_opts;  /* --ppmd-memory/--ppmd-order were supplied */
    int ppmd_memory_set;  /* explicit --ppmd-memory given */
    int ppmd_order_set;   /* explicit --ppmd-order given */
    int side_channel;     /* --side-channel complex formatting branch */
    int profile;          /* RK_PROFILE_* preset, 0 = none */
    int method_set;       /* explicit -m/--method given */
    u32 block_size;       /* split files into blocks of at most this many bytes */
} LegacyCreateOpts;

typedef struct {
    u32 count;
    u32 *sizes;
    u32 *crcs;
} LegacyChunkList;

static void legacy_chunk_list_free(LegacyChunkList *c)
{
    if (!c) return;
    if (c->sizes) free(c->sizes);
    if (c->crcs) free(c->crcs);
    memset(c, 0, sizeof(*c));
}

/* Output layout assembled by the archive writers: one block per compressed
 * payload (possibly several per input file when block splitting is enabled),
 * plus the flat ordered fragment table mapping file byte ranges to blocks. */
typedef struct {
    u32 file;
    U64 start;
    U64 size;
    u32 block;
    u32 crc;
} RkOutFrag;

typedef struct {
    u32 nblocks;
    u32 capblocks;
    u32 *blockvol;
    U64 *blockoff;
    u32 nfrags;
    u32 capfrags;
    RkOutFrag *frags;
} RkOutLayout;

static U64 rk_u64(u32 lo)
{
    U64 v;
    v.lo = lo;
    v.hi = 0;
    return v;
}

static void rk_layout_init(RkOutLayout *l)
{
    memset(l, 0, sizeof(*l));
}

static void rk_layout_free(RkOutLayout *l)
{
    if (!l) return;
    free(l->blockvol);
    free(l->blockoff);
    free(l->frags);
    memset(l, 0, sizeof(*l));
}

static int rk_layout_add_block(RkOutLayout *l, u32 vol, U64 off)
{
    if (l->nblocks == l->capblocks) {
        u32 nc = l->capblocks ? l->capblocks * 2u : 16u;
        if (nc <= l->capblocks) return 0;
        l->blockvol = (u32*)xrealloc(l->blockvol, sizeof(u32) * nc);
        l->blockoff = (U64*)xrealloc(l->blockoff, sizeof(U64) * nc);
        l->capblocks = nc;
    }
    l->blockvol[l->nblocks] = vol;
    l->blockoff[l->nblocks] = off;
    l->nblocks++;
    return 1;
}

static int rk_layout_add_frag(RkOutLayout *l, u32 file, U64 start, U64 size,
                              u32 block, u32 crc)
{
    RkOutFrag *f;
    if (l->nfrags == l->capfrags) {
        u32 nc = l->capfrags ? l->capfrags * 2u : 32u;
        if (nc <= l->capfrags) return 0;
        l->frags = (RkOutFrag*)xrealloc(l->frags,
                                        sizeof(RkOutFrag) * nc);
        l->capfrags = nc;
    }
    f = &l->frags[l->nfrags++];
    f->file = file;
    f->start = start;
    f->size = size;
    f->block = block;
    f->crc = crc;
    return 1;
}

static int rk_layout_add_block_frags(RkOutLayout *l, u32 file, u32 range_start,
                                     u32 range_size, u32 block,
                                     const LegacyChunkList *chunks,
                                     u32 range_crc)
{
    if (chunks && chunks->count) {
        u32 c, sum = 0;
        U64 off = rk_u64(range_start);
        for (c = 0; c < chunks->count; ++c) {
            u32 sz = chunks->sizes[c];
            if (sz > range_size - sum) return 0;
            if (!rk_layout_add_frag(l, file, off, rk_u64(sz), block,
                                    chunks->crcs[c]))
                return 0;
            off = u64_add(off, rk_u64(sz));
            sum += sz;
        }
        return sum == range_size;
    }
    return rk_layout_add_frag(l, file, rk_u64(range_start),
                              rk_u64(range_size), block, range_crc);
}

static u32 rk_next_block_size(u32 remaining, u32 block_size)
{
    if (remaining == 0u) return 0u;
    if (block_size != 0u && remaining > block_size) return block_size;
    return remaining;
}

static int build_legacy_blocks_mbuf(MBuf *b, const u32 *blockvol,
                                    const U64 *blockoff, u32 n);
static int build_legacy_frags_layout(MBuf *b, const RkOutLayout *l,
                                     u32 *out_total);
static int build_modern_blocks_layout(MBuf *b, const RkOutLayout *l);
static int build_modern_frags_layout(MBuf *b, u32 nfiles,
                                     const RkOutLayout *l, u32 *out_total);

static void legacy_opts_init(LegacyCreateOpts *o)
{
    memset(o, 0, sizeof(*o));
}

static int parse_dec_or_hex_byte(const char *s, u32 *out)
{
    u32 v = 0;
    int any = 0;
    if (!s || !*s) return 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        s += 2;
        if (!*s) return 0;
        while (*s) {
            int d;
            if (*s >= '0' && *s <= '9') d = *s - '0';
            else if (*s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
            else if (*s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
            else return 0;
            v = (v << 4) + (u32)d;
            if (v > 255u) return 0;
            any = 1;
            s++;
        }
    } else {
        while (*s) {
            if (*s < '0' || *s > '9') return 0;
            v = v * 10u + (u32)(*s - '0');
            if (v > 255u) return 0;
            any = 1;
            s++;
        }
    }
    if (!any) return 0;
    *out = v;
    return 1;
}

static int parse_hex_byte_prefix(const char **ps, u32 *out)
{
    const char *s = *ps;
    u32 v = 0;
    int any = 0;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    while (*s) {
        int d;
        if (*s >= '0' && *s <= '9') d = *s - '0';
        else if (*s >= 'a' && *s <= 'f') d = *s - 'a' + 10;
        else if (*s >= 'A' && *s <= 'F') d = *s - 'A' + 10;
        else break;
        v = (v << 4) + (u32)d;
        if (v > 255u) return 0;
        any = 1;
        s++;
    }
    if (!any) return 0;
    *out = v;
    *ps = s;
    return 1;
}

static int legacy_add_charset(LegacyCreateOpts *o, const char *s)
{
    const char *p = s;
    if (!o || !s || o->range_open_end) return 0;
    while (*p) {
        u32 a, b, c;
        while (*p == ' ' || *p == '\t') ++p;
        if (!parse_hex_byte_prefix(&p, &a)) return 0;
        if (*p != '-') return 0;
        ++p;
        if (!parse_hex_byte_prefix(&p, &b)) return 0;
        if (a == 0u || a > b) return 0;
        if (o->range_meta_len + 2u > (u32)sizeof(o->range_meta)) return 0;
        o->range_meta[o->range_meta_len++] = (u8)a;
        if (b == 255u) {
            o->range_meta[o->range_meta_len++] = 0u;
            o->range_open_end = 1;
        } else {
            o->range_meta[o->range_meta_len++] = (u8)(b + 1u);
        }
        for (c = a; c <= b && c < 256u; ++c) {
            if (o->custom_count < 256u)
                o->custom[o->custom_count++] = (u8)c;
        }
        while (*p == ' ' || *p == '\t') ++p;
        if (o->range_open_end) {
            if (*p) return 0;
            break;
        }
        if (*p == ',' || *p == ';') {
            ++p;
            continue;
        }
        if (*p) return 0;
        break;
    }
    o->used = 1;
    return 1;
}

static u8 *legacy_encode_stream(int method, const u8 *raw, u32 fsz,
                                int text_wrapper, u32 *outlen)
{
    *outlen = 0;
    if (method == RK_METHOD_LEGACY_ROLZ) {
        unsigned int sl = 0;
        u8 *stream = rolzleg_compress(raw, fsz, 0x200000u, &sl);
        *outlen = (u32)sl;
        return stream;
    }
    if (method == RK_METHOD_LEGACY_PPMD || method == RK_METHOD_LEGACY_PPMZ) {
        unsigned int sl = 0;
        unsigned int variant = (method == RK_METHOD_LEGACY_PPMD) ? 6u : 7u;
        PpmdLegDec *enc = ppmdleg_enc_open(0x02000000u, 16,
                                           (int)(variant | (text_wrapper ? 0x10u : 0u)));
        u32 clen;
        u8 *stream;
        if (!enc) return 0;
        for (clen = 0; clen < fsz; ++clen) {
            if (!ppmdleg_enc_put(enc, raw[clen])) {
                ppmdleg_close(enc);
                return 0;
            }
        }
        stream = ppmdleg_enc_finish(enc, &sl);
        ppmdleg_close(enc);
        *outlen = (u32)sl;
        return stream;
    }
    if (method == RK_METHOD_LEGACY_BSLSB ||
        method == RK_METHOD_LEGACY_BSMSB) {
        unsigned int sl = 0;
        u8 *stream = bsleg_compress(raw, fsz, 20,
                                    method == RK_METHOD_LEGACY_BSLSB, &sl);
        *outlen = (u32)sl;
        return stream;
    }
    return 0;
}

static u8 *make_legacy_text_side_payload(int method, const u8 *raw, u32 fsz,
                                         const LegacyCreateOpts *opts,
                                         LegacyChunkList *chunks,
                                         u32 *outlen)
{
    WinrkTextFormatPlan plan;
    u8 *tokens = 0;
    u8 *main_stream = 0;
    u8 *side_stream = 0;
    u8 *side_b_stream = 0;
    u8 *p = 0;
    u32 *chunk_sizes = 0;
    u32 *chunk_crcs = 0;
    u32 toklen = 0, main_clen = 0, side_clen = 0, side_b_clen = 0;
    u32 flags, prefix, inner, variant = 0;
    u32 outer = (u32)opts->text_outer;
    u32 range_len = 0;
    u32 frag_count, i, pos, total, side_bytes = 0, off = 0, ar_off = 0;
    int plan_built = 0;

    *outlen = 0;
    if (chunks) memset(chunks, 0, sizeof(*chunks));
    if (outer < 2u || outer > 4u) return 0;
    if (opts->frag_count) return 0;
    if (method == RK_METHOD_LEGACY_ROLZ) inner = 0u;
    else if (method == RK_METHOD_LEGACY_PPMD ||
             method == RK_METHOD_LEGACY_PPMZ) inner = 1u;
    else if (method == RK_METHOD_LEGACY_BSLSB) inner = 3u;
    else if (method == RK_METHOD_LEGACY_BSMSB) inner = 4u;
    else return 0;
    if (inner == 1u)
        variant = (method == RK_METHOD_LEGACY_PPMD) ? 6u : 7u;

    flags = 0x03u; /* text behavior + complex side-channel branch */
    if (opts->custom_count) flags |= 0x08u;
    if (flags & 8u) {
        range_len = opts->range_meta_len;
        if (!opts->range_open_end) ++range_len;
    }

    memset(&plan, 0, sizeof(plan));
    if (!winrk_text_format_plan_build(raw, fsz, &plan)) return 0;
    plan_built = 1;
    frag_count = (u32)plan.frag_count;

    chunk_sizes = (u32*)xmalloc(sizeof(u32) * (frag_count ? frag_count : 1));
    chunk_crcs = (u32*)xmalloc(sizeof(u32) * (frag_count ? frag_count : 1));
    off = 0;
    for (i = 0; i < frag_count; ++i) {
        RkCrc fcrc;
        u32 sz = plan.out_lens[i];
        if (sz > fsz - off) goto fail;
        chunk_sizes[i] = sz;
        crc_init(&fcrc);
        crc_update(&fcrc, raw + off, sz);
        chunk_crcs[i] = crc_final(&fcrc);
        off += sz;
    }
    if (off != fsz) goto fail;

    tokens = winrk_text_encode_tokens(plan.main_text, plan.main_text_len,
                                      outer, flags, opts->custom,
                                      opts->custom_count, &toklen);
    if (!tokens) goto fail;
    main_stream = legacy_encode_stream(method, tokens, toklen, 1, &main_clen);
    free(tokens);
    tokens = 0;
    if (!main_stream) goto fail;

    if (plan.side_a_len) {
        side_stream = legacy_encode_stream(method, plan.side_a,
                                           plan.side_a_len, 0, &side_clen);
        if (!side_stream) goto fail;
    }
    if (plan.side_b_len) {
        side_b_stream = legacy_encode_stream(method, plan.side_b,
                                             plan.side_b_len, 0,
                                             &side_b_clen);
        if (!side_b_stream) goto fail;
    }

    for (i = 0; i < frag_count; ++i) {
        if (plan.f4[i] > 0xFFFFFFFFu - side_bytes) goto fail;
        side_bytes += plan.f4[i];
    }
    if (inner == 0u) prefix = 7u;
    else if (inner == 1u) prefix = 11u;
    else prefix = 4u;

    total = prefix;
    if (5u > 0xFFFFFFFFu - total) goto fail;
    total += 5u; /* flags + fragment count */
    if (frag_count > 0xFFFFFFFFu - total) goto fail;
    total += frag_count;
    if (range_len > 0xFFFFFFFFu - total) goto fail;
    total += range_len;
    if (frag_count > (0xFFFFFFFFu - total) / 16u) goto fail;
    total += frag_count * 16u;
    if (side_bytes > 0xFFFFFFFFu - total) goto fail;
    total += side_bytes;
    if (8u > 0xFFFFFFFFu - total) goto fail;
    total += 8u;
    if (side_clen > 0xFFFFFFFFu - total) goto fail;
    total += side_clen;
    if (side_b_clen > 0xFFFFFFFFu - total) goto fail;
    total += side_b_clen;
    if (main_clen > 0xFFFFFFFFu - total) goto fail;
    total += main_clen;

    p = (u8*)xmalloc((size_t)total);
    if (!p) goto fail;
    p[0] = (u8)outer;
    p[1] = 0;
    p[2] = (u8)inner;
    if (inner == 0u) {
        p[3] = 0; p[4] = 0; p[5] = 0x20; p[6] = 0;
    } else if (inner == 1u) {
        p[3] = 0; p[4] = 0; p[5] = 0; p[6] = 2;
        p[7] = (u8)variant; p[8] = 0; p[9] = 16; p[10] = 0;
    } else {
        p[3] = 20;
    }
    pos = prefix;
    p[pos++] = (u8)flags;
    p[pos++] = (u8)(frag_count & 0xFFu);
    p[pos++] = (u8)((frag_count >> 8) & 0xFFu);
    p[pos++] = (u8)((frag_count >> 16) & 0xFFu);
    p[pos++] = (u8)((frag_count >> 24) & 0xFFu);
    for (i = 0; i < frag_count; ++i) p[pos++] = plan.descs[i];
    if (flags & 8u) {
        if (opts->range_meta_len) {
            memcpy(p + pos, opts->range_meta, (size_t)opts->range_meta_len);
            pos += opts->range_meta_len;
        }
        if (!opts->range_open_end) p[pos++] = 0;
    }
    for (i = 0; i < frag_count; ++i) {
        u32 v[4];
        u32 k;
        v[0] = plan.f4[i];
        v[1] = plan.f8[i];
        v[2] = plan.fc[i];
        v[3] = plan.f10[i];
        for (k = 0; k < 4u; ++k) {
            p[pos++] = (u8)(v[k] & 0xFFu);
            p[pos++] = (u8)((v[k] >> 8) & 0xFFu);
            p[pos++] = (u8)((v[k] >> 16) & 0xFFu);
            p[pos++] = (u8)((v[k] >> 24) & 0xFFu);
        }
        if (plan.f4[i]) {
            if (plan.f4[i] > plan.side_ar_len - ar_off) goto fail;
            memcpy(p + pos, plan.side_ar + ar_off, (size_t)plan.f4[i]);
            pos += plan.f4[i];
            ar_off += plan.f4[i];
        }
    }
    p[pos++] = (u8)(plan.side_a_len & 0xFFu);
    p[pos++] = (u8)((plan.side_a_len >> 8) & 0xFFu);
    p[pos++] = (u8)((plan.side_a_len >> 16) & 0xFFu);
    p[pos++] = (u8)((plan.side_a_len >> 24) & 0xFFu);
    p[pos++] = (u8)(plan.side_b_len & 0xFFu);
    p[pos++] = (u8)((plan.side_b_len >> 8) & 0xFFu);
    p[pos++] = (u8)((plan.side_b_len >> 16) & 0xFFu);
    p[pos++] = (u8)((plan.side_b_len >> 24) & 0xFFu);
    if (side_clen) {
        memcpy(p + pos, side_stream, (size_t)side_clen);
        pos += side_clen;
    }
    if (side_b_clen) {
        memcpy(p + pos, side_b_stream, (size_t)side_b_clen);
        pos += side_b_clen;
    }
    if (main_clen) {
        memcpy(p + pos, main_stream, (size_t)main_clen);
        pos += main_clen;
    }
    *outlen = pos;
    if (chunks) {
        chunks->count = frag_count;
        chunks->sizes = chunk_sizes;
        chunks->crcs = chunk_crcs;
        chunk_sizes = 0;
        chunk_crcs = 0;
    }
    if (chunk_sizes) free(chunk_sizes);
    if (chunk_crcs) free(chunk_crcs);
    free(side_stream);
    free(side_b_stream);
    free(main_stream);
    winrk_text_format_plan_free(&plan);
    return p;

fail:
    if (plan_built) winrk_text_format_plan_free(&plan);
    if (tokens) free(tokens);
    if (main_stream) free(main_stream);
    if (side_stream) free(side_stream);
    if (side_b_stream) free(side_b_stream);
    if (chunk_sizes) free(chunk_sizes);
    if (chunk_crcs) free(chunk_crcs);
    if (p) free(p);
    return 0;
}

static u8 *make_legacy_text_payload(int method, const u8 *raw, u32 fsz,
                                    const LegacyCreateOpts *opts,
                                    LegacyChunkList *chunks, u32 *outlen)
{
    u8 *tokens = 0;
    u8 *stream = 0;
    u8 *p = 0;
    u32 toklen = 0, clen = 0, total, pos, flags, frag_count, i;
    u32 range_len = 0;
    u32 outer = (u32)opts->text_outer;
    u32 prefix;
    u8 inner;
    unsigned int variant = 0;

    *outlen = 0;
    if (chunks) memset(chunks, 0, sizeof(*chunks));
    if (opts->side_channel)
        return make_legacy_text_side_payload(method, raw, fsz, opts, chunks,
                                             outlen);
    if (outer < 2u || outer > 4u) return 0;
    if (method == RK_METHOD_LEGACY_ROLZ) inner = 0u;
    else if (method == RK_METHOD_LEGACY_PPMD ||
             method == RK_METHOD_LEGACY_PPMZ) inner = 1u;
    else if (method == RK_METHOD_LEGACY_BSLSB) inner = 3u;
    else if (method == RK_METHOD_LEGACY_BSMSB) inner = 4u;
    else return 0;
    if (inner == 1u)
        variant = (method == RK_METHOD_LEGACY_PPMD) ? 6u : 7u;

    flags = 0x02u; /* text behavior */
    if (opts->custom_count) flags |= 0x08u;
    if (flags & 8u) {
        range_len = opts->range_meta_len;
        if (!opts->range_open_end) ++range_len;
    }

    tokens = winrk_text_encode_tokens(raw, fsz, outer, flags,
                                      opts->custom, opts->custom_count,
                                      &toklen);
    if (!tokens) return 0;
    stream = legacy_encode_stream(method, tokens, toklen, 1, &clen);
    free(tokens);
    if (!stream) return 0;

    frag_count = opts->frag_count ? opts->frag_count : 1u;
    if (inner == 0u) prefix = 7u;
    else if (inner == 1u) prefix = 11u;
    else prefix = 4u;
    total = prefix + 1u + 4u + frag_count + range_len + clen;
    p = (u8*)xmalloc((size_t)total);
    if (!p) { free(stream); return 0; }

    p[0] = (u8)outer;
    p[1] = 0;
    p[2] = inner;
    if (inner == 0u) {
        p[3] = 0; p[4] = 0; p[5] = 0x20; p[6] = 0;
    } else if (inner == 1u) {
        p[3] = 0; p[4] = 0; p[5] = 0; p[6] = 2;
        p[7] = (u8)variant; p[8] = 0; p[9] = 16; p[10] = 0;
    } else {
        p[3] = 20;
    }
    pos = prefix;
    p[pos++] = (u8)flags;
    p[pos++] = (u8)(frag_count & 0xFFu);
    p[pos++] = (u8)((frag_count >> 8) & 0xFFu);
    p[pos++] = (u8)((frag_count >> 16) & 0xFFu);
    p[pos++] = (u8)((frag_count >> 24) & 0xFFu);
    if (opts->frag_count) {
        for (i = 0; i < frag_count; ++i) p[pos++] = opts->frags[i];
    } else {
        p[pos++] = 0x00u;
    }
    if (flags & 8u) {
        if (opts->range_meta_len) {
            memcpy(p + pos, opts->range_meta, (size_t)opts->range_meta_len);
            pos += opts->range_meta_len;
        }
        if (!opts->range_open_end) p[pos++] = 0;
    }
    memcpy(p + pos, stream, (size_t)clen);
    pos += clen;
    free(stream);
    *outlen = pos;
    return p;
}

static u8 *make_legacy_block_payload(int method, const u8 *raw, u32 fsz,
                                     const LegacyCreateOpts *opts,
                                     LegacyChunkList *chunks, u32 *outlen)
{
    u8 *p;
    u8 *stream;
    u32 clen = 0;
    *outlen = 0;
    if (chunks) memset(chunks, 0, sizeof(*chunks));
    if (opts && opts->text_outer)
        return make_legacy_text_payload(method, raw, fsz, opts, chunks, outlen);
    if (method == 0 || fsz == 0u) {
        p = (u8*)xmalloc((size_t)fsz + 2u);
        p[0] = 0;
        p[1] = 0;
        if (fsz) memcpy(p + 2, raw, fsz);
        *outlen = fsz + 2u;
        return p;
    }
    stream = legacy_encode_stream(method, raw, fsz, 0, &clen);
    if (!stream) return 0;
    if (method == RK_METHOD_LEGACY_ROLZ) {
        p = (u8*)xmalloc((size_t)clen + 7u);
        p[0] = 1;
        p[1] = 0;
        p[2] = 0;
        p[3] = 0;
        p[4] = 0;
        p[5] = 0x20;
        p[6] = 0;
        memcpy(p + 7, stream, clen);
        *outlen = clen + 7u;
        free(stream);
        return p;
    }
    if (method == RK_METHOD_LEGACY_PPMD ||
        method == RK_METHOD_LEGACY_PPMZ) {
        unsigned int variant = (method == RK_METHOD_LEGACY_PPMD) ? 6u : 7u;
        p = (u8*)xmalloc((size_t)clen + 11u);
        p[0] = 1;
        p[1] = 0;
        p[2] = 1;
        p[3] = 0;
        p[4] = 0;
        p[5] = 0;
        p[6] = 2;
        p[7] = (u8)variant;
        p[8] = 0;
        p[9] = 16;
        p[10] = 0;
        memcpy(p + 11, stream, clen);
        *outlen = clen + 11u;
        free(stream);
        return p;
    }
    if (method == RK_METHOD_LEGACY_BSLSB ||
        method == RK_METHOD_LEGACY_BSMSB) {
        p = (u8*)xmalloc((size_t)clen + 4u);
        p[0] = 1;
        p[1] = 0;
        p[2] = (method == RK_METHOD_LEGACY_BSLSB) ? 3u : 4u;
        p[3] = 20;
        memcpy(p + 4, stream, clen);
        *outlen = clen + 4u;
        free(stream);
        return p;
    }
    free(stream);
    return 0;
}

static int write_section_legacy(FILE *out, u8 plain_marker, const MBuf *raw,
                                const RkBlockCipher *cipher)
{
    unsigned int clen = 0;
    u8 *comp;
    u8 marker = plain_marker;
    comp = rolzleg_compress(raw->p, raw->len, 0x200000u, &clen);
    if (!comp) return 0;
    if (cipher) {
        u32 elen = 0;
        u8 *enc = rk_encrypt_zeros(cipher, comp, clen, &elen);
        free(comp);
        if (!enc) return 0;
        comp = enc;
        clen = elen;
        marker = (u8)(marker | 0x10u);
    }
    fputc(marker, out);
    fput32le(out, clen);
    if (clen && fwrite(comp, 1, clen, out) != clen) {
        free(comp);
        return 0;
    }
    fput32le(out, clen);
    free(comp);
    return 1;
}

static int cmd_create_legacy(const char *arcname, const char *sfx_template,
                             int method, int enc_method,
                             const char *password, int password_utf8,
                             int nfiles, char **names,
                             const LegacyCreateOpts *opts)
{
    FILE *out;
    RkFile *files;
    RkOutLayout layout;
    u32 i;
    int argi;
    U64 total_size;
    U64 cd_size_pos, hash_pos, base_offset;
    MBuf bblk, bfrag, bfile;
    U64 off_blocks, off_frags, off_files;
    SYSTEMTIME now;
    u16 nowdate, nowtime;
    int ok = 0;
    RkBlockCipher cipher;
    int do_enc = 0;
    int keylen = 0;
    u8 key[32];
    u8 verifier[20];
    u32 body_len = 68;
    u32 cd_flags = 0;
    u32 total_frags = 0;
    u32 block_size = opts ? opts->block_size : 0u;

    memset(&cipher, 0, sizeof(cipher));
    if (method != 0 && method != RK_METHOD_LEGACY_ROLZ &&
        method != RK_METHOD_LEGACY_BSLSB &&
        method != RK_METHOD_LEGACY_BSMSB &&
        method != RK_METHOD_LEGACY_PPMD &&
        method != RK_METHOD_LEGACY_PPMZ) {
        fprintf(stderr, "rkarc: unsupported legacy compression method\n");
        return 1;
    }
    if (method == RK_METHOD_LEGACY_ROLZ) cd_flags |= 4u;
    else if (method == RK_METHOD_LEGACY_BSLSB ||
             method == RK_METHOD_LEGACY_BSMSB) cd_flags |= 0x40u;
    else if (method == RK_METHOD_LEGACY_PPMD ||
             method == RK_METHOD_LEGACY_PPMZ) cd_flags |= 8u;
    if (enc_method) {
        if (!password) {
            fprintf(stderr, "rkarc: --encrypt requires --password\n");
            return 1;
        }
        keylen = rk_cipher_keylen(enc_method);
        if (keylen <= 0) {
            fprintf(stderr, "rkarc: unsupported encryption method\n");
            return 1;
        }
        if (password_utf8)
            rk_kdf_legacy_utf8(enc_method, password, key);
        else
            rk_kdf_legacy(enc_method, password, key);
        rk_verifier(key, (u32)keylen, verifier);
        if (!rk_block_setkey(&cipher, enc_method, key, (u32)keylen)) {
            fprintf(stderr, "rkarc: cannot initialize cipher\n");
            return 1;
        }
        do_enc = 1;
        body_len = 89u;
        cd_flags |= 1u;
    }

    files = (RkFile*)xmalloc(sizeof(RkFile) * (nfiles ? nfiles : 1));
    memset(files, 0, sizeof(RkFile) * (nfiles ? nfiles : 1));
    rk_layout_init(&layout);
    mb_init(&bblk);
    mb_init(&bfrag);
    mb_init(&bfile);

    for (argi = 0; argi < nfiles; argi++) {
        const char *path = names[argi];
        RkFindData fd;
        HANDLE hf;
        u32 szlo, szhi;

        hf = rk_find_first(path, &fd);
        if (hf == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "rkarc: cannot find '%s'\n", path);
            goto done;
        }
        FindClose(hf);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            fprintf(stderr, "rkarc: '%s' is a directory\n", path);
            goto done;
        }
        files[argi].size.lo = fd.nFileSizeLow;
        files[argi].size.hi = fd.nFileSizeHigh;
        files[argi].attr = fd.dwFileAttributes ? (fd.dwFileAttributes & 0xFFFFu) | 0x20u : 0x20u;
        {
            SYSTEMTIME st;
            u16 dw, tw;
            FileTimeToSystemTime(&fd.ftLastWriteTime, &st);
            dw = rk_date_word(&st);
            tw = rk_time_word(&st);
            files[argi].t4[0] = (u8)(dw >> 8);
            files[argi].t4[1] = (u8)(dw & 0xFF);
            files[argi].t4[2] = (u8)(tw >> 8);
            files[argi].t4[3] = (u8)(tw & 0xFF);
        }
        {
            const char *s = path;
            char *d;
            size_t k;
            int absolute = 0;
            if (s[0] && s[1] == ':') { s += 2; absolute = 1; }
            if (*s == '\\' || *s == '/') absolute = 1;
            if (absolute) {
                const char *base = s;
                while (*s) {
                    if (*s == '\\' || *s == '/') base = s + 1;
                    s++;
                }
                s = base;
            } else {
                while (*s == '\\' || *s == '/') s++;
                if (s[0] == '.' && (s[1] == '\\' || s[1] == '/')) s += 2;
                while (s[0] == '.' && s[1] == '\\') s += 2;
            }
            d = xstrdup(s);
            for (k = 0; d[k]; k++) if (d[k] == '/') d[k] = '\\';
            files[argi].name = d;
        }
        szlo = files[argi].size.lo;
        szhi = files[argi].size.hi;
        if (szhi != 0 || szlo > 0xFFFFFFFCu) {
            fprintf(stderr, "rkarc: file too large: '%s'\n", path);
            goto done;
        }
    }

    out = rk_fopen(arcname, "w+b");
    if (!out) {
        fprintf(stderr, "rkarc: cannot create '%s'\n", arcname);
        goto done;
    }

    base_offset.lo = 0;
    base_offset.hi = 0;
    if (sfx_template) {
        FILE *tf = rk_fopen(sfx_template, "rb");
        u8 cbuf[16384];
        size_t got;
        long pos;
        if (!tf) { fclose(out); fprintf(stderr, "rkarc: cannot open SFX template '%s'\n", sfx_template); goto done; }
        while ((got = fread(cbuf, 1, sizeof(cbuf), tf)) > 0) {
            if (fwrite(cbuf, 1, got, out) != got) { fclose(tf); fclose(out); fprintf(stderr, "rkarc: write error\n"); goto done; }
        }
        if (ferror(tf)) { fclose(tf); fclose(out); fprintf(stderr, "rkarc: read error\n"); goto done; }
        fclose(tf);
        if (!g_sfx_template_has_config) {
            fputc(4, out);
            fputc(0, out);
            fputc('.', out);
            fputc(0, out);
            fputc(0, out);
        }
        pos = ftell(out);
        if (pos < 0) { fclose(out); goto done; }
        base_offset.lo = (u32)pos;
    }

    /* volume header */
    fputc(0xAA, out);
    fput32le(out, 4);
    fput32le(out, 0xDABBAD00u);
    fput32le(out, 4);

    /* data blocks, optionally split into bounded-size blocks per file */
    for (i = 0; i < (u32)nfiles; i++) {
        FILE *in;
        u32 fsz = files[i].size.lo;
        u32 offset = 0;

        in = rk_fopen(names[i], "rb");
        if (!in) {
            fclose(out);
            fprintf(stderr, "rkarc: cannot open '%s'\n", names[i]);
            goto done;
        }
        do {
            u32 rsz;
            u8 *raw;
            u8 *payload;
            u32 plen;
            u32 range_crc;
            RkCrc crc;
            LegacyChunkList chunks;
            long pos;
            u32 block_idx;
            U64 boff;

            if (fsz == 0u)
                rsz = 0u;
            else
                rsz = rk_next_block_size(fsz - offset, block_size);
            raw = (u8*)xmalloc(rsz ? rsz : 1);
            if (rsz && fread(raw, 1, rsz, in) != rsz) {
                free(raw);
                fclose(in);
                fclose(out);
                fprintf(stderr, "rkarc: read error '%s'\n", names[i]);
                goto done;
            }
            crc_init(&crc);
            crc_update(&crc, raw, rsz);
            range_crc = crc_final(&crc);
            memset(&chunks, 0, sizeof(chunks));
            payload = make_legacy_block_payload(method, raw, rsz, opts,
                                                &chunks, &plen);
            free(raw);
            if (!payload) {
                legacy_chunk_list_free(&chunks);
                fclose(in);
                fclose(out);
                fprintf(stderr, "rkarc: legacy compression failed for '%s'\n",
                        names[i]);
                goto done;
            }
            if (do_enc) {
                u32 elen = 0;
                u8 *enc = rk_encrypt_zeros(&cipher, payload, plen, &elen);
                free(payload);
                if (!enc) {
                    legacy_chunk_list_free(&chunks);
                    fclose(in);
                    fclose(out);
                    fprintf(stderr, "rkarc: encryption failed\n");
                    goto done;
                }
                payload = enc;
                plen = elen;
            }
            pos = ftell(out);
            if (pos < 0 || (u32)(pos - (long)base_offset.lo) > 0xFFFFFFFFu) {
                free(payload);
                legacy_chunk_list_free(&chunks);
                fclose(in);
                fclose(out);
                fprintf(stderr, "rkarc: write error\n");
                goto done;
            }
            boff = rk_u64((u32)(pos - (long)base_offset.lo));
            block_idx = layout.nblocks;
            if (!rk_layout_add_block(&layout, 0u, boff) ||
                !rk_layout_add_block_frags(&layout, i, offset, rsz,
                                           block_idx, &chunks, range_crc)) {
                free(payload);
                legacy_chunk_list_free(&chunks);
                fclose(in);
                fclose(out);
                fprintf(stderr, "rkarc: metadata too large\n");
                goto done;
            }
            legacy_chunk_list_free(&chunks);
            fputc(do_enc ? 0xB0 : 0xA0, out);
            fput32le(out, plen);
            if (plen && fwrite(payload, 1, plen, out) != plen) {
                free(payload);
                fclose(in);
                fclose(out);
                fprintf(stderr, "rkarc: write error\n");
                goto done;
            }
            fput32le(out, plen);
            free(payload);
            if (ferror(out)) {
                fclose(in);
                fclose(out);
                fprintf(stderr, "rkarc: write error\n");
                goto done;
            }
            offset += rsz;
        } while (fsz != 0u && offset < fsz);
        fclose(in);
    }

    /* legacy metadata: compact big-endian field encodings */
    if (!build_legacy_blocks_mbuf(&bblk, layout.blockvol, layout.blockoff,
                                  layout.nblocks) ||
        !build_legacy_frags_layout(&bfrag, &layout, &total_frags)) {
        fclose(out);
        goto done;
    }
    for (i = 0; i < (u32)nfiles; i++) {
        int nsz = u64_be_width(files[i].size);
        size_t k;
        if (nsz > 8) { fclose(out); goto done; }
        for (k = 0; files[i].name[k]; k++) mb_putc(&bfile, files[i].name[k] & 0xFF);
        mb_putc(&bfile, 0);
        mb_putc(&bfile, (int)((nsz - 1) & 7));
        mb_put_be(&bfile, files[i].size, nsz);
        mb_putmem(&bfile, files[i].t4, 4);
        mb_putmem(&bfile, files[i].t4, 4);
        mb_putmem(&bfile, "\0\0\0\0", 4);
        mb_putc(&bfile, (int)(files[i].attr & 0xFFu));
    }

    off_blocks.lo = off_blocks.hi = 0;
    off_frags.lo = off_frags.hi = 0;
    off_files.lo = off_files.hi = 0;
    if (nfiles > 0) {
        off_blocks.lo = (u32)(ftell(out) - (long)base_offset.lo);
        off_blocks.hi = 0;
        if (!write_section_legacy(out, 0xA2, &bblk, do_enc ? &cipher : 0)) { fclose(out); goto done; }
        off_frags.lo = (u32)(ftell(out) - (long)base_offset.lo);
        off_frags.hi = 0;
        if (!write_section_legacy(out, 0xA4, &bfrag, do_enc ? &cipher : 0)) { fclose(out); goto done; }
        off_files.lo = (u32)(ftell(out) - (long)base_offset.lo);
        off_files.hi = 0;
        if (!write_section_legacy(out, 0xA6, &bfile, do_enc ? &cipher : 0)) { fclose(out); goto done; }
    }

    /* archive CD header (legacy 1.14 style) */
    GetSystemTime(&now);
    nowdate = rk_date_word(&now);
    nowtime = rk_time_word(&now);
    fputc(0xCD, out);
    fput32le(out, body_len);
    fput16le(out, nowdate);
    fput16le(out, nowtime);
    fput16le(out, 0x0101);
    fput16le(out, 0x0100);
    fput32le(out, (u32)nfiles);
    fput32le(out, 0);
    fput64le(out, off_files);
    fput32le(out, total_frags ? total_frags : (u32)nfiles);
    fput32le(out, 0);
    fput64le(out, off_frags);
    fput32le(out, layout.nblocks);
    fput32le(out, 0);
    fput64le(out, off_blocks);
    fput32le(out, cd_flags);
    if (do_enc) {
        fputc(enc_method, out);
        if (fwrite(verifier, 1, 20, out) != 20) { fclose(out); goto done; }
    }
    cd_size_pos.lo = (u32)ftell(out);
    cd_size_pos.hi = 0;
    { U64 z; z.lo = 0; z.hi = 0; fput64le(out, z); }
    fput32le(out, body_len);

    /* volume footer */
    fputc(0xAC, out);
    fput32le(out, 32);
    fput64le(out, base_offset);
    fput32le(out, 0);
    hash_pos.lo = (u32)ftell(out);
    hash_pos.hi = 0;
    for (i = 0; i < 20; i++) fputc(0, out);
    fput32le(out, 32);
    fputc(2, out);
    fputc(0, out);
    fputc(0, out);
    fputc('R', out);
    fputc('K', out);
    {
        long total_len = ftell(out);
        Sha1 sha;
        u8 rd[32768];
        size_t n;
        if (total_len < 0) { fclose(out); goto done; }
        total_size.lo = (u32)total_len;
        total_size.hi = 0;
        if (fseek(out, (long)base_offset.lo, SEEK_SET) != 0) { fclose(out); goto done; }
        sha1_init(&sha);
        while ((n = fread(rd, 1, sizeof(rd), out)) > 0)
            sha1_update(&sha, rd, (u32)n);
        sha1_final(&sha);
        if (fseek(out, (long)hash_pos.lo, SEEK_SET) != 0) { fclose(out); goto done; }
        for (i = 0; i < 5; i++) fput32le(out, sha.st[i]);
        if (fseek(out, (long)cd_size_pos.lo, SEEK_SET) != 0) { fclose(out); goto done; }
        fput64le(out, total_size);
        if (fclose(out) != 0) goto done;
    }
    ok = 1;

done:
    mb_free(&bblk);
    mb_free(&bfrag);
    mb_free(&bfile);
    if (files) {
        for (argi = 0; argi < nfiles; argi++) free(files[argi].name);
        free(files);
    }
    rk_layout_free(&layout);
    if (ok && !g_rk_quiet)
        printf("Created legacy archive '%s' with %d file(s).\n", arcname, nfiles);
    return ok ? 0 : 1;
}

static int parse_method(const char *s)
{
    if (!strcmp(s, "store") || !strcmp(s, "stored") || !strcmp(s, "0")) return 0;
    if (!strcmp(s, "rolz") || !strcmp(s, "legacy-rolz") ||
        !strcmp(s, "legacy_rolz")) return RK_METHOD_LEGACY_ROLZ;
    if (!strcmp(s, "bitstream-lsb") || !strcmp(s, "bitstream_lsb") ||
        !strcmp(s, "bslsb") || !strcmp(s, "3")) return RK_METHOD_LEGACY_BSLSB;
    if (!strcmp(s, "bitstream-msb") || !strcmp(s, "bitstream_msb") ||
        !strcmp(s, "bsmsb") || !strcmp(s, "4")) return RK_METHOD_LEGACY_BSMSB;
    if (!strcmp(s, "ppmz") || !strcmp(s, "legacy-ppmz") ||
        !strcmp(s, "legacy_ppmz")) return RK_METHOD_LEGACY_PPMZ;
    if (!strcmp(s, "legacy-ppmd") || !strcmp(s, "legacy_ppmd") ||
        !strcmp(s, "1")) return RK_METHOD_LEGACY_PPMD;
    if (!strcmp(s, "pwcm") || !strcmp(s, "5")) return 5;
    if (!strcmp(s, "fpw1") || !strcmp(s, "6")) return 6;
    if (!strcmp(s, "fpw2") || !strcmp(s, "7")) return 7;
    if (!strcmp(s, "fpw3") || !strcmp(s, "8")) return 8;
    if (!strcmp(s, "fpw4") || !strcmp(s, "9")) return 9;
    if (!strcmp(s, "fast") || !strcmp(s, "rolz2") || !strcmp(s, "11")) return 11;
    if (!strcmp(s, "lz77") || !strcmp(s, "12")) return 12;
    if (!strcmp(s, "ppmd") || !strcmp(s, "ppmdj") || !strcmp(s, "14")) return 14;
    if (!strcmp(s, "rolz3") || !strcmp(s, "fast15") || !strcmp(s, "15")) return 15;
    return -1;
}

static int parse_volume_size(const char *s, u32 *out)
{
    u32 v = 0;
    u32 mult = 1;
    size_t i = 0;
    int any = 0;
    if (!s || !*s) return 0;
    while (s[i] >= '0' && s[i] <= '9') {
        u32 d = (u32)(s[i] - '0');
        if (v > (0xFFFFFFFFu - d) / 10u) return 0;
        v = v * 10u + d;
        any = 1;
        i++;
    }
    if (!any) return 0;
    if (s[i] == 'k' || s[i] == 'K') { mult = 1024u; i++; }
    else if (s[i] == 'm' || s[i] == 'M') { mult = 1024u * 1024u; i++; }
    if (s[i] != 0) return 0;
    if (mult != 1u && v > 0xFFFFFFFFu / mult) return 0;
    *out = v * mult;
    return 1;
}

static int rk_name_eq_ci(const char *a, const char *b)
{
    if (!a || !b) return 0;
    while (*a && *b) {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
        ++a;
        ++b;
    }
    return *a == *b;
}

static int rk_profile_from_name(const char *s)
{
    if (!s || !*s) return RK_PROFILE_NONE;
    if (rk_name_eq_ci(s, "store") || rk_name_eq_ci(s, "stored") ||
        rk_name_eq_ci(s, "none") || rk_name_eq_ci(s, "0"))
        return RK_PROFILE_STORE;
    if (rk_name_eq_ci(s, "fast") || rk_name_eq_ci(s, "fastest") ||
        rk_name_eq_ci(s, "mobile") || rk_name_eq_ci(s, "rolz2"))
        return RK_PROFILE_FAST;
    if (rk_name_eq_ci(s, "normal") || rk_name_eq_ci(s, "rolz") ||
        rk_name_eq_ci(s, "rolz3"))
        return RK_PROFILE_NORMAL;
    if (rk_name_eq_ci(s, "high"))
        return RK_PROFILE_HIGH;
    if (rk_name_eq_ci(s, "max") || rk_name_eq_ci(s, "maximum") ||
        rk_name_eq_ci(s, "best") || rk_name_eq_ci(s, "ultra"))
        return RK_PROFILE_MAX;
    return RK_PROFILE_NONE;
}

static void rk_apply_profile(int legacy, int *method, LegacyCreateOpts *o)
{
    int p;
    if (!o || o->profile == RK_PROFILE_NONE) return;
    p = o->profile;
    if (!o->method_set) {
        if (p == RK_PROFILE_STORE) *method = 0;
        else if (p == RK_PROFILE_FAST)
            *method = legacy ? RK_METHOD_LEGACY_ROLZ : 11;
        else if (p == RK_PROFILE_NORMAL)
            *method = legacy ? RK_METHOD_LEGACY_ROLZ : 15;
        else if (p == RK_PROFILE_HIGH)
            *method = legacy ? RK_METHOD_LEGACY_PPMD : 14;
        else if (p == RK_PROFILE_MAX)
            *method = legacy ? RK_METHOD_LEGACY_PPMZ : 14;
    }
    if (!legacy && *method == 14 &&
        (p == RK_PROFILE_HIGH || p == RK_PROFILE_MAX)) {
        if (!o->ppmd_memory_set) {
            o->ppmd_memory_mb = (p == RK_PROFILE_MAX) ? 128u : 32u;
            o->ppmd_model_opts = 1;
        }
        if (!o->ppmd_order_set) {
            o->ppmd_order = (p == RK_PROFILE_MAX) ? 16u : 12u;
            o->ppmd_model_opts = 1;
        }
    }
}

static u8 *modern_ppmd_text_payload(const u8 *raw, u32 fsz,
                                    const LegacyCreateOpts *opts,
                                    LegacyChunkList *chunks, u32 *outlen)
{
    u32 memory_mb = 20u;
    u32 order = 12u;
    u32 outer = 2u;
    const u8 *custom = 0;
    u32 custom_count = 0;
    const u8 *meta = 0;
    u32 meta_len = 0;
    int open_end = 1;
    u8 *payload;
    u32 *sizes = 0;
    u32 chunk_count = 0;

    if (chunks) memset(chunks, 0, sizeof(*chunks));
    if (opts) {
        if (opts->ppmd_memory_mb) memory_mb = opts->ppmd_memory_mb;
        if (opts->ppmd_order) order = opts->ppmd_order;
        if (opts->text_outer) outer = (u32)opts->text_outer;
        if (opts->custom_count) {
            custom = opts->custom;
            custom_count = opts->custom_count;
            meta = opts->range_meta;
            meta_len = opts->range_meta_len;
            open_end = opts->range_open_end;
        }
    }
    if (opts && opts->side_channel) {
        payload = ppmd_text_compress_side_ex(raw, fsz, memory_mb, order, outer,
                                             custom, custom_count, meta,
                                             meta_len, open_end, &sizes,
                                             &chunk_count, outlen);
        if (!payload) {
            if (sizes) free(sizes);
            return 0;
        }
        if (chunks && chunk_count) {
            u32 *crcs = (u32*)xmalloc(sizeof(u32) * chunk_count);
            u32 i, off = 0;
            for (i = 0; i < chunk_count; ++i) {
                RkCrc crc;
                u32 sz = sizes[i];
                if (sz > fsz - off) {
                    free(crcs);
                    free(sizes);
                    free(payload);
                    *outlen = 0;
                    return 0;
                }
                crc_init(&crc);
                crc_update(&crc, raw + off, sz);
                crcs[i] = crc_final(&crc);
                off += sz;
            }
            if (off != fsz) {
                free(crcs);
                free(sizes);
                free(payload);
                *outlen = 0;
                return 0;
            }
            chunks->count = chunk_count;
            chunks->sizes = sizes;
            chunks->crcs = crcs;
            sizes = 0;
        } else if (sizes) {
            free(sizes);
        }
        return payload;
    }
    if (!(opts && opts->side_channel) &&
        (!opts || (opts->profile == RK_PROFILE_NONE && !opts->ppmd_order_set))) {
        static const u32 orders[4] = { 5u, 8u, 12u, 16u };
        u8 *best = 0;
        u32 best_len = 0;
        u32 oi;
        for (oi = 0; oi < 4u; ++oi) {
            u32 cand_len = 0;
            u8 *cand = ppmd_text_compress_ex(raw, fsz, memory_mb, orders[oi],
                                             outer, custom, custom_count,
                                             meta, meta_len, open_end,
                                             &cand_len);
            if (!cand) continue;
            if (!best || cand_len < best_len) {
                free(best);
                best = cand;
                best_len = cand_len;
            } else {
                free(cand);
            }
        }
        if (best) {
            *outlen = best_len;
            return best;
        }
    }
    return ppmd_text_compress_ex(raw, fsz, memory_mb, order, outer,
                                 custom, custom_count, meta, meta_len,
                                 open_end, outlen);
}

static u8 *make_block_payload(int method, const u8 *raw, u32 fsz,
                              const LegacyCreateOpts *opts,
                              LegacyChunkList *chunks, u32 *outlen)
{
    u8 *p;
    *outlen = 0;
    if (chunks) memset(chunks, 0, sizeof(*chunks));
    if (method == 0) {
        p = (u8*)xmalloc((size_t)fsz + 2u);
        p[0] = 0; p[1] = 0;
        if (fsz) memcpy(p + 2, raw, fsz);
        *outlen = fsz + 2u;
        return p;
    }
    if (method == 5) return pwcm_compress(raw, fsz, outlen);
    if (method >= 6 && method <= 9) return fpw_compress(method, raw, fsz, outlen);
    if (method == 11 || method == 12 || method == 15) return fast_compress(method, raw, fsz, outlen);
    if (method == 14) return modern_ppmd_text_payload(raw, fsz, opts, chunks,
                                                      outlen);
    return 0;
}

static u8 *make_section_payload(const MBuf *raw, int do_enc,
                                const RkBlockCipher *cipher, u32 *outlen)
{
    u32 clen = 0;
    u8 *comp = rc_meta_compress(raw->p, raw->len, &clen);
    if (!comp && clen) return 0;
    if (do_enc) {
        u32 elen = 0;
        u8 *enc = rk_encrypt_zeros(cipher, comp, clen, &elen);
        free(comp);
        if (!enc) return 0;
        comp = enc;
        clen = elen;
    }
    *outlen = clen;
    return comp;
}

static u8 *make_section_payload_legacy(const MBuf *raw, int do_enc,
                                       const RkBlockCipher *cipher, u32 *outlen)
{
    u32 clen = 0;
    unsigned int cl = 0;
    u8 *comp = rolzleg_compress(raw->p, raw->len, 0x200000u, &cl);
    clen = (u32)cl;
    if (!comp) return 0;
    if (do_enc) {
        u32 elen = 0;
        u8 *enc = rk_encrypt_zeros(cipher, comp, clen, &elen);
        free(comp);
        if (!enc) return 0;
        comp = enc;
        clen = elen;
    }
    *outlen = clen;
    return comp;
}

typedef struct {
    FILE *f;
    const char *arcname;
    const char *sfx_template;
    int is_sfx;
    U64 base;
    u32 volume_size;
    u32 index;
    U64 prev_total;
} RkVolWriter;

static char *rk_volume_name(const char *arcname, u32 idx, u32 nvols);

static char *rk_replace_ext(const char *path, const char *ext)
{
    size_t len, i, base_len;
    char *s;
    len = strlen(path);
    base_len = len;
    for (i = len; i > 0; i--) {
        char c = path[i - 1u];
        if (c == '.') { base_len = i - 1u; break; }
        if (c == '\\' || c == '/') break;
    }
    s = (char*)xmalloc(base_len + strlen(ext) + 1u);
    memcpy(s, path, base_len);
    strcpy(s + base_len, ext);
    return s;
}

static char *rk_temp_volume_name(const char *arcname, u32 idx)
{
    return rk_volume_name(arcname, idx, idx + 2u);
}

static int vw_open_volume(RkVolWriter *vw)
{
    char *nm = rk_temp_volume_name(vw->arcname, vw->index);
    FILE *f = rk_fopen(nm, "w+b");
    free(nm);
    if (!f) return 0;
    vw->base.lo = 0;
    vw->base.hi = 0;
    if (vw->index == 0 && vw->is_sfx) {
        FILE *tf = rk_fopen(vw->sfx_template, "rb");
        u8 cbuf[16384];
        size_t got;
        long pos;
        if (!tf) {
            fprintf(stderr, "rkarc: cannot open SFX template '%s'\n", vw->sfx_template);
            fclose(f);
            return 0;
        }
        while ((got = fread(cbuf, 1, sizeof(cbuf), tf)) > 0) {
            if (fwrite(cbuf, 1, got, f) != got) {
                fclose(tf);
                fclose(f);
                return 0;
            }
        }
        if (ferror(tf)) { fclose(tf); fclose(f); return 0; }
        fclose(tf);
        if (!g_sfx_template_has_config) {
            fputc(4, f);
            fputc(0, f);
            fputc('.', f);
            fputc(0, f);
            fputc(0, f);
        }
        pos = ftell(f);
        if (pos < 0) { fclose(f); return 0; }
        vw->base.lo = (u32)pos;
    }
    fputc(0xAA, f);
    fput32le(f, 4);
    fput32le(f, 0xDABBAD00u);
    fput32le(f, 4);
    if (ferror(f)) { fclose(f); return 0; }
    vw->f = f;
    return 1;
}

static int vw_finish_volume(RkVolWriter *vw, int has_cd, U64 cd_size_pos)
{
    long footer_pos;
    long hash_pos;
    long total_len;
    long i;
    Sha1 sha;
    u8 rd[32768];
    size_t n;
    U64 size64;
    if (!vw->f) return 0;
    footer_pos = ftell(vw->f);
    if (footer_pos < 0) return 0;
    fputc(0xAC, vw->f);
    fput32le(vw->f, 32);
    fput64le(vw->f, vw->base);
    fput32le(vw->f, vw->index);
    hash_pos = ftell(vw->f);
    for (i = 0; i < 20; i++) fputc(0, vw->f);
    fput32le(vw->f, 32);
    fputc(2, vw->f);
    fputc(0, vw->f);
    fputc(0, vw->f);
    fputc('R', vw->f);
    fputc('K', vw->f);
    if (fflush(vw->f) != 0) { fclose(vw->f); vw->f = 0; return 0; }
    total_len = ftell(vw->f);
    if (total_len < 0) { fclose(vw->f); vw->f = 0; return 0; }
    if (fseek(vw->f, (long)vw->base.lo, SEEK_SET) != 0) {
        fclose(vw->f); vw->f = 0; return 0;
    }
    sha1_init(&sha);
    while ((n = fread(rd, 1, sizeof(rd), vw->f)) > 0)
        sha1_update(&sha, rd, (u32)n);
    sha1_final(&sha);
    if (fseek(vw->f, hash_pos, SEEK_SET) != 0) { fclose(vw->f); vw->f = 0; return 0; }
    for (i = 0; i < 5; i++) fput32le(vw->f, sha.st[i]);
    size64.lo = (u32)total_len;
    size64.hi = 0;
    if (has_cd) {
        U64 total = u64_add(vw->prev_total, size64);
        if (cd_size_pos.hi != 0 || fseek(vw->f, (long)cd_size_pos.lo, SEEK_SET) != 0) {
            fclose(vw->f); vw->f = 0; return 0;
        }
        fput64le(vw->f, total);
    }
    if (fclose(vw->f) != 0) { vw->f = 0; return 0; }
    vw->f = 0;
    vw->prev_total = u64_add(vw->prev_total, size64);
    vw->index++;
    return 1;
}

static u32 vw_capacity(RkVolWriter *vw, int encrypted)
{
    long pos = ftell(vw->f);
    long target = (long)vw->volume_size - 50L;
    long avail;
    if (pos < 0) return 0;
    avail = target - (pos + 5L);
    if (avail <= 0) return 0;
    if (encrypted) avail -= avail % 16L;
    if (avail < 0) avail = 0;
    return (u32)avail;
}

static int vw_rotate(RkVolWriter *vw)
{
    U64 z;
    z.lo = z.hi = 0;
    if (!vw_finish_volume(vw, 0, z)) return 0;
    return vw_open_volume(vw);
}

static int vw_prepare_stream(RkVolWriter *vw, int encrypted)
{
    u32 cap = vw_capacity(vw, encrypted);
    u32 need = encrypted ? 16u : 1u;
    if (cap < need) return vw_rotate(vw);
    return 1;
}

static int vw_write_stream(RkVolWriter *vw, const u8 *data, u32 len,
                           u8 base_marker, int encrypted)
{
    u32 written = 0;
    int first = 1;
    if (len == 0) return 0;
    while (written < len) {
        u32 cap = vw_capacity(vw, encrypted);
        u32 chunk;
        u8 marker;
        if (cap < (encrypted ? 16u : 1u)) {
            if (!vw_rotate(vw)) return 0;
            continue;
        }
        chunk = len - written;
        if (chunk > cap) chunk = cap;
        marker = (u8)(base_marker + (first ? 0u : 1u));
        fputc(marker, vw->f);
        fput32le(vw->f, chunk);
        if (chunk && fwrite(data + written, 1, chunk, vw->f) != chunk) return 0;
        fput32le(vw->f, chunk);
        if (ferror(vw->f)) return 0;
        written += chunk;
        first = 0;
        if (written < len) {
            if (!vw_rotate(vw)) return 0;
        }
    }
    return 1;
}

static int vw_write_section(RkVolWriter *vw, MBuf *raw, u8 plain_marker,
                            int do_enc, const RkBlockCipher *cipher,
                            int legacy, u32 *out_vol, U64 *out_off)
{
    u32 clen = 0;
    u8 *payload;
    if (legacy)
        payload = make_section_payload_legacy(raw, do_enc, cipher, &clen);
    else
        payload = make_section_payload(raw, do_enc, cipher, &clen);
    if (!payload) return 0;
    if (!vw_prepare_stream(vw, do_enc)) { free(payload); return 0; }
    *out_vol = vw->index;
    out_off->lo = (u32)(ftell(vw->f) - (long)vw->base.lo);
    out_off->hi = 0;
    if (!vw_write_stream(vw, payload, clen,
                         (u8)(plain_marker | (do_enc ? 0x10u : 0u)), do_enc)) {
        free(payload);
        return 0;
    }
    free(payload);
    return 1;
}

static void rk_cleanup_stale_volumes(const char *arcname, u32 keep_count)
{
    size_t len, i, base_len, name_len;
    char *pattern;
    char *base_name;
    const char *fname_base;
    RkFindData fd;
    HANDLE hf;
    len = strlen(arcname);
    base_len = len;
    for (i = len; i > 0; i--) {
        char c = arcname[i - 1u];
        if (c == '.') { base_len = i - 1u; break; }
        if (c == '\\' || c == '/') break;
    }
    base_name = (char*)xmalloc(base_len + 1u);
    memcpy(base_name, arcname, base_len);
    base_name[base_len] = 0;
    fname_base = base_name;
    for (i = 0; i < base_len; i++) {
        if (base_name[i] == '\\' || base_name[i] == '/') fname_base = base_name + i + 1u;
    }
    name_len = strlen(fname_base);
    pattern = (char*)xmalloc(base_len + 5u);
    memcpy(pattern, arcname, base_len);
    strcpy(pattern + base_len, ".k*");
    hf = rk_find_first(pattern, &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (strlen(fd.cFileName) >= name_len + 2u &&
                strncmp(fd.cFileName, fname_base, name_len) == 0 &&
                fd.cFileName[name_len] == '.' &&
                fd.cFileName[name_len + 1u] == 'k') {
                const char *suf = fd.cFileName + name_len + 2u;
                int digits = 1;
                u32 idx = 0;
                const char *q;
                if (strlen(suf) >= 2u) {
                    for (q = suf; *q; q++) {
                        if (*q < '0' || *q > '9') { digits = 0; break; }
                        if (idx <= 1000000u) idx = idx * 10u + (u32)(*q - '0');
                    }
                    if (digits && idx + 1u >= keep_count) {
                        char full[4096];
                        const char *dir_end = 0;
                        size_t dlen;
                        for (i = 0; i < base_len; i++)
                            if (base_name[i] == '\\' || base_name[i] == '/')
                                dir_end = base_name + i + 1u;
                        dlen = dir_end ? (size_t)(dir_end - base_name) : 0u;
                        if (dlen + strlen(fd.cFileName) < sizeof(full)) {
                            if (dlen) memcpy(full, base_name, dlen);
                            strcpy(full + dlen, fd.cFileName);
                            rk_delete_file(full);
                        }
                    }
                }
            }
        } while (rk_find_next(hf, &fd));
        FindClose(hf);
    }
    free(pattern);
    free(base_name);
}

static int build_legacy_blocks_mbuf(MBuf *b, const u32 *blockvol,
                                    const U64 *blockoff, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++) {
        U64 idx;
        int n0, noff;
        u32 h;
        idx.lo = blockvol[i];
        idx.hi = 0;
        n0 = u64_be_width(idx);
        noff = u64_be_width(blockoff[i]);
        if (n0 > 4 || noff > 8) return 0;
        h = (u32)((n0 - 1) | ((noff - 1) << 2));
        mb_putc(b, (int)h);
        mb_put_be(b, idx, n0);
        mb_put_be(b, blockoff[i], noff);
    }
    return 1;
}

static int build_legacy_frags_layout(MBuf *b, const RkOutLayout *l,
                                     u32 *out_total)
{
    u32 i;
    U64 total = rk_u64(0);
    U64 one = rk_u64(1);
    for (i = 0; i < l->nfrags; i++) {
        const RkOutFrag *f = &l->frags[i];
        U64 blk = rk_u64(f->block);
        U64 start = f->start;
        U64 fsz = f->size;
        U64 file = rk_u64(f->file);
        int n0 = u64_be_width(blk);
        int n16 = u64_be_width(fsz);
        int n24 = n16;
        int n4 = u64_be_width(file);
        int n8 = u64_be_width(start);
        u32 h1, h2, crc = f->crc;
        if (n0 > 4 || n16 > 8 || n24 > 8 || n4 > 4 || n8 > 8) return 0;
        h1 = (u32)((n0 - 1) | ((n16 - 1) << 2) | ((n24 - 1) << 5));
        h2 = (u32)((n4 - 1) | ((n8 - 1) << 2));
        mb_putc(b, (int)h1);
        mb_put_be(b, blk, n0);
        mb_put_be(b, fsz, n16);
        mb_put_be(b, fsz, n24);
        mb_putc(b, (int)h2);
        mb_put_be(b, file, n4);
        mb_put_be(b, start, n8);
        mb_putc(b, (int)((crc >> 24) & 0xFFu));
        mb_putc(b, (int)((crc >> 16) & 0xFFu));
        mb_putc(b, (int)((crc >> 8) & 0xFFu));
        mb_putc(b, (int)(crc & 0xFFu));
        total = u64_add(total, one);
    }
    if (out_total) *out_total = total.lo;
    return 1;
}

static int build_modern_blocks_layout(MBuf *b, const RkOutLayout *l)
{
    u32 i;
    for (i = 0; i < l->nblocks; i++) mb_var32(b, l->blockvol[i]);
    for (i = 0; i < l->nblocks; i++) mb_var64(b, l->blockoff[i]);
    return 1;
}

static int build_modern_frags_layout(MBuf *b, u32 nfiles,
                                     const RkOutLayout *l, u32 *out_total)
{
    u32 i, g = 0, prev_block = 0;
    if (l->nfrags > 0xFFFFFFFFu) return 0;
    for (i = 0; i < nfiles; ++i) {
        u32 start = g, count, c;
        while (g < l->nfrags && l->frags[g].file == i) ++g;
        count = g - start;
        if (count == 0u) return 0;
        mb_var32(b, i == 0 ? 0 : 1);
        for (c = 0; c < count; ++c) {
            mb_var32(b, start + c);
            if (c + 1u == count)
                mb_var32(b, 0);
            else
                mb_var64(b, l->frags[start + c].size);
        }
    }
    if (g != l->nfrags) return 0;
    for (g = 0; g < l->nfrags; ++g) {
        u32 blk = l->frags[g].block;
        u32 delta;
        if (g == 0)
            delta = blk;
        else {
            if (blk < prev_block) return 0;
            delta = blk - prev_block;
        }
        mb_var32(b, delta);
        prev_block = blk;
    }
    for (g = 0; g < l->nfrags; g += 2u) mb_putc(b, 0);
    for (g = 0; g < l->nfrags; ++g)
        mb_var64(b, l->frags[g].size);
    for (g = 0; g < l->nfrags; ++g) {
        if (!u64_is_zero(l->frags[g].size)) {
            u32 crc = l->frags[g].crc;
            mb_putc(b, (int)(crc & 0xFFu));
            mb_putc(b, (int)((crc >> 8) & 0xFFu));
            mb_putc(b, (int)((crc >> 16) & 0xFFu));
            mb_putc(b, (int)((crc >> 24) & 0xFFu));
        }
    }
    if (out_total) *out_total = l->nfrags;
    return 1;
}

static int build_legacy_files_mbuf(MBuf *b, const RkFile *files, u32 n)
{
    u32 i;
    for (i = 0; i < n; i++) {
        int nsz = u64_be_width(files[i].size);
        size_t k;
        if (nsz > 8) return 0;
        for (k = 0; files[i].name[k]; k++) mb_putc(b, files[i].name[k] & 0xFF);
        mb_putc(b, 0);
        mb_putc(b, (int)((nsz - 1) & 7));
        mb_put_be(b, files[i].size, nsz);
        mb_putmem(b, files[i].t4, 4);
        mb_putmem(b, files[i].t4, 4);
        mb_putmem(b, "\0\0\0\0", 4);
        mb_putc(b, (int)(files[i].attr & 0xFFu));
    }
    return 1;
}

static int cmd_create_multi(const char *arcname, const char *sfx_template,
                            int method, int enc_method,
                            const char *password, int password_utf8,
                            int nfiles, char **names, u32 volume_size,
                            int legacy, const LegacyCreateOpts *opts)
{
    RkVolWriter vw;
    RkFile *files = 0;
    RkOutLayout layout;
    u32 i;
    int argi;
    int ok = 0;
    MBuf bblk, bfrag, bfile;
    U64 off_blocks, off_frags, off_files;
    u32 blocks_vol = 0, frags_vol = 0, files_vol = 0;
    SYSTEMTIME now;
    u16 nowdate, nowtime;
    RkBlockCipher cipher;
    int do_enc = 0;
    int keylen = 0;
    u8 salt[32];
    u8 key[32];
    u8 verifier[20];
    u32 body_len = 68;
    u32 cd_flags = 0x100;
    U64 cd_size_pos;
    u32 total_frags = 0;
    u32 block_size = opts ? opts->block_size : 0u;

    memset(&vw, 0, sizeof(vw));
    rk_layout_init(&layout);
    memset(&cipher, 0, sizeof(cipher));
    mb_init(&bblk);
    mb_init(&bfrag);
    mb_init(&bfile);
    if (legacy) {
        cd_flags = 0;
        if (method == RK_METHOD_LEGACY_ROLZ) cd_flags |= 4u;
        else if (method == RK_METHOD_LEGACY_BSLSB ||
                 method == RK_METHOD_LEGACY_BSMSB) cd_flags |= 0x40u;
        else if (method == RK_METHOD_LEGACY_PPMD ||
                 method == RK_METHOD_LEGACY_PPMZ) cd_flags |= 8u;
    }

    if (enc_method) {
        if (!password) {
            fprintf(stderr, "rkarc: --encrypt requires --password\n");
            return 1;
        }
        keylen = rk_cipher_keylen(enc_method);
        if (keylen <= 0) {
            fprintf(stderr, "rkarc: unsupported encryption method\n");
            return 1;
        }
        if (legacy) {
            if (password_utf8)
                rk_kdf_legacy_utf8(enc_method, password, key);
            else
                rk_kdf_legacy(enc_method, password, key);
            body_len = 89u;
        } else {
            rk_random_bytes(salt, (u32)keylen);
            if (password_utf8)
                rk_kdf_salted_utf8(enc_method, password, salt, (u32)keylen, key);
            else
                rk_kdf_salted(enc_method, password, salt, (u32)keylen, key);
            body_len = (u32)(68 + 1 + keylen + 20);
        }
        rk_verifier(key, (u32)keylen, verifier);
        if (!rk_block_setkey(&cipher, enc_method, key, (u32)keylen)) {
            fprintf(stderr, "rkarc: cannot initialize cipher\n");
            return 1;
        }
        do_enc = 1;
        cd_flags |= 1u;
    }

    files = (RkFile*)xmalloc(sizeof(RkFile) * nfiles);
    memset(files, 0, sizeof(RkFile) * nfiles);

    for (argi = 0; argi < nfiles; argi++) {
        const char *path = names[argi];
        RkFindData fd;
        HANDLE hf;
        u32 szlo, szhi;
        hf = rk_find_first(path, &fd);
        if (hf == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "rkarc: cannot find '%s'\n", path);
            goto done;
        }
        FindClose(hf);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            fprintf(stderr, "rkarc: '%s' is a directory\n", path);
            goto done;
        }
        files[argi].size.lo = fd.nFileSizeLow;
        files[argi].size.hi = fd.nFileSizeHigh;
        files[argi].attr = fd.dwFileAttributes ? (fd.dwFileAttributes & 0xFFFFu) | 0x20u : 0x20u;
        {
            SYSTEMTIME st;
            u16 dw, tw;
            FileTimeToSystemTime(&fd.ftLastWriteTime, &st);
            dw = rk_date_word(&st);
            tw = rk_time_word(&st);
            files[argi].t4[0] = (u8)(dw >> 8);
            files[argi].t4[1] = (u8)(dw & 0xFF);
            files[argi].t4[2] = (u8)(tw >> 8);
            files[argi].t4[3] = (u8)(tw & 0xFF);
        }
        {
            const char *s = path;
            char *d;
            size_t k;
            int absolute = 0;
            if (s[0] && s[1] == ':') { s += 2; absolute = 1; }
            if (*s == '\\' || *s == '/') absolute = 1;
            if (absolute) {
                const char *base = s;
                while (*s) {
                    if (*s == '\\' || *s == '/') base = s + 1;
                    s++;
                }
                s = base;
            } else {
                while (*s == '\\' || *s == '/') s++;
                if (s[0] == '.' && (s[1] == '\\' || s[1] == '/')) s += 2;
                while (s[0] == '.' && s[1] == '\\') s += 2;
            }
            d = xstrdup(s);
            for (k = 0; d[k]; k++) if (d[k] == '/') d[k] = '\\';
            files[argi].name = d;
        }
        szlo = files[argi].size.lo;
        szhi = files[argi].size.hi;
        if (szhi != 0 || szlo > 0xFFFFFFFCu) {
            fprintf(stderr, "rkarc: file too large: '%s'\n", path);
            goto done;
        }
    }

    vw.arcname = arcname;
    vw.sfx_template = sfx_template;
    vw.is_sfx = sfx_template != 0;
    vw.volume_size = volume_size;
    if (!vw_open_volume(&vw)) {
        fprintf(stderr, "rkarc: cannot create '%s'\n", arcname);
        goto done;
    }

    for (i = 0; i < (u32)nfiles; i++) {
        FILE *in;
        u32 fsz = files[i].size.lo;
        u32 offset = 0;

        in = rk_fopen(names[i], "rb");
        if (!in) {
            fprintf(stderr, "rkarc: cannot open '%s'\n", names[i]);
            goto done;
        }
        do {
            u32 rsz;
            u8 *raw;
            u8 *payload;
            u32 plen = 0;
            u32 range_crc;
            RkCrc crc;
            LegacyChunkList chunks;
            long pos;
            u32 block_idx;
            U64 boff;

            if (fsz == 0u)
                rsz = 0u;
            else
                rsz = rk_next_block_size(fsz - offset, block_size);
            raw = (u8*)xmalloc(rsz ? rsz : 1);
            if (rsz && fread(raw, 1, rsz, in) != rsz) {
                free(raw);
                fclose(in);
                fprintf(stderr, "rkarc: read error '%s'\n", names[i]);
                goto done;
            }
            crc_init(&crc);
            crc_update(&crc, raw, rsz);
            range_crc = crc_final(&crc);
            memset(&chunks, 0, sizeof(chunks));
            if (legacy)
                payload = make_legacy_block_payload(method, raw, rsz, opts,
                                                    &chunks, &plen);
            else
                payload = make_block_payload(method, raw, rsz, opts,
                                             &chunks, &plen);
            free(raw);
            if (!payload) {
                legacy_chunk_list_free(&chunks);
                fclose(in);
                fprintf(stderr,
                        "rkarc: compression failed for '%s' (method %d)\n",
                        names[i], method);
                goto done;
            }
            if (do_enc) {
                u32 elen = 0;
                u8 *enc = rk_encrypt_zeros(&cipher, payload, plen, &elen);
                free(payload);
                if (!enc) {
                    legacy_chunk_list_free(&chunks);
                    fclose(in);
                    fprintf(stderr, "rkarc: encryption failed\n");
                    goto done;
                }
                payload = enc;
                plen = elen;
            }
            if (!vw_prepare_stream(&vw, do_enc)) {
                free(payload);
                legacy_chunk_list_free(&chunks);
                fclose(in);
                fprintf(stderr, "rkarc: write error\n");
                goto done;
            }
            pos = ftell(vw.f);
            if (pos < 0) {
                free(payload);
                legacy_chunk_list_free(&chunks);
                fclose(in);
                fprintf(stderr, "rkarc: write error\n");
                goto done;
            }
            boff = rk_u64((u32)(pos - (long)vw.base.lo));
            block_idx = layout.nblocks;
            if (!rk_layout_add_block(&layout, vw.index, boff) ||
                !rk_layout_add_block_frags(&layout, i, offset, rsz,
                                           block_idx, &chunks, range_crc)) {
                free(payload);
                legacy_chunk_list_free(&chunks);
                fclose(in);
                fprintf(stderr, "rkarc: metadata too large\n");
                goto done;
            }
            legacy_chunk_list_free(&chunks);
            if (!vw_write_stream(&vw, payload, plen,
                                 do_enc ? 0xB0u : 0xA0u, do_enc)) {
                free(payload);
                fclose(in);
                fprintf(stderr, "rkarc: write error\n");
                goto done;
            }
            free(payload);
            offset += rsz;
        } while (fsz != 0u && offset < fsz);
        fclose(in);
    }

    if (legacy) {
        if (!build_legacy_blocks_mbuf(&bblk, layout.blockvol, layout.blockoff,
                                      layout.nblocks) ||
            !build_legacy_frags_layout(&bfrag, &layout, &total_frags) ||
            !build_legacy_files_mbuf(&bfile, files, (u32)nfiles)) {
            fprintf(stderr, "rkarc: metadata too large\n");
            goto done;
        }
    } else {
        if (!build_modern_blocks_layout(&bblk, &layout) ||
            !build_modern_frags_layout(&bfrag, (u32)nfiles, &layout,
                                       &total_frags)) {
            fprintf(stderr, "rkarc: metadata too large\n");
            goto done;
        }
        for (i = 0; i < (u32)nfiles; i++)
            mb_putmem(&bfile, files[i].name, (u32)strlen(files[i].name) + 1u);
        for (i = 0; i < (u32)nfiles; i++) mb_var32(&bfile, files[i].attr);
        for (i = 0; i < (u32)nfiles; i++) mb_putmem(&bfile, files[i].t4, 4);
        for (i = 0; i < (u32)nfiles; i++) mb_var64(&bfile, files[i].size);
    }

    if (!vw_write_section(&vw, &bblk, legacy ? 0xA2 : 0xC2,
                          do_enc, &cipher, legacy,
                          &blocks_vol, &off_blocks)) {
        fprintf(stderr, "rkarc: write error\n");
        goto done;
    }
    if (!vw_write_section(&vw, &bfrag, legacy ? 0xA4 : 0xC4,
                          do_enc, &cipher, legacy,
                          &frags_vol, &off_frags)) {
        fprintf(stderr, "rkarc: write error\n");
        goto done;
    }
    if (!vw_write_section(&vw, &bfile, legacy ? 0xA6 : 0xC6,
                          do_enc, &cipher, legacy,
                          &files_vol, &off_files)) {
        fprintf(stderr, "rkarc: write error\n");
        goto done;
    }

    if (ftell(vw.f) + 5L + (long)body_len + 4L + 46L > (long)vw.volume_size) {
        if (!vw_rotate(&vw)) {
            fprintf(stderr, "rkarc: write error\n");
            goto done;
        }
    }
    GetSystemTime(&now);
    nowdate = rk_date_word(&now);
    nowtime = rk_time_word(&now);
    fputc(0xCD, vw.f);
    fput32le(vw.f, body_len);
    fput16le(vw.f, nowdate);
    fput16le(vw.f, nowtime);
    fput16le(vw.f, legacy ? 0x0101 : 0x0301);
    fput16le(vw.f, legacy ? 0x0100 : 0x0300);
    fput32le(vw.f, (u32)nfiles);
    fput32le(vw.f, files_vol);
    fput64le(vw.f, off_files);
    fput32le(vw.f, total_frags ? total_frags : (u32)nfiles);
    fput32le(vw.f, frags_vol);
    fput64le(vw.f, off_frags);
    fput32le(vw.f, layout.nblocks);
    fput32le(vw.f, blocks_vol);
    fput64le(vw.f, off_blocks);
    fput32le(vw.f, cd_flags);
    if (do_enc) {
        if (legacy) {
            fputc(enc_method, vw.f);
        } else {
            fputc((int)(0x80u | (u32)enc_method), vw.f);
            if (fwrite(salt, 1, (size_t)keylen, vw.f) != (size_t)keylen) goto done;
        }
        if (fwrite(verifier, 1, 20, vw.f) != 20) goto done;
    }
    cd_size_pos.lo = (u32)ftell(vw.f);
    cd_size_pos.hi = 0;
    { U64 z; z.lo = 0; z.hi = 0; fput64le(vw.f, z); }
    fput32le(vw.f, body_len);
    if (!vw_finish_volume(&vw, 1, cd_size_pos)) {
        fprintf(stderr, "rkarc: write error\n");
        goto done;
    }
    {
        u32 total_vols = vw.index;
        u32 last_idx = total_vols - 1u;
        if (vw.is_sfx) {
            char *tmp0 = rk_temp_volume_name(arcname, 0u);
            rk_remove_file(arcname);
            if (rk_rename_file(tmp0, arcname) != 0) {
                fprintf(stderr, "rkarc: cannot create '%s'\n", arcname);
                free(tmp0);
                goto done;
            }
            free(tmp0);
            if (last_idx > 0u) {
                char *tmpf = rk_temp_volume_name(arcname, last_idx);
                char *finalr = rk_replace_ext(arcname, ".rk");
                rk_remove_file(finalr);
                if (rk_rename_file(tmpf, finalr) != 0) {
                    fprintf(stderr, "rkarc: cannot create '%s'\n", finalr);
                    free(tmpf); free(finalr);
                    goto done;
                }
                free(tmpf); free(finalr);
            }
        } else {
            char *tmp = rk_temp_volume_name(arcname, last_idx);
            rk_remove_file(arcname);
            if (rk_rename_file(tmp, arcname) != 0) {
                fprintf(stderr, "rkarc: cannot create '%s'\n", arcname);
                free(tmp);
                goto done;
            }
            free(tmp);
        }
    }
    rk_cleanup_stale_volumes(arcname, vw.index);
    ok = 1;

done:
    if (vw.f) fclose(vw.f);
    rk_layout_free(&layout);
    mb_free(&bblk);
    mb_free(&bfrag);
    mb_free(&bfile);
    if (files) {
        for (argi = 0; argi < nfiles; argi++) free(files[argi].name);
        free(files);
    }
    if (ok && !g_rk_quiet)
        printf("Created archive '%s' with %d file(s).\n", arcname, nfiles);
    return ok ? 0 : 1;
}

static int cmd_create(const char *arcname, const char *sfx_template, int method,
                      int enc_method, const char *password, int password_utf8,
                      int nfiles, char **names, u32 volume_size, int legacy,
                      const LegacyCreateOpts *opts)
{
    FILE *out;
    RkFile *files;
    RkOutLayout layout;
    u32 i;
    int argi;
    U64 total_size;
    U64 cd_size_pos, hash_pos, base_offset;
    MBuf bblk, bfrag, bfile;
    U64 off_blocks, off_frags, off_files;
    SYSTEMTIME now;
    u16 nowdate, nowtime;
    int ok = 0;
    RkBlockCipher cipher;
    int do_enc = 0;
    int keylen = 0;
    u8 salt[32];
    u8 key[32];
    u8 verifier[20];
    u32 body_len = 68;
    u32 cd_flags = 0x100;
    u32 total_frags = 0;
    u32 block_size = opts ? opts->block_size : 0u;
    LegacyCreateOpts local_opts;

    if (opts) local_opts = *opts;
    else legacy_opts_init(&local_opts);
    rk_apply_profile(legacy, &method, &local_opts);
    opts = &local_opts;

    if (legacy) {
        if (method == 14) method = RK_METHOD_LEGACY_PPMD;
        if (method != 0 && method != RK_METHOD_LEGACY_ROLZ &&
            method != RK_METHOD_LEGACY_BSLSB &&
            method != RK_METHOD_LEGACY_BSMSB &&
            method != RK_METHOD_LEGACY_PPMD &&
            method != RK_METHOD_LEGACY_PPMZ) {
            fprintf(stderr, "rkarc: unsupported legacy compression method\n");
            return 1;
        }
    } else if (method >= RK_METHOD_LEGACY_ROLZ) {
        fprintf(stderr, "rkarc: legacy compression methods require --legacy\n");
        return 1;
    }
    if (opts && opts->ppmd_model_opts) {
        if (legacy || method != 14) {
            fprintf(stderr, "rkarc: --ppmd-memory/--ppmd-order require modern method 14\n");
            return 1;
        }
    }
    if (opts && opts->used) {
        if (!legacy) {
            if (method != 14) {
                fprintf(stderr, "rkarc: legacy text options require --legacy\n");
                return 1;
            }
            if (opts->frag_count) {
                fprintf(stderr, "rkarc: text fragment descriptors require --legacy\n");
                return 1;
            }
        } else {
            if (!opts->text_outer) {
                fprintf(stderr, "rkarc: text wrapper options require --legacy-text\n");
                return 1;
            }
            if (method == 0 || (method != RK_METHOD_LEGACY_ROLZ &&
                                method != RK_METHOD_LEGACY_BSLSB &&
                                method != RK_METHOD_LEGACY_BSMSB &&
                                method != RK_METHOD_LEGACY_PPMD &&
                                method != RK_METHOD_LEGACY_PPMZ)) {
                fprintf(stderr, "rkarc: --legacy-text requires a compressed legacy method\n");
                return 1;
            }
            if (opts->side_channel && opts->frag_count) {
                fprintf(stderr, "rkarc: --side-channel cannot be combined with --legacy-text-fragment\n");
                return 1;
            }
        }
    }
    if (volume_size > 0 && nfiles > 0) {
        if (volume_size < 256u) {
            fprintf(stderr, "rkarc: volume size must be at least 256 bytes\n");
            return 1;
        }
        return cmd_create_multi(arcname, sfx_template, method, enc_method,
                                password, password_utf8, nfiles, names,
                                volume_size, legacy, opts);
    }
    if (legacy) {
        return cmd_create_legacy(arcname, sfx_template, method, enc_method,
                                 password, password_utf8, nfiles, names, opts);
    }
    if (enc_method) {
        if (!password) {
            fprintf(stderr, "rkarc: --encrypt requires --password\n");
            return 1;
        }
        keylen = rk_cipher_keylen(enc_method);
        if (keylen <= 0) {
            fprintf(stderr, "rkarc: unsupported encryption method\n");
            return 1;
        }
        rk_random_bytes(salt, (u32)keylen);
        if (password_utf8)
            rk_kdf_salted_utf8(enc_method, password, salt, (u32)keylen, key);
        else
            rk_kdf_salted(enc_method, password, salt, (u32)keylen, key);
        rk_verifier(key, (u32)keylen, verifier);
        if (!rk_block_setkey(&cipher, enc_method, key, (u32)keylen)) {
            fprintf(stderr, "rkarc: cannot initialize cipher\n");
            return 1;
        }
        do_enc = 1;
        body_len = (u32)(68 + 1 + keylen + 20);
        cd_flags |= 1u;
    }

    files = (RkFile*)xmalloc(sizeof(RkFile) * (nfiles ? nfiles : 1));
    memset(files, 0, sizeof(RkFile) * (nfiles ? nfiles : 1));
    rk_layout_init(&layout);

    for (argi = 0; argi < nfiles; argi++) {
        const char *path = names[argi];
        RkFindData fd;
        HANDLE hf;
        u32 szlo, szhi;

        hf = rk_find_first(path, &fd);
        if (hf == INVALID_HANDLE_VALUE) {
            fprintf(stderr, "rkarc: cannot find '%s'\n", path);
            goto done;
        }
        FindClose(hf);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            fprintf(stderr, "rkarc: '%s' is a directory\n", path);
            goto done;
        }
        files[argi].size.lo = fd.nFileSizeLow;
        files[argi].size.hi = fd.nFileSizeHigh;
        files[argi].attr = fd.dwFileAttributes ? (fd.dwFileAttributes & 0xFFFFu) | 0x20u : 0x20u;
        {
            SYSTEMTIME st;
            u16 dw, tw;
            FileTimeToSystemTime(&fd.ftLastWriteTime, &st);
            dw = rk_date_word(&st);
            tw = rk_time_word(&st);
            files[argi].t4[0] = (u8)(dw >> 8);
            files[argi].t4[1] = (u8)(dw & 0xFF);
            files[argi].t4[2] = (u8)(tw >> 8);
            files[argi].t4[3] = (u8)(tw & 0xFF);
        }
        /* store path: convert '/' to '\', strip leading .\ and drive/root */
        {
            const char *s = path;
            char *d;
            size_t k;
            int absolute = 0;
            if (s[0] && s[1] == ':') { s += 2; absolute = 1; }
            if (*s == '\\' || *s == '/') absolute = 1;
            if (absolute) {
                const char *base = s;
                while (*s) {
                    if (*s == '\\' || *s == '/') base = s + 1;
                    s++;
                }
                s = base;
            } else {
                while (*s == '\\' || *s == '/') s++;
                if (s[0] == '.' && (s[1] == '\\' || s[1] == '/')) s += 2;
                while (s[0] == '.' && s[1] == '\\') s += 2;
            }
            d = xstrdup(s);
            for (k = 0; d[k]; k++) if (d[k] == '/') d[k] = '\\';
            files[argi].name = d;
        }
        szlo = files[argi].size.lo;
        szhi = files[argi].size.hi;
        if (szhi != 0 || szlo > 0xFFFFFFFCu) {
            fprintf(stderr, "rkarc: file too large: '%s'\n", path);
            goto done;
        }
    }

    out = rk_fopen(arcname, "w+b");
    if (!out) {
        fprintf(stderr, "rkarc: cannot create '%s'\n", arcname);
        goto done;
    }

    base_offset.lo = 0;
    base_offset.hi = 0;
    if (sfx_template) {
        FILE *tf = rk_fopen(sfx_template, "rb");
        u8 cbuf[16384];
        size_t got;
        long pos;
        if (!tf) { fclose(out); fprintf(stderr, "rkarc: cannot open SFX template '%s'\n", sfx_template); goto done; }
        while ((got = fread(cbuf, 1, sizeof(cbuf), tf)) > 0) {
            if (fwrite(cbuf, 1, got, out) != got) { fclose(tf); fclose(out); fprintf(stderr, "rkarc: write error\n"); goto done; }
        }
        if (ferror(tf)) { fclose(tf); fclose(out); fprintf(stderr, "rkarc: read error\n"); goto done; }
        fclose(tf);
        /* SFX configuration block unless the template already includes one. */
        if (!g_sfx_template_has_config) {
            fputc(4, out);
            fputc(0, out);
            fputc('.', out);
            fputc(0, out);
            fputc(0, out);
        }
        pos = ftell(out);
        if (pos < 0) { fclose(out); goto done; }
        base_offset.lo = (u32)pos;
    }

    /* volume header (13 bytes) */
    fputc(0xAA, out);
    fput32le(out, 4);
    fput32le(out, 0xDABBAD00u);
    fput32le(out, 4);

    /* data blocks, optionally split into bounded-size blocks per file */
    for (i = 0; i < (u32)nfiles; i++) {
        FILE *in;
        u32 fsz = files[i].size.lo;
        u32 offset = 0;

        in = rk_fopen(names[i], "rb");
        if (!in) {
            fclose(out);
            fprintf(stderr, "rkarc: cannot open '%s'\n", names[i]);
            goto done;
        }
        do {
            u32 rsz;
            u32 range_crc;
            RkCrc crc;
            long pos;
            u32 block_idx;
            U64 boff;

            if (fsz == 0u)
                rsz = 0u;
            else
                rsz = rk_next_block_size(fsz - offset, block_size);
            pos = ftell(out);
            if (pos < 0) {
                fclose(in);
                fclose(out);
                fprintf(stderr, "rkarc: write error\n");
                goto done;
            }
            boff = rk_u64((u32)pos - base_offset.lo);
            block_idx = layout.nblocks;
            if (method == 0 && !do_enc) {
                u32 payload_len = rsz + 2u;
                u8 buf[65536];
                u32 left = rsz;
                crc_init(&crc);
                fputc(0xA0, out);
                fput32le(out, payload_len);
                fputc(0, out);
                fputc(0, out);
                while (left > 0u) {
                    u32 want = left > (u32)sizeof(buf) ? (u32)sizeof(buf) : left;
                    size_t got = fread(buf, 1, want, in);
                    if (got != want) {
                        fclose(in);
                        fclose(out);
                        fprintf(stderr, "rkarc: read error '%s'\n", names[i]);
                        goto done;
                    }
                    crc_update(&crc, buf, (u32)got);
                    if (fwrite(buf, 1, got, out) != got) {
                        fclose(in);
                        fclose(out);
                        fprintf(stderr, "rkarc: write error\n");
                        goto done;
                    }
                    left -= (u32)got;
                }
                fput32le(out, payload_len);
                range_crc = crc_final(&crc);
                if (!rk_layout_add_block(&layout, 0u, boff) ||
                    !rk_layout_add_block_frags(&layout, i, offset, rsz,
                                               block_idx, 0, range_crc)) {
                    fclose(in);
                    fclose(out);
                    fprintf(stderr, "rkarc: metadata too large\n");
                    goto done;
                }
            } else {
                u8 *raw;
                u8 *payload;
                u32 plen = 0;
                LegacyChunkList chunks;

                raw = (u8*)xmalloc(rsz ? rsz : 1);
                if (rsz && fread(raw, 1, rsz, in) != rsz) {
                    free(raw);
                    fclose(in);
                    fclose(out);
                    fprintf(stderr, "rkarc: read error '%s'\n", names[i]);
                    goto done;
                }
                crc_init(&crc);
                crc_update(&crc, raw, rsz);
                range_crc = crc_final(&crc);
                memset(&chunks, 0, sizeof(chunks));
                payload = make_block_payload(method, raw, rsz, opts,
                                             &chunks, &plen);
                free(raw);
                if (!payload) {
                    legacy_chunk_list_free(&chunks);
                    fclose(in);
                    fclose(out);
                    fprintf(stderr,
                            "rkarc: compression failed for '%s' (method %d)\n",
                            names[i], method);
                    goto done;
                }
                if (do_enc) {
                    u32 elen = 0;
                    u8 *enc = rk_encrypt_zeros(&cipher, payload, plen, &elen);
                    free(payload);
                    if (!enc) {
                        legacy_chunk_list_free(&chunks);
                        fclose(in);
                        fclose(out);
                        fprintf(stderr, "rkarc: encryption failed\n");
                        goto done;
                    }
                    payload = enc;
                    plen = elen;
                }
                if (!rk_layout_add_block(&layout, 0u, boff) ||
                    !rk_layout_add_block_frags(&layout, i, offset, rsz,
                                               block_idx, &chunks,
                                               range_crc)) {
                    free(payload);
                    legacy_chunk_list_free(&chunks);
                    fclose(in);
                    fclose(out);
                    fprintf(stderr, "rkarc: metadata too large\n");
                    goto done;
                }
                legacy_chunk_list_free(&chunks);
                fputc(do_enc ? 0xB0 : 0xA0, out);
                fput32le(out, plen);
                if (plen && fwrite(payload, 1, plen, out) != plen) {
                    free(payload);
                    fclose(in);
                    fclose(out);
                    fprintf(stderr, "rkarc: write error\n");
                    goto done;
                }
                fput32le(out, plen);
                free(payload);
            }
            if (ferror(out)) {
                fclose(in);
                fclose(out);
                fprintf(stderr, "rkarc: write error\n");
                goto done;
            }
            offset += rsz;
        } while (fsz != 0u && offset < fsz);
        fclose(in);
    }

    /* blocks metadata: for each block u32 field0, then for each u64 offset */
    mb_init(&bblk);
    if (!build_modern_blocks_layout(&bblk, &layout)) {
        fclose(out);
        fprintf(stderr, "rkarc: metadata too large\n");
        goto done;
    }

    /* fragments metadata */
    mb_init(&bfrag);
    if (!build_modern_frags_layout(&bfrag, (u32)nfiles, &layout,
                                   &total_frags)) {
        fclose(out);
        fprintf(stderr, "rkarc: metadata too large\n");
        goto done;
    }

    /* files metadata: names, attrs, 4 bytes date/time, sizes */
    mb_init(&bfile);
    for (i = 0; i < (u32)nfiles; i++) {
        mb_putmem(&bfile, files[i].name, (u32)strlen(files[i].name) + 1);
    }
    for (i = 0; i < (u32)nfiles; i++) mb_var32(&bfile, files[i].attr);
    for (i = 0; i < (u32)nfiles; i++) mb_putmem(&bfile, files[i].t4, 4);
    for (i = 0; i < (u32)nfiles; i++) mb_var64(&bfile, files[i].size);

    if (nfiles == 0) cd_flags = do_enc ? 1u : 0u;

    /* metadata sections (empty archives have zero offsets/no sections,
     * matching WinRK's own empty archives) */
    if (nfiles > 0) {
        off_blocks.lo = (u32)ftell(out) - base_offset.lo; off_blocks.hi = 0;
        if (!write_section(out, 0xC2, &bblk, do_enc ? &cipher : 0)) { fclose(out); goto done; }
        off_frags.lo = (u32)ftell(out) - base_offset.lo; off_frags.hi = 0;
        if (!write_section(out, 0xC4, &bfrag, do_enc ? &cipher : 0)) { fclose(out); goto done; }
        off_files.lo = (u32)ftell(out) - base_offset.lo; off_files.hi = 0;
        if (!write_section(out, 0xC6, &bfile, do_enc ? &cipher : 0)) { fclose(out); goto done; }
    } else {
        off_blocks.lo = off_blocks.hi = 0;
        off_frags.lo = off_frags.hi = 0;
        off_files.lo = off_files.hi = 0;
    }

    /* archive CD header */
    GetSystemTime(&now);
    nowdate = rk_date_word(&now);
    nowtime = rk_time_word(&now);
    fputc(0xCD, out);
    fput32le(out, body_len);
    fput16le(out, nowdate);
    fput16le(out, nowtime);
    fput16le(out, 0x0301);
    fput16le(out, 0x0300);
    fput32le(out, (u32)nfiles);
    fput32le(out, 0);
    fput64le(out, off_files);
    fput32le(out, total_frags ? total_frags : (u32)nfiles);
    fput32le(out, 0);
    fput64le(out, off_frags);
    fput32le(out, layout.nblocks);
    fput32le(out, 0);
    fput64le(out, off_blocks);
    fput32le(out, cd_flags);
    if (do_enc) {
        fputc((int)(0x80u | (u32)enc_method), out);
        if (fwrite(salt, 1, (size_t)keylen, out) != (size_t)keylen) { fclose(out); goto done; }
        if (fwrite(verifier, 1, 20, out) != 20) { fclose(out); goto done; }
    }
    cd_size_pos.lo = (u32)ftell(out); cd_size_pos.hi = 0;
    { U64 z; z.lo = 0; z.hi = 0; fput64le(out, z); }
    fput32le(out, body_len);

    /* volume footer */
    fputc(0xAC, out);
    fput32le(out, 32);
    fput64le(out, base_offset);
    fput32le(out, 0);
    hash_pos.lo = (u32)ftell(out); hash_pos.hi = 0;
    for (i = 0; i < 20; i++) fputc(0, out);
    fput32le(out, 32);
    fputc(2, out);
    fputc(0, out);
    fputc(0, out);
    fputc('R', out);
    fputc('K', out);
    {
        long total_len = ftell(out);
        Sha1 sha;
        u8 rd[32768];
        size_t n;
        if (total_len < 0) { fclose(out); goto done; }
        total_size.lo = (u32)total_len;
        total_size.hi = 0;
        fflush(out);
        if (fseek(out, (long)base_offset.lo, SEEK_SET) != 0) { fclose(out); goto done; }
        sha1_init(&sha);
        while ((n = fread(rd, 1, sizeof(rd), out)) > 0) sha1_update(&sha, rd, (u32)n);
        sha1_final(&sha);
        if (fseek(out, (long)hash_pos.lo, SEEK_SET) != 0) { fclose(out); goto done; }
        for (i = 0; i < 5; i++) fput32le(out, sha.st[i]);
        if (fseek(out, (long)cd_size_pos.lo, SEEK_SET) != 0) { fclose(out); goto done; }
        fput64le(out, total_size);
        fseek(out, 0, SEEK_END);
        if (fclose(out) != 0) goto done;
    }
    ok = 1;

done:
    mb_free(&bblk);
    mb_free(&bfrag);
    mb_free(&bfile);
    if (files) {
        for (argi = 0; argi < nfiles; argi++) free(files[argi].name);
        free(files);
    }
    rk_layout_free(&layout);
    if (ok && !g_rk_quiet)
        printf("Created archive '%s' with %d file(s).\n", arcname, nfiles);
    return ok ? 0 : 1;
}

/* ---------------- archive modification support ---------------- */
static u8 *read_whole_file(const char *path, u32 *lenp)
{
    FILE *f = rk_fopen(path, "rb");
    long n;
    u8 *buf;
    if (!f) return 0;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
    n = ftell(f);
    if (n < 0) { fclose(f); return 0; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return 0; }
    buf = (u8*)xmalloc((size_t)n + 1);
    if (n && fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return 0; }
    fclose(f);
    *lenp = (u32)n;
    return buf;
}

static int rk_volume_validate(RkVolume *v, u32 expect_index)
{
    u32 f;
    if (v->len < 59u) return 0;
    f = v->len - 46u;
    if (v->data[f] != 0xAC) return 0;
    if (get32le(v->data + f + 1u) != 32u) return 0;
    if (v->data[f + 37u] != 32u) return 0;
    v->base = get64le(v->data + f + 5u);
    if (v->base.hi != 0 || v->base.lo > v->len - 59u) return 0;
    if (v->data[v->base.lo] != 0xAA) return 0;
    v->index = get32le(v->data + f + 13u);
    if (expect_index != 0xFFFFFFFFu && v->index != expect_index) return 0;
    return 1;
}

static char *rk_volume_name(const char *arcname, u32 idx, u32 nvols)
{
    char suffix[32];
    if (idx + 1u == nvols) return xstrdup(arcname);
    sprintf(suffix, ".k%02u", idx);
    return rk_replace_ext(arcname, suffix);
}

static int rk_file_footer_index(const char *path, u32 *idx_out)
{
    FILE *f = rk_fopen(path, "rb");
    u8 foot[46];
    long sz;
    if (!f) return 0;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
    sz = ftell(f);
    if (sz < 59 || fseek(f, sz - 46, SEEK_SET) != 0 ||
        fread(foot, 1, 46, f) != 46 || foot[0] != 0xAC ||
        get32le(foot + 1) != 32u || foot[37] != 32u) {
        fclose(f);
        return 0;
    }
    fclose(f);
    *idx_out = get32le(foot + 13);
    return 1;
}

static char *rk_sfx_final_volume(const char *arcname)
{
    size_t n = strlen(arcname);
    char *cand;
    u32 arc_idx = 0, cand_idx = 0;
    if (n >= 3u &&
        arcname[n - 3u] == '.' &&
        (arcname[n - 2u] == 'r' || arcname[n - 2u] == 'R') &&
        (arcname[n - 1u] == 'k' || arcname[n - 1u] == 'K'))
        return 0;
    /* Any non-.rk SFX name may be volume 0 of a multi-volume archive; the
     * final .rk sibling carries the last volume index. */
    if (!rk_file_footer_index(arcname, &arc_idx) || arc_idx != 0u)
        return 0;
    cand = rk_replace_ext(arcname, ".rk");
    if (!rk_file_footer_index(cand, &cand_idx) || cand_idx == 0u) {
        free(cand);
        return 0;
    }
    return cand;
}

static void rk_free_volumes(RkVolSet *vs)
{
    u32 i;
    if (vs->vols) {
        for (i = 0; i < vs->nvols; i++) free(vs->vols[i].data);
        free(vs->vols);
    }
    vs->vols = 0;
    vs->nvols = 0;
}

/* Returns 1 on success, 0 for invalid archive/missing volume, -1 if the
 * main archive file itself cannot be read. */
static int rk_load_volumes(const char *arcname, const char *vol0_hint,
                           RkVolSet *vs)
{
    u8 *fin;
    u32 flen = 0;
    u32 last, i;
    RkVolume vtmp;
    memset(vs, 0, sizeof(*vs));
    fin = read_whole_file(arcname, &flen);
    if (!fin) return -1;
    vtmp.data = fin;
    vtmp.len = flen;
    vtmp.base.lo = vtmp.base.hi = 0;
    vtmp.index = 0;
    if (!rk_volume_validate(&vtmp, 0xFFFFFFFFu)) {
        free(fin);
        return 0;
    }
    last = vtmp.index;
    if (last > 4095u) {
        free(fin);
        return 0;
    }
    vs->nvols = last + 1u;
    vs->vols = (RkVolume*)xmalloc(sizeof(RkVolume) * vs->nvols);
    memset(vs->vols, 0, sizeof(RkVolume) * vs->nvols);
    vs->vols[last] = vtmp;
    for (i = 0; i < last; i++) {
        char *nm = rk_volume_name(arcname, i, last + 1u);
        u32 vlen = 0;
        u8 *d = read_whole_file(nm, &vlen);
        RkVolume vv;
        free(nm);
        if (!d && i == 0 && vol0_hint)
            d = read_whole_file(vol0_hint, &vlen);
        if (!d && i == 0) {
            char *alt = rk_replace_ext(arcname, ".exe");
            d = read_whole_file(alt, &vlen);
            free(alt);
            if (!d) {
                alt = rk_replace_ext(arcname, ".sfx");
                d = read_whole_file(alt, &vlen);
                free(alt);
            }
        }
        if (!d) {
            rk_free_volumes(vs);
            return 0;
        }
        vv.data = d;
        vv.len = vlen;
        vv.base.lo = vv.base.hi = 0;
        vv.index = 0;
        if (!rk_volume_validate(&vv, i)) {
            free(d);
            rk_free_volumes(vs);
            return 0;
        }
        vs->vols[i] = vv;
    }
    return 1;
}

/* Read a data-block stream from its first frame across volume boundaries.
 * First frame marker is 0xA0 (plain) or 0xB0 (encrypted); continuation
 * frames in later volumes use marker+1 (0xA1/0xB1). */
static int rk_collect_block_stream(const RkVolSet *vs, u32 volidx, U64 off,
                                   u8 *outmarker, u8 **outbuf, u32 *outlen)
{
    MBuf mb;
    RkVolume *v;
    u32 pos;
    u8 m0 = 0;
    int first = 1;
    if (volidx >= vs->nvols) return 0;
    v = &vs->vols[volidx];
    if (off.hi != 0 || off.lo > v->len - v->base.lo) return 0;
    pos = v->base.lo + off.lo;
    mb_init(&mb);
    /* In multi-volume SFX archives the first executable volume can contain
     * only the stub/header/footer; its block record still uses volume 0 /
     * offset 13 while the actual first frame begins in the next volume. */
    while (first && volidx + 1u < vs->nvols && pos >= v->len - 46u) {
        RkVolume *nv = &vs->vols[volidx + 1u];
        u32 npos = nv->base.lo + 13u;
        if (npos < nv->len - 46u &&
            (nv->data[npos] == 0xA0u || nv->data[npos] == 0xB0u)) {
            volidx++;
            v = nv;
            pos = npos;
        } else {
            break;
        }
    }
    for (;;) {
        u32 fstart = v->len - 46u;
        u32 len;
        u8 marker;
        if (pos < v->base.lo + 13u || pos > fstart || fstart - pos < 9u)
            goto fail;
        marker = v->data[pos];
        len = get32le(v->data + pos + 1u);
        if (len > fstart - pos - 9u) goto fail;
        if (first) {
            if (marker != 0xA0u && marker != 0xB0u) goto fail;
            m0 = marker;
            first = 0;
        } else if (marker != (u8)(m0 + 1u)) {
            goto fail;
        }
        if (get32le(v->data + pos + 5u + len) != len) goto fail;
        mb_putmem(&mb, v->data + pos + 5u, len);
        pos += 5u + len + 4u;
        if (pos == fstart && volidx + 1u < vs->nvols) {
            RkVolume *nv = &vs->vols[volidx + 1u];
            u32 npos = nv->base.lo + 13u;
            if (npos < nv->len - 46u &&
                nv->data[npos] == (u8)(m0 + 1u)) {
                volidx++;
                v = nv;
                pos = npos;
                continue;
            }
        }
        break;
    }
    if (mb.len == 0) goto fail;
    *outmarker = m0;
    *outbuf = mb.p;
    *outlen = mb.len;
    return 1;
fail:
    mb_free(&mb);
    return 0;
}

/* Read a metadata section across volume boundaries, concatenating frame
 * chunks into one compressed payload (and decrypting it if needed). */
static int rk_load_section(const RkVolSet *vs, u32 volidx, U64 off, u8 expect,
                           u8 **outbuf, u32 *outlen)
{
    MBuf mb;
    RkVolume *v;
    u32 pos;
    u8 m0 = 0;
    int isenc = 0;
    int first = 1;
    u8 *raw;
    u32 rawlen;
    if (volidx >= vs->nvols) return 0;
    v = &vs->vols[volidx];
    if (off.hi != 0 || off.lo > v->len - v->base.lo) return 0;
    pos = v->base.lo + off.lo;
    mb_init(&mb);
    for (;;) {
        u32 fstart = v->len - 46u;
        u32 len;
        u8 marker;
        if (pos < v->base.lo + 13u || pos > fstart || fstart - pos < 9u)
            goto fail;
        marker = v->data[pos];
        len = get32le(v->data + pos + 1u);
        if (len > fstart - pos - 9u) goto fail;
        if (first) {
            if (marker == expect || marker == (u8)(expect - 0x20u)) {
                isenc = 0;
            } else if (marker == (u8)(expect + 0x10u) ||
                       marker == (u8)(expect - 0x10u)) {
                isenc = 1;
            } else {
                goto fail;
            }
            m0 = marker;
            first = 0;
        } else if (marker != (u8)(m0 + 1u)) {
            goto fail;
        }
        if (get32le(v->data + pos + 5u + len) != len) goto fail;
        mb_putmem(&mb, v->data + pos + 5u, len);
        pos += 5u + len + 4u;
        if (pos == fstart && volidx + 1u < vs->nvols) {
            RkVolume *nv = &vs->vols[volidx + 1u];
            u32 npos = nv->base.lo + 13u;
            if (npos < nv->len - 46u &&
                nv->data[npos] == (u8)(m0 + 1u)) {
                volidx++;
                v = nv;
                pos = npos;
                continue;
            }
        }
        break;
    }
    raw = mb.p;
    rawlen = mb.len;
    if (!raw) {
        raw = (u8*)xmalloc(1);
        rawlen = 0;
    }
    if (isenc) {
        u8 *dec;
        if (!g_arc_encrypted || (rawlen & 15u) != 0u) {
            free(raw);
            return 0;
        }
        dec = (u8*)xmalloc(rawlen ? rawlen : 1);
        if (!rk_decrypt_buffer(&g_arc_cipher, raw, rawlen, dec)) {
            free(raw);
            free(dec);
            return 0;
        }
        free(raw);
        raw = dec;
    }
    *outbuf = raw;
    *outlen = rawlen;
    return 1;
fail:
    mb_free(&mb);
    return 0;
}

static int mkdirs_for(char *fullpath)
{
    char *p = fullpath;
    while (*p) {
        if (*p == '\\' || *p == '/') {
            char save = *p;
            if (p != fullpath && !(p[-1] == ':')) {
                *p = 0;
                rk_create_dir(fullpath, 0);
                *p = save;
            }
        }
        p++;
    }
    return 1;
}

static int member_path_safe(const char *name)
{
    const char *p = name;
    if (!p || !*p) return 0;
    if (p[0] == '\\' || p[0] == '/') return 0;
    if (p[0] && p[1] == ':') return 0;
    while (*p) {
        const char *q = p;
        while (*q && *q != '\\' && *q != '/') ++q;
        if ((q - p) == 2 && p[0] == '.' && p[1] == '.') return 0;
        p = q;
        while (*p == '\\' || *p == '/') ++p;
    }
    return 1;
}

/* ---------------- legacy WinRK 1.14 compression methods ---------------- */
typedef struct {
    int kind; /* 0 = ROLZ, 1 = PPMD/PPMZ, 3/4 = bitstream */
    RolzLegDec *r;
    bsleg_dec *b;
    PpmdLegDec *p;
} LegByteCtx;

static int leg_src_get(void *ctx)
{
    LegByteCtx *c = (LegByteCtx*)ctx;
    int v;
    if (c->kind == 0) {
        v = rolzleg_decode_byte(c->r);
    } else if (c->kind == 1) {
        v = ppmdleg_decode(c->p);
    } else if (c->kind == 3 || c->kind == 4) {
        v = bsleg_decode_byte(c->b);
    } else {
        return -1;
    }
    return v < 0 ? -1 : v;
}

static int leg_decode_one_stream(const u8 *src, u32 srclen, int method,
                                 u32 model_size, int order, int variant,
                                 int is_main, u8 *out, u32 outlen,
                                 u32 *consumed)
{
    if (outlen == 0u) {
        *consumed = 0;
        return 1;
    }
    if (method == 0) {
        RolzLegDec *r = rolzleg_open(src, srclen, model_size);
        int ok;
        if (!r) return 0;
        ok = rolzleg_decode(r, out, outlen);
        *consumed = rolzleg_input_consumed(r);
        rolzleg_close(r);
        return ok;
    }
    if (method == 1) {
        PpmdLegDec *d;
        u32 i;
        int ok = 1;
        (void)is_main;
        d = ppmdleg_open(src, srclen, model_size, order, variant);
        if (!d) return 0;
        for (i = 0; i < outlen; i++) {
            int c = ppmdleg_decode(d);
            if (c < 0) { ok = 0; break; }
            out[i] = (u8)c;
        }
        *consumed = ppmdleg_consumed(d);
        ppmdleg_close(d);
        return ok;
    }
    if (method == 3 || method == 4) {
        bsleg_dec *b = bsleg_open(src, srclen, order, method == 3);
        u32 i;
        int ok = 1;
        if (!b) return 0;
        for (i = 0; i < outlen; i++) {
            int c = bsleg_decode_byte(b);
            if (c < 0) { ok = 0; break; }
            out[i] = (u8)c;
        }
        *consumed = bsleg_consumed(b);
        bsleg_close(b);
        return ok;
    }
    return 0;
}

static int decompress_legacy_generic(const u8 *p, u32 len, u8 *out, u32 outlen)
{
    int method;
    u32 pos = 2;
    u32 model_size = 0x200000u;
    int order = 20;
    int variant = 0;
    u32 consumed = 0;
    if (len < 3) return 0;
    method = p[pos++];
    if (method == 0) {
        if (pos + 4u > len) return 0;
        model_size = get32le(p + pos);
        pos += 4u;
    } else if (method == 1) {
        u32 hf;
        if (pos + 8u > len) return 0;
        model_size = get32le(p + pos);
        hf = get32le(p + pos + 4);
        variant = (int)(hf & 0xFFFFu);
        order = (int)((hf >> 16) & 0xFFFFu);
        pos += 8u;
    } else if (method == 3 || method == 4) {
        if (pos + 1u > len) return 0;
        order = p[pos++];
    } else {
        return 0;
    }
    if (!leg_decode_one_stream(p + pos, len - pos, method, model_size, order,
                               variant, 1, out, outlen, &consumed))
        return 0;
    return 1;
}

static int decompress_legacy_text(const u8 *p, u32 len, u8 *out, u32 outlen)
{
    u32 outer, pos, flags, frag_count;
    u32 model_size = 0x200000u;
    int method, order = 20, variant = 0;
    u8 custom[256];
    u32 custom_count = 0;
    u8 *kinds = 0, *comp = 0;
    u32 *f4 = 0, *f8 = 0, *fc = 0, *f10 = 0;
    const u8 **sides = 0;
    u8 *side_a = 0, *side_b = 0;
    u32 side_a_len = 0, side_b_len = 0;
    LegByteCtx ctx;
    int ok = 0;
    u32 i, si;

    if (len < 8u) return 0;
    outer = (u32)p[0] | ((u32)p[1] << 8);
    if (outer < 2u || outer > 4u) return 0;
    pos = 2u;
    method = p[pos++];
    if (method == 0) {
        if (pos + 4u > len) return 0;
        model_size = get32le(p + pos);
        pos += 4u;
    } else if (method == 1) {
        u32 hf;
        if (pos + 8u > len) return 0;
        model_size = get32le(p + pos);
        hf = get32le(p + pos + 4);
        variant = (int)(hf & 0xFFFFu);
        order = (int)((hf >> 16) & 0xFFFFu);
        pos += 8u;
    } else if (method == 3 || method == 4) {
        if (pos + 1u > len) return 0;
        order = p[pos++];
    } else {
        return 0;
    }
    if (pos + 5u > len) return 0;
    flags = p[pos++];
    frag_count = get32le(p + pos);
    pos += 4u;
    if (frag_count > 1000000u) return 0;

    kinds = (u8*)xmalloc(frag_count ? frag_count : 1);
    comp = (u8*)xmalloc(frag_count ? frag_count : 1);
    f4 = (u32*)xmalloc(sizeof(u32) * (frag_count ? frag_count : 1));
    f8 = (u32*)xmalloc(sizeof(u32) * (frag_count ? frag_count : 1));
    fc = (u32*)xmalloc(sizeof(u32) * (frag_count ? frag_count : 1));
    f10 = (u32*)xmalloc(sizeof(u32) * (frag_count ? frag_count : 1));
    sides = (const u8**)xmalloc(sizeof(u8*) * (frag_count ? frag_count : 1));
    if (frag_count) {
        memset(kinds, 0, frag_count);
        memset(comp, 0, frag_count);
        memset(f4, 0, sizeof(u32) * frag_count);
        memset(f8, 0, sizeof(u32) * frag_count);
        memset(fc, 0, sizeof(u32) * frag_count);
        memset(f10, 0, sizeof(u32) * frag_count);
        memset((void*)sides, 0, sizeof(u8*) * frag_count);
    }

    for (i = 0; i < frag_count; i++) {
        u8 raw;
        if (pos >= len) goto done;
        raw = p[pos++];
        kinds[i] = (u8)(raw & 0x7Fu);
        comp[i] = (u8)((raw & 0x80u) ? 1u : 0u);
    }
    if (flags & 8u) {
        u32 iters = 0;
        for (;;) {
            u8 b1, b2;
            if (iters++ >= 256u || pos + 2u > len) goto done;
            b1 = p[pos++];
            if (b1 == 0) break;
            b2 = p[pos++];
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
    }
    if (flags & 1u) {
        u32 sc[2];
        for (i = 0; i < frag_count; i++) {
            if (comp[i]) {
                if (pos + 16u > len) goto done;
                f4[i] = get32le(p + pos);
                f8[i] = get32le(p + pos + 4);
                fc[i] = get32le(p + pos + 8);
                f10[i] = get32le(p + pos + 12);
                pos += 16u;
                if (f4[i] > len - pos) goto done;
                sides[i] = p + pos;
                pos += f4[i];
            }
        }
        if (pos + 8u > len) goto done;
        sc[0] = get32le(p + pos);
        sc[1] = get32le(p + pos + 4);
        pos += 8u;
        for (si = 0; si < 2u; si++) {
            u32 cnt = sc[si];
            u8 *tmp;
            u32 used = 0;
            if (!cnt) continue;
            tmp = (u8*)xmalloc(cnt);
            if (!leg_decode_one_stream(p + pos, len - pos, method,
                                       model_size, order, variant, 0,
                                       tmp, cnt, &used)) {
                free(tmp);
                goto done;
            }
            if (used > len - pos) { free(tmp); goto done; }
            pos += used;
            if (si == 0) { side_a = tmp; side_a_len = cnt; }
            else { side_b = tmp; side_b_len = cnt; }
        }
    } else {
        /* Flags bit 0 clear: the main codec stream follows directly.
           Descriptor bytes are metadata only and have no field payload. */
    }

    memset(&ctx, 0, sizeof(ctx));
    ctx.kind = method;
    if (method == 0) {
        ctx.r = rolzleg_open(p + pos, len - pos, model_size);
        if (!ctx.r) goto done;
    } else if (method == 1) {
        ctx.p = ppmdleg_open(p + pos, len - pos, model_size, order,
                             variant | 0x10);
        if (!ctx.p) goto done;
    } else if (method == 3 || method == 4) {
        ctx.b = bsleg_open(p + pos, len - pos, order, method == 3);
        if (!ctx.b) goto done;
    } else {
        goto done;
    }
    ok = winrk_text_decode_raw(outer, flags, custom, custom_count,
                               frag_count, kinds, comp, f4, f8, fc, f10, sides,
                               side_a, side_a_len, side_b, side_b_len,
                               leg_src_get, &ctx, out, outlen);
    if (ctx.r) rolzleg_close(ctx.r);
    if (ctx.p) ppmdleg_close(ctx.p);
    if (ctx.b) bsleg_close(ctx.b);

done:
    free(kinds); free(comp); free(f4); free(f8); free(fc); free(f10);
    free((void*)sides); free(side_a); free(side_b);
    return ok;
}

static void rk_note_payload_method(const u8 *p, u32 len)
{
    int m = -1;
    int inner;
    if (g_rk_detected_method >= 0 || !p || len < 3u) return;
    if (p[0] == 0u && p[1] == 0u) {
        m = 0;
    } else if (p[0] == 1u && p[1] == 0u) {
        inner = (int)p[2];
        if (inner == 0) m = RK_METHOD_LEGACY_ROLZ;
        else if (inner == 1) {
            int variant = (len > 7u) ? (int)p[7] : 0;
            m = (variant == 6) ? RK_METHOD_LEGACY_PPMD
                               : RK_METHOD_LEGACY_PPMZ;
        } else if (inner == 3) m = RK_METHOD_LEGACY_BSLSB;
        else if (inner == 4) m = RK_METHOD_LEGACY_BSMSB;
        else if (inner >= 5) m = inner;
    } else if (p[0] >= 2u && p[0] <= 4u && p[1] == 0u) {
        inner = (int)p[2];
        if (inner == 14) m = 14;
        else if (inner == 0) m = RK_METHOD_LEGACY_ROLZ;
        else if (inner == 1) {
            int variant = (len > 7u) ? (int)p[7] : 0;
            m = (variant == 6) ? RK_METHOD_LEGACY_PPMD
                               : RK_METHOD_LEGACY_PPMZ;
        } else if (inner == 3) m = RK_METHOD_LEGACY_BSLSB;
        else if (inner == 4) m = RK_METHOD_LEGACY_BSMSB;
    }
    if (m >= 0) g_rk_detected_method = m;
}

static int rk_method_compatible(int method, int legacy)
{
    if (legacy)
        return method == 0 || method == RK_METHOD_LEGACY_ROLZ ||
               method == RK_METHOD_LEGACY_BSLSB ||
               method == RK_METHOD_LEGACY_BSMSB ||
               method == RK_METHOD_LEGACY_PPMD ||
               method == RK_METHOD_LEGACY_PPMZ;
    return method == 0 || method == 5 || (method >= 6 && method <= 9) ||
           method == 11 || method == 12 || method == 14 || method == 15;
}

static int decompress_payload(const u8 *p, u32 len, u8 *out, u32 outlen)
{
    rk_note_payload_method(p, len);
    if (len < 2) return 0;
    if (p[0] == 0 && p[1] == 0) {
        u32 rawlen = len - 2;
        if (rawlen < outlen) return 0;
        memcpy(out, p + 2, outlen);
        return 1;
    }
    if (p[0] >= 2 && p[0] <= 4 && p[1] == 0) {
        if (p[2] == 14)
            return ppmd_text_decompress(p, len, out, outlen);
        if (p[2] == 0 || p[2] == 1 || p[2] == 3 || p[2] == 4)
            return decompress_legacy_text(p, len, out, outlen);
    }
    if (p[0] == 1 && p[1] == 0) {
        int method = p[2];
        u32 mem = get32le(p + 3);
        if (method == 0 || method == 1 || method == 3 || method == 4)
            return decompress_legacy_generic(p, len, out, outlen);
        if (method == 11) {
            u32 a5 = p[7];
            const u8 *cdata = p + 8;
            u32 clen = len - 8;
            void *dec;
            int got;
            dec = rc_dec_open(cdata, clen, mem, 0, a5, 1);
            got = rc_dec_read(dec, out, outlen);
            rc_dec_close(dec);
            return got == (int)outlen;
        }
        if (method == 12) {
            u32 a5 = p[7];
            const u8 *cdata = p + 8;
            u32 clen = len - 8;
            void *dec;
            int got;
            dec = rc_dec_open(cdata, clen, mem, 0, a5, 0);
            got = rc_dec_read(dec, out, outlen);
            rc_dec_close(dec);
            return got == (int)outlen;
        }
        if (method == 15) {
            const u8 *cdata = p + 7;
            u32 clen = len - 7;
            void *dec;
            int got;
            dec = rc_dec_open(cdata, clen, mem, 1, 8, 1);
            got = rc_dec_read(dec, out, outlen);
            rc_dec_close(dec);
            return got == (int)outlen;
        }
        if (method == 5)
            return pwcm_decompress(p, len, out, outlen);
        if (method >= 6 && method <= 9)
            return fpw_decompress(p, len, out, outlen);
        fprintf(stderr, "rkarc: unsupported compression method %d\n", method);
        return 0;
    }
    fprintf(stderr, "rkarc: unsupported block type %u\n", (unsigned)p[0]);
    return 0;
}

static int decompress_block(const RkVolSet *vs, RkBlock *blks, u32 nb,
                            u32 bidx, u8 *out, u32 outlen)
{
    U64 off;
    u8 *raw = 0;
    u32 rawlen = 0;
    u8 marker = 0;
    u8 *dec = 0;
    int ok;
    if (bidx >= nb) return 0;
    off = blks[bidx].offset;
    if (!rk_collect_block_stream(vs, blks[bidx].field0, off,
                                 &marker, &raw, &rawlen))
        return 0;
    if (marker == 0xB0u) {
        if (!g_arc_encrypted || (rawlen & 15u) != 0u) {
            free(raw);
            return 0;
        }
        dec = (u8*)xmalloc(rawlen ? rawlen : 1);
        if (!rk_decrypt_buffer(&g_arc_cipher, raw, rawlen, dec)) {
            free(raw);
            free(dec);
            return 0;
        }
        free(raw);
        raw = dec;
    } else if (marker != 0xA0u) {
        free(raw);
        return 0;
    }
    ok = decompress_payload(raw, rawlen, out, outlen);
    free(raw);
    return ok;
}

static void rk_apply_member_metadata(const char *path, const u8 t4[4], u32 attr)
{
    u16 d = (u16)(((u16)t4[0] << 8) | t4[1]);
    u16 t = (u16)(((u16)t4[2] << 8) | t4[3]);
    if (d != 0) {
        SYSTEMTIME st;
        FILETIME ft;
        HANDLE h;
        memset(&st, 0, sizeof(st));
        st.wYear = (WORD)(((d >> 9) & 0x7Fu) + 1980u);
        st.wMonth = (WORD)((d >> 5) & 0x0Fu);
        st.wDay = (WORD)(d & 0x1Fu);
        st.wHour = (WORD)((t >> 11) & 0x1Fu);
        st.wMinute = (WORD)((t >> 5) & 0x3Fu);
        st.wSecond = (WORD)((t & 0x1Fu) * 2u);
        if (st.wMonth >= 1 && st.wMonth <= 12 && st.wDay >= 1 &&
            SystemTimeToFileTime(&st, &ft)) {
            h = rk_create_file(path, FILE_WRITE_ATTRIBUTES,
                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                            0, OPEN_EXISTING, 0, 0);
            if (h != INVALID_HANDLE_VALUE) {
                SetFileTime(h, 0, 0, &ft);
                CloseHandle(h);
            }
        }
    }
    if (attr != 0u) {
        DWORD a = (DWORD)(attr & 0xFFFFu);
        if ((a & FILE_ATTRIBUTE_DIRECTORY) != 0u) a &= ~FILE_ATTRIBUTE_DIRECTORY;
        if (a != 0u) rk_set_attr(path, a);
    }
}

static int cmd_extract_or_list(const char *arcname, const char *dest,
                               int listonly, int testonly,
                               const char *password, int password_utf8)
{
    RkVolSet vs;
    u8 *arc = 0;
    u32 arclen = 0;
    u32 vol, cd, hdr;
    RkFile *files = 0;
    RkFrag *frags = 0;
    RkBlock *blks = 0;
    u32 nfiles, nfrags, nblocks, i;
    U64 off_files, off_frags, off_blocks, total_size;
    u32 files_vol, frags_vol, blocks_vol;
    const u8 *sp;
    u32 slen;
    Sec sec;
    int ok = 0;
    int legacy_meta = 0;
    int salted = 0;
    u8 *secbuf = 0;
    int lr;
    char *resolved_name = 0;
    const char *load_name = arcname;

    memset(&vs, 0, sizeof(vs));
    resolved_name = rk_sfx_final_volume(arcname);
    if (resolved_name) load_name = resolved_name;
    lr = rk_load_volumes(load_name, resolved_name ? arcname : 0, &vs);
    free(resolved_name);
    if (lr < 0) {
        fprintf(stderr, "rkarc: cannot read '%s'\n", arcname);
        return 1;
    }
    if (lr == 0) {
        fprintf(stderr, "rkarc: not a WinRK archive (or unsupported container)\n");
        goto done;
    }
    arc = vs.vols[vs.nvols - 1u].data;
    arclen = vs.vols[vs.nvols - 1u].len;
    vol = arclen - 46u;
    {
        u32 hl;
        hl = get32le(arc + vol - 4u);
        if (hl < 68u || hl > arclen - 55u) goto bad;
        cd = arclen - 55u - hl;
        if (arc[cd] != 0xCD) goto bad;
        if (get32le(arc + cd + 1u) != hl) goto bad;
    }
    hdr = cd + 5u;
    /* timestamp/version bytes hdr..hdr+7 */
    nfiles = get32le(arc + hdr + 8u);
    files_vol = get32le(arc + hdr + 12u);
    off_files = get64le(arc + hdr + 16u);
    nfrags = get32le(arc + hdr + 24u);
    frags_vol = get32le(arc + hdr + 28u);
    off_frags = get64le(arc + hdr + 32u);
    nblocks = get32le(arc + hdr + 40u);
    blocks_vol = get32le(arc + hdr + 44u);
    off_blocks = get64le(arc + hdr + 48u);
    g_arc_encrypted = 0;
    if (get32le(arc + hdr + 56) & 1u) {
        u32 moff = hdr + 60u;
        u32 hl = get32le(arc + cd + 1);
        u8 mb;
        int method, keylen;
        const u8 *salt = 0;
        const u8 *ver = 0;
        u32 saltlen = 0;
        u32 totaloff;
        u8 key[32];
        u8 chk[20];
        if (!password) {
            fprintf(stderr, "rkarc: archive is encrypted; password required (-p)\n");
            goto done;
        }
        if (hl <= 60u || moff >= arclen) goto bad;
        mb = arc[moff];
        if (mb & 0x80u) { method = (int)(mb & 0x7Fu); salted = 1; }
        else { method = (int)mb; salted = 0; }
        keylen = rk_cipher_keylen(method);
        if (keylen <= 0) goto bad;
        if (salted) {
            saltlen = (u32)keylen;
            if (hl < 68u + 1u + saltlen + 20u) goto bad;
            if (moff + 1u + saltlen + 20u > arclen) goto bad;
            salt = arc + moff + 1u;
            ver = salt + saltlen;
            if (password_utf8)
                rk_kdf_salted_utf8(method, password, salt, saltlen, key);
            else
                rk_kdf_salted(method, password, salt, saltlen, key);
        } else {
            if (hl < 89u || moff + 1u + 20u > arclen) goto bad;
            ver = arc + moff + 1u;
            if (password_utf8)
                rk_kdf_legacy_utf8(method, password, key);
            else
                rk_kdf_legacy(method, password, key);
        }
        rk_verifier(key, (u32)keylen, chk);
        if (memcmp(chk, ver, 20) != 0) {
            fprintf(stderr, "rkarc: invalid password\n");
            goto done;
        }
        if (!rk_block_setkey(&g_arc_cipher, method, key, (u32)keylen)) goto bad;
        totaloff = moff + 1u + saltlen + 20u;
        if (totaloff + 8u > hdr + hl) goto bad;
        total_size = get64le(arc + totaloff);
        (void)total_size;
        g_arc_encrypted = 1;
    } else {
        if (get32le(arc + cd + 1) < 68u) goto bad;
        total_size = get64le(arc + hdr + 60);
        (void)total_size;
    }
    if (nfiles == 0 && nfrags == 0 && nblocks == 0) {
        ok = 1;
        goto done;
    }
    if (blocks_vol >= vs.nvols || off_blocks.hi != 0) goto bad;
    {
        RkVolume *bv = &vs.vols[blocks_vol];
        if (off_blocks.lo >= bv->len - bv->base.lo) goto bad;
        legacy_meta = ((bv->data[bv->base.lo + off_blocks.lo] & 0xE0u) == 0xA0u);
    }

    files = (RkFile*)xmalloc(sizeof(RkFile) * (nfiles ? nfiles : 1));
    memset(files, 0, sizeof(RkFile) * (nfiles ? nfiles : 1));
    frags = (RkFrag*)xmalloc(sizeof(RkFrag) * (nfrags ? nfrags : 1));
    memset(frags, 0, sizeof(RkFrag) * (nfrags ? nfrags : 1));
    blks = (RkBlock*)xmalloc(sizeof(RkBlock) * (nblocks ? nblocks : 1));
    memset(blks, 0, sizeof(RkBlock) * (nblocks ? nblocks : 1));

    /* files section */
    if (!rk_load_section(&vs, files_vol, off_files, 0xC6, &secbuf, &slen)) goto bad;
    sp = secbuf;
    if (legacy_meta) {
        LegSec ls;
        ls.dec = rolzleg_open(sp, slen, 0x200000u);
        ls.err = 0;
        if (!ls.dec) goto bad;
        for (i = 0; i < nfiles; i++) {
            MBuf nm;
            int c;
            u32 h, nsz;
            U64 fsz;
            mb_init(&nm);
            for (;;) {
                c = leg_getc(&ls);
                if (ls.err) { mb_free(&nm); rolzleg_close(ls.dec); goto bad; }
                if (c == 0) break;
                mb_putc(&nm, c);
                if (nm.len > 65535u) { mb_free(&nm); rolzleg_close(ls.dec); goto bad; }
            }
            mb_putc(&nm, 0);
            files[i].name = (char*)nm.p;
            h = (u32)leg_getc(&ls);
            nsz = (h & 7u) + 1u;
            fsz = leg_be64(&ls, nsz);
            files[i].size = fsz;
            {
                int k;
                for (k = 0; k < 4; ++k)
                    files[i].t4[k] = (u8)leg_getc(&ls) & 0xFFu;
                for (k = 0; k < 8; ++k) (void)leg_getc(&ls);
                files[i].attr = (u32)leg_getc(&ls) & 0xFFu;
            }
            if (ls.err) { rolzleg_close(ls.dec); goto bad; }
        }
        rolzleg_close(ls.dec);
    } else {
    sec.dec = rc_dec_open(sp, slen, 0x400000, 0, 8, 1);
    sec.err = 0;
    for (i = 0; i < nfiles; i++) {
        MBuf nm;
        int c;
        mb_init(&nm);
        for (;;) {
            c = sec_getc(&sec);
            if (c == 0) break;
            mb_putc(&nm, c);
            if (nm.len > 65535u) { mb_free(&nm); rc_dec_close(sec.dec); goto bad; }
        }
        mb_putc(&nm, 0);
        files[i].name = (char*)nm.p;
    }
    for (i = 0; i < nfiles; i++) files[i].attr = sec_var32(&sec);
    for (i = 0; i < nfiles; i++) sec_bytes(&sec, files[i].t4, 4);
    for (i = 0; i < nfiles; i++) files[i].size = sec_var64(&sec);
    rc_dec_close(sec.dec);
    if (sec.err) goto bad;
    }
    free(secbuf);
    secbuf = 0;

    /* fragments section */
    if (!rk_load_section(&vs, frags_vol, off_frags, 0xC4, &secbuf, &slen)) goto bad;
    sp = secbuf;
    if (legacy_meta) {
        LegSec ls;
        ls.dec = rolzleg_open(sp, slen, 0x200000u);
        ls.err = 0;
        if (!ls.dec) goto bad;
        for (i = 0; i < nfrags; i++) {
            u32 h1, h2, n0, n16, n24, n4, n8;
            U64 f0, q16, q24, f4, q8, crc;
            h1 = (u32)leg_getc(&ls);
            n0 = (h1 & 3u) + 1u;
            n16 = ((h1 >> 2) & 7u) + 1u;
            n24 = ((h1 >> 5) & 7u) + 1u;
            f0 = leg_be64(&ls, n0);
            q16 = leg_be64(&ls, n16);
            q24 = leg_be64(&ls, n24);
            h2 = (u32)leg_getc(&ls);
            n4 = (h2 & 3u) + 1u;
            n8 = ((h2 >> 2) & 7u) + 1u;
            f4 = leg_be64(&ls, n4);
            q8 = leg_be64(&ls, n8);
            crc = leg_be64(&ls, 4);
            if (ls.err) { rolzleg_close(ls.dec); goto bad; }
            frags[i].block = f0.lo;
            frags[i].file = f4.lo;
            frags[i].start = q8;
            frags[i].size = q16;
            frags[i].field24 = q24;
            frags[i].flags = (u8)(h2 & 0xE0u);
            frags[i].crc = crc.lo;
            if (frags[i].block >= nblocks || frags[i].file >= nfiles) {
                rolzleg_close(ls.dec); goto bad;
            }
        }
        rolzleg_close(ls.dec);
    } else {
    sec.dec = rc_dec_open(sp, slen, 0x400000, 0, 8, 1);
    sec.err = 0;
    {
        u32 assigned = 0;
        u32 last_file = 0;
        while (assigned < nfrags) {
            u32 d = sec_var32(&sec);
            u32 fi = last_file + d;
            U64 done;
            done.lo = done.hi = 0;
            last_file = fi;
            if (fi >= nfiles) { rc_dec_close(sec.dec); goto bad; }
            for (;;) {
                u32 idx = sec_var32(&sec);
                U64 sz = sec_var64(&sec);
                if (idx >= nfrags) { rc_dec_close(sec.dec); goto bad; }
                frags[idx].file = fi;
                frags[idx].start = done;
                if (u64_is_zero(sz)) {
                    frags[idx].size = u64_sub(files[fi].size, done);
                    done = files[fi].size;
                    assigned++;
                    break;
                } else {
                    frags[idx].size = sz;
                    done = u64_add(done, sz);
                    assigned++;
                    if (assigned > nfrags) { rc_dec_close(sec.dec); goto bad; }
                }
                if (sec.err) { rc_dec_close(sec.dec); goto bad; }
            }
        }
    }
    {
        u32 bsum = 0;
        for (i = 0; i < nfrags; i++) {
            bsum += sec_var32(&sec);
            frags[i].block = bsum;
        }
    }
    for (i = 0; i < nfrags; i += 2) {
        int b = sec_getc(&sec);
        frags[i].flags = (u8)((b & 7) << 5);
        if (i + 1 < nfrags) frags[i + 1].flags = (u8)((b & 0x38) << 2);
    }
    for (i = 0; i < nfrags; i++) frags[i].field24 = sec_var64(&sec);
    for (i = 0; i < nfrags; i++) {
        if (!u64_is_zero(frags[i].size)) {
            u8 cb[4];
            sec_bytes(&sec, cb, 4);
            frags[i].crc = get32le(cb);
        } else frags[i].crc = 0;
    }
    rc_dec_close(sec.dec);
    if (sec.err) goto bad;
    }
    free(secbuf);
    secbuf = 0;

    /* blocks section */
    if (!rk_load_section(&vs, blocks_vol, off_blocks, 0xC2, &secbuf, &slen)) goto bad;
    sp = secbuf;
    if (legacy_meta) {
        LegSec ls;
        ls.dec = rolzleg_open(sp, slen, 0x200000u);
        ls.err = 0;
        if (!ls.dec) goto bad;
        for (i = 0; i < nblocks; i++) {
            u32 h = (u32)leg_getc(&ls);
            u32 nf0 = (h & 3u) + 1u;
            u32 noff = ((h >> 2) & 7u) + 1u;
            U64 f0 = leg_be64(&ls, nf0);
            U64 off = leg_be64(&ls, noff);
            if (ls.err) { rolzleg_close(ls.dec); goto bad; }
            blks[i].field0 = f0.lo;
            blks[i].offset = off;
            if (blks[i].field0 >= vs.nvols) { rolzleg_close(ls.dec); goto bad; }
        }
        rolzleg_close(ls.dec);
    } else {
    sec.dec = rc_dec_open(sp, slen, 0x400000, 0, 8, 1);
    sec.err = 0;
    for (i = 0; i < nblocks; i++) blks[i].field0 = sec_var32(&sec);
    for (i = 0; i < nblocks; i++) blks[i].offset = sec_var64(&sec);
    rc_dec_close(sec.dec);
    if (sec.err) goto bad;
    for (i = 0; i < nblocks; i++)
        if (blks[i].field0 >= vs.nvols) goto bad;
    }
    free(secbuf);
    secbuf = 0;

    if (listonly) {
        for (i = 0; i < nfiles; i++) {
            printf("%10u  %s\n", files[i].size.lo, files[i].name ? files[i].name : "");
        }
        ok = 1;
        goto done;
    }

    if (testonly) {
        u32 j;
        for (j = 0; j < nfrags; j++) {
            u32 total_blk = 0;
            u32 k;
            u8 *blockdata;
            u32 slice_off = 0;
            const char *nm = (frags[j].file < nfiles && files[frags[j].file].name)
                             ? files[frags[j].file].name : (const char*)"file";
            if (!u64_is_zero(frags[j].size) && (frags[j].size.hi != 0 || frags[j].size.lo > 0x7FFFFFFFu)) {
                fprintf(stderr, "rkarc: fragment too large\n");
                goto bad;
            }
            for (k = 0; k < nfrags; k++) {
                if (frags[k].block == frags[j].block && k < j) slice_off += frags[k].size.lo;
                if (frags[k].block == frags[j].block) total_blk += frags[k].size.lo;
            }
            blockdata = (u8*)xmalloc(total_blk ? total_blk : 1);
            if (!decompress_block(&vs, blks, nblocks, frags[j].block,
                                  blockdata, total_blk)) {
                free(blockdata);
                fprintf(stderr, "rkarc: failed to decompress block %u for '%s'\n",
                        frags[j].block, nm);
                goto bad;
            }
            {
                RkCrc crc;
                crc_init(&crc);
                crc_update(&crc, blockdata + slice_off, frags[j].size.lo);
                if (!u64_is_zero(frags[j].size) && frags[j].crc != 0u &&
                    crc_final(&crc) != frags[j].crc) {
                    free(blockdata);
                    fprintf(stderr, "rkarc: CRC mismatch for '%s'\n", nm);
                    goto bad;
                }
            }
            free(blockdata);
        }
        printf("OK: %u file(s), %u fragment(s)\n", nfiles, nfrags);
        ok = 1;
        goto done;
    }

    /* extract files */
    if (dest && *dest) rk_create_dir(dest, 0);
    for (i = 0; i < nfiles; i++) {
        char full[4096];
        char *nm = files[i].name ? files[i].name : (char*)"file";
        FILE *of;
        u32 j;
        if (!member_path_safe(nm)) {
            fprintf(stderr, "rkarc: unsafe archive member path '%s'\n", nm);
            goto bad;
        }
        if (dest && *dest) {
            if (strlen(dest) + strlen(nm) + 2 >= sizeof(full)) { fprintf(stderr,"path too long\n"); goto bad; }
            strcpy(full, dest);
            if (full[0] && full[strlen(full)-1] != '\\' && full[strlen(full)-1] != '/')
                strcat(full, "\\");
            strcat(full, nm);
        } else {
            if (strlen(nm) >= sizeof(full)) { fprintf(stderr,"path too long\n"); goto bad; }
            strcpy(full, nm);
        }
        mkdirs_for(full);
        of = rk_fopen(full, "wb");
        if (!of) { fprintf(stderr, "rkarc: cannot create '%s'\n", full); goto bad; }
        fclose(of);
        for (j = 0; j < nfrags; j++) {
            u32 total_blk = 0;
            u32 k;
            u8 *blockdata;
            u32 slice_off = 0;
            if (frags[j].file != i) continue;
            if (!u64_is_zero(frags[j].size) && (frags[j].size.hi != 0 || frags[j].size.lo > 0x7FFFFFFFu)) {
                fprintf(stderr,"rkarc: fragment too large\n"); goto bad;
            }
            for (k = 0; k < nfrags; k++) {
                if (frags[k].block == frags[j].block && k < j) slice_off += frags[k].size.lo;
                if (frags[k].block == frags[j].block) total_blk += frags[k].size.lo;
            }
            blockdata = (u8*)xmalloc(total_blk ? total_blk : 1);
            if (!decompress_block(&vs, blks, nblocks, frags[j].block,
                                  blockdata, total_blk)) {
                free(blockdata);
                fprintf(stderr, "rkarc: failed to decompress block %u for '%s'\n",
                        frags[j].block, nm);
                goto bad;
            }
            {
                RkCrc crc;
                crc_init(&crc);
                crc_update(&crc, blockdata + slice_off, frags[j].size.lo);
                if (!u64_is_zero(frags[j].size) && frags[j].crc != 0u &&
                    crc_final(&crc) != frags[j].crc) {
                    fprintf(stderr, "rkarc: warning: CRC mismatch for '%s'\n", nm);
                }
            }
            of = rk_fopen(full, "r+b");
            if (!of) { free(blockdata); goto bad; }
            if (fseek(of, (long)frags[j].start.lo, SEEK_SET) != 0) { fclose(of); free(blockdata); goto bad; }
            if (frags[j].size.lo && fwrite(blockdata + slice_off, 1, frags[j].size.lo, of) != frags[j].size.lo) {
                fclose(of); free(blockdata); goto bad;
            }
            fclose(of);
            free(blockdata);
        }
        if (g_rk_preserve_meta)
            rk_apply_member_metadata(full, files[i].t4, files[i].attr);
        if (!g_rk_quiet) printf("Extracted '%s'\n", full);
    }
    ok = 1;
    goto done;
bad:
    fprintf(stderr, "rkarc: invalid or corrupted WinRK archive\n");
done:
    free(secbuf);
    if (files) {
        for (i = 0; i < nfiles; i++) free(files[i].name);
        free(files);
    }
    free(frags);
    free(blks);
    rk_free_volumes(&vs);
    return ok ? 0 : 1;
}

static int opt_take(int argc, char **argv, int *idx,
                    const char *sh, const char *lg, const char **val)
{
    const char *a = argv[*idx];
    size_t sl = strlen(sh), ll = strlen(lg);
    if (strncmp(a, lg, ll) == 0) {
        if (a[ll] == '=') {
            *val = a + ll + 1;
            (*idx)++;
            return 1;
        }
        if (a[ll] == 0) {
            if (*idx + 1 >= argc) return -1;
            *val = argv[++(*idx)];
            (*idx)++;
            return 1;
        }
    }
    if (strncmp(a, sh, sl) == 0) {
        if (a[sl] == 0) {
            if (*idx + 1 >= argc) return -1;
            *val = argv[++(*idx)];
            (*idx)++;
            return 1;
        }
        if (a[sl] == '=') {
            *val = a + sl + 1;
            (*idx)++;
            return 1;
        }
        *val = a + sl;
        (*idx)++;
        return 1;
    }
    return 0;
}

static int opt_take_long(int argc, char **argv, int *idx,
                         const char *lg, const char **val)
{
    const char *a = argv[*idx];
    size_t ll = strlen(lg);
    if (strncmp(a, lg, ll) == 0) {
        if (a[ll] == '=') {
            *val = a + ll + 1;
            (*idx)++;
            return 1;
        }
        if (a[ll] == 0) {
            if (*idx + 1 >= argc) return -1;
            *val = argv[++(*idx)];
            (*idx)++;
            return 1;
        }
    }
    return 0;
}

static char *password_read_stream(FILE *in)
{
    MBuf mb;
    int c;
    mb_init(&mb);
    while ((c = fgetc(in)) != EOF && c != '\n')
        mb_putc(&mb, c);
    if (mb.len && mb.p[mb.len - 1] == '\r')
        mb.len--;
    mb_putc(&mb, 0);
    return (char*)mb.p;
}

static char *password_trim_ascii(char *s)
{
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r'))
        s[--len] = 0;
    return s;
}

static char *password_wide_to_utf8(const WCHAR *w, size_t nchars)
{
    int need;
    char *u;
    while (nchars > 0 && (w[nchars - 1] == (WCHAR)10 ||
                          w[nchars - 1] == (WCHAR)13))
        nchars--;
    if (nchars == 0) {
        u = (char*)xmalloc(1);
        u[0] = 0;
        return u;
    }
    need = WideCharToMultiByte(CP_UTF8, 0, w, (int)nchars, 0, 0, 0, 0);
    if (need < 0) need = 0;
    u = (char*)xmalloc((size_t)need + 1);
    if (need > 0)
        WideCharToMultiByte(CP_UTF8, 0, w, (int)nchars, u, need, 0, 0);
    u[need] = 0;
    return u;
}

static char *password_utf16_to_utf8(const unsigned char *raw, size_t nbytes,
                                    int big_endian)
{
    size_t nchars = nbytes / 2u;
    WCHAR *w;
    char *u;
    size_t i;
    w = (WCHAR*)xmalloc((nchars + 1u) * sizeof(WCHAR));
    for (i = 0; i < nchars; i++) {
        unsigned int c = big_endian
            ? (((unsigned int)raw[i * 2] << 8) | raw[i * 2 + 1])
            : ((unsigned int)raw[i * 2] | ((unsigned int)raw[i * 2 + 1] << 8));
        w[i] = (WCHAR)c;
    }
    w[nchars] = 0;
    u = password_wide_to_utf8(w, nchars);
    free(w);
    return u;
}

static char *password_read_file(const char *path, int force_utf8, int *is_utf8)
{
    FILE *f;
    long n;
    unsigned char *raw;
    char *result;
    *is_utf8 = 0;
    f = rk_fopen(path, "rb");
    if (!f) return 0;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
    n = ftell(f);
    if (n < 0 || n > 65535L) { fclose(f); return 0; }
    if (fseek(f, 0, SEEK_SET) != 0) { fclose(f); return 0; }
    raw = (unsigned char*)xmalloc((size_t)n + 1);
    if (n && fread(raw, 1, (size_t)n, f) != (size_t)n) {
        free(raw);
        fclose(f);
        return 0;
    }
    fclose(f);
    raw[n] = 0;
    if (n >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        result = (char*)xmalloc((size_t)n - 3u + 1u);
        memcpy(result, raw + 3, (size_t)n - 3u);
        result[n - 3] = 0;
        free(raw);
        *is_utf8 = 1;
        return password_trim_ascii(result);
    }
    if (n >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        result = password_utf16_to_utf8(raw + 2, (size_t)n - 2u, 0);
        free(raw);
        *is_utf8 = 1;
        return result;
    }
    if (n >= 2 && raw[0] == 0xFE && raw[1] == 0xFF) {
        result = password_utf16_to_utf8(raw + 2, (size_t)n - 2u, 1);
        free(raw);
        *is_utf8 = 1;
        return result;
    }
    result = (char*)raw;
    if (force_utf8) *is_utf8 = 1;
    return password_trim_ascii(result);
}

static char *password_prompt(int *is_utf8)
{
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    char *s;
    *is_utf8 = 0;
    if (GetConsoleMode(h, &mode)) {
        WCHAR wbuf[1024];
        DWORD nr = 0;
        SetConsoleMode(h, mode & ~(DWORD)ENABLE_ECHO_INPUT);
        fprintf(stderr, "Password: ");
        fflush(stderr);
        if (ReadConsoleW(h, wbuf, 1024, &nr, 0)) {
            s = password_wide_to_utf8(wbuf, (size_t)nr);
            *is_utf8 = 1;
        } else {
            s = (char*)xmalloc(1);
            s[0] = 0;
        }
        SetConsoleMode(h, mode);
        fprintf(stderr, "\n");
        fflush(stderr);
        return s;
    }
    fprintf(stderr, "Password: ");
    fflush(stderr);
    s = password_read_stream(stdin);
    return s;
}

/* Parse password options.  Returns 1 if consumed, 0 if not a password
 * option, or -1 on error (message already printed). */
static int password_option(int argc, char **argv, int *argi,
                           const char **password, char **owned, int *is_utf8)
{
    const char *opt = argv[*argi];
    const char *val = 0;
    char *tmp = 0;
    int r;
    int src_utf8 = 0;
    r = opt_take(argc, argv, argi, "-p", "--password", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", opt);
        return -1;
    }
    if (r > 0) {
        if (*owned) { free(*owned); *owned = 0; }
        *owned = rk_utf8_to_acp_dup(val);
        *password = *owned ? *owned : val;
        *is_utf8 = 0;
        return 1;
    }
    r = opt_take_long(argc, argv, argi, "--password-utf8", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", opt);
        return -1;
    }
    if (r > 0) {
        if (*owned) { free(*owned); *owned = 0; }
        *password = val;
        *is_utf8 = 1;
        return 1;
    }
    r = opt_take_long(argc, argv, argi, "--password-env", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", opt);
        return -1;
    }
    if (r > 0) {
        const char *ev = getenv(val);
        if (!ev) {
            fprintf(stderr, "rkarc: environment variable '%s' is not set\n", val);
            return -1;
        }
        tmp = xstrdup(ev);
        src_utf8 = 0;
    } else {
        r = opt_take_long(argc, argv, argi, "--password-env-utf8", &val);
        if (r < 0) {
            fprintf(stderr, "rkarc: option '%s' requires an argument\n", opt);
            return -1;
        }
        if (r > 0) {
            const char *ev = getenv(val);
            if (!ev) {
                fprintf(stderr, "rkarc: environment variable '%s' is not set\n", val);
                return -1;
            }
            tmp = xstrdup(ev);
            src_utf8 = 1;
        } else {
            r = opt_take_long(argc, argv, argi, "--password-file", &val);
            if (r < 0) {
                fprintf(stderr, "rkarc: option '%s' requires an argument\n", opt);
                return -1;
            }
            if (r > 0) {
                tmp = password_read_file(val, 0, &src_utf8);
                if (!tmp) {
                    fprintf(stderr, "rkarc: cannot read password file '%s'\n", val);
                    return -1;
                }
            } else {
                r = opt_take_long(argc, argv, argi, "--password-file-utf8", &val);
                if (r < 0) {
                    fprintf(stderr, "rkarc: option '%s' requires an argument\n", opt);
                    return -1;
                }
                if (r > 0) {
                    tmp = password_read_file(val, 1, &src_utf8);
                    if (!tmp) {
                        fprintf(stderr, "rkarc: cannot read password file '%s'\n", val);
                        return -1;
                    }
                } else if (!strcmp(opt, "--password-stdin") ||
                           !strcmp(opt, "--password-stdin-utf8")) {
                    (*argi)++;
                    tmp = password_read_stream(stdin);
                    src_utf8 = !strcmp(opt, "--password-stdin-utf8") ? 1 : 0;
                } else if (!strcmp(opt, "--password-prompt")) {
                    (*argi)++;
                    tmp = password_prompt(&src_utf8);
                } else {
                    return 0;
                }
            }
        }
    }
    if (*owned) free(*owned);
    *owned = tmp;
    *password = tmp;
    *is_utf8 = src_utf8;
    return 1;
}

/* Parse legacy text-wrapper creation options.  Returns 1 if consumed,
 * 0 if not a legacy text option, or -1 on error. */
static int legacy_parse_option(int argc, char **argv, int *argi,
                               LegacyCreateOpts *o)
{
    const char *a = argv[*argi];
    const char *val = 0;
    int r;
    if (!strcmp(a, "--no-block-split") || !strcmp(a, "--no-split")) {
        o->block_size = 0;
        (*argi)++;
        return 1;
    }
    r = opt_take(argc, argv, argi, "-P", "--profile", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--compression-profile", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", a);
        return -1;
    }
    if (r > 0) {
        int p = rk_profile_from_name(val);
        if (p == RK_PROFILE_NONE) {
            fprintf(stderr, "rkarc: unknown compression profile '%s'\n", val);
            return -1;
        }
        o->profile = p;
        return 1;
    }
    r = opt_take(argc, argv, argi, "-b", "--block-size", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--split-size", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--max-block-size", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--block-split", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", a);
        return -1;
    }
    if (r > 0) {
        u32 v = 0;
        if (!parse_volume_size(val, &v)) {
            fprintf(stderr, "rkarc: invalid block size '%s'\n", val);
            return -1;
        }
        o->block_size = v;
        return 1;
    }
    if (!strcmp(a, "--side-channel") ||
        !strcmp(a, "--text-side-channel") ||
        !strcmp(a, "--formatting")) {
        o->side_channel = 1;
        o->used = 1;
        (*argi)++;
        return 1;
    }
    r = opt_take_long(argc, argv, argi, "--legacy-text", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--text-outer", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", a);
        return -1;
    }
    if (r > 0) {
        u32 v = 0;
        if (!parse_dec_or_hex_byte(val, &v) || v < 2u || v > 4u) {
            fprintf(stderr, "rkarc: legacy text outer type must be 2, 3 or 4\n");
            return -1;
        }
        o->text_outer = (int)v;
        o->used = 1;
        return 1;
    }
    r = opt_take_long(argc, argv, argi, "--legacy-charset", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--charset", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", a);
        return -1;
    }
    if (r > 0) {
        if (!legacy_add_charset(o, val)) {
            fprintf(stderr, "rkarc: invalid legacy charset range '%s'\n", val);
            return -1;
        }
        return 1;
    }
    r = opt_take_long(argc, argv, argi, "--legacy-text-fragment", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--text-fragment", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", a);
        return -1;
    }
    if (r > 0) {
        u32 v = 0;
        if (!parse_dec_or_hex_byte(val, &v) || (v & 0x7Fu) != 0u ||
            o->frag_count >= LEGACY_MAX_FRAGS) {
            fprintf(stderr, "rkarc: legacy text fragment must be 0x00 or 0x80\n");
            return -1;
        }
        o->frags[o->frag_count++] = (u8)v;
        o->used = 1;
        return 1;
    }
    r = opt_take_long(argc, argv, argi, "--ppmd-memory", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--ppmdj-memory", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", a);
        return -1;
    }
    if (r > 0) {
        u32 v = 0;
        const char *p = val;
        int any = 0;
        while (*p) {
            if (*p < '0' || *p > '9') {
                fprintf(stderr, "rkarc: invalid PPMd memory size '%s'\n", val);
                return -1;
            }
            v = v * 10u + (u32)(*p - '0');
            if (v > 1024u) {
                fprintf(stderr, "rkarc: PPMd memory must be 1..1024 MiB\n");
                return -1;
            }
            any = 1;
            ++p;
        }
        if (!any || v < 1u) {
            fprintf(stderr, "rkarc: PPMd memory must be 1..1024 MiB\n");
            return -1;
        }
        o->ppmd_memory_mb = v;
        o->ppmd_model_opts = 1;
        o->ppmd_memory_set = 1;
        return 1;
    }
    r = opt_take_long(argc, argv, argi, "--ppmd-order", &val);
    if (r == 0)
        r = opt_take_long(argc, argv, argi, "--ppmdj-order", &val);
    if (r < 0) {
        fprintf(stderr, "rkarc: option '%s' requires an argument\n", a);
        return -1;
    }
    if (r > 0) {
        u32 v = 0;
        const char *p = val;
        int any = 0;
        while (*p) {
            if (*p < '0' || *p > '9') {
                fprintf(stderr, "rkarc: invalid PPMd order '%s'\n", val);
                return -1;
            }
            v = v * 10u + (u32)(*p - '0');
            if (v > 16u) {
                fprintf(stderr, "rkarc: PPMd order must be 1..16\n");
                return -1;
            }
            any = 1;
            ++p;
        }
        if (!any || v < 1u) {
            fprintf(stderr, "rkarc: PPMd order must be 1..16\n");
            return -1;
        }
        o->ppmd_order = v;
        o->ppmd_model_opts = 1;
        o->ppmd_order_set = 1;
        return 1;
    }
    return 0;
}

/* ---------------- archive modification commands ---------------- */

typedef struct {
    int method;
    int method_set;
    int enc_method;
    int enc_set;
    u32 volume_size;
    int legacy; /* -1 = preserve source format */
    LegacyCreateOpts legacy_opts;
    const char *password;
    char *password_owned;
    int password_utf8;
} ModifyOpts;

static void modify_opts_init(ModifyOpts *o)
{
    memset(o, 0, sizeof(*o));
    o->legacy = -1;
    legacy_opts_init(&o->legacy_opts);
}

static int parse_modify_options(int argc, char **argv, int *argi,
                                ModifyOpts *o)
{
    const char *val;
    while (*argi < argc) {
        const char *a = argv[*argi];
        int r;
        if (!strcmp(a, "--")) { ++*argi; break; }
        if (a[0] != '-' || !a[1]) break;
        r = password_option(argc, argv, argi, &o->password,
                            &o->password_owned, &o->password_utf8);
        if (r < 0) return -1;
        if (r > 0) continue;
        r = legacy_parse_option(argc, argv, argi, &o->legacy_opts);
        if (r < 0) return -1;
        if (r > 0) continue;
        if (!strcmp(a, "--legacy")) { o->legacy = 1; ++*argi; continue; }
        r = opt_take_long(argc, argv, argi, "--format", &val);
        if (r < 0) {
            fprintf(stderr, "rkarc: option '%s' requires an argument\n", a);
            return -1;
        }
        if (r > 0) {
            if (!strcmp(val, "legacy") || !strcmp(val, "1.14") ||
                !strcmp(val, "winrk114"))
                o->legacy = 1;
            else if (!strcmp(val, "modern") || !strcmp(val, "v2"))
                o->legacy = 0;
            else {
                fprintf(stderr, "rkarc: unknown format '%s'\n", val);
                return -1;
            }
            continue;
        }
        r = opt_take(argc, argv, argi, "-v", "--volume-size", &val);
        if (r < 0) {
            fprintf(stderr, "rkarc: option requires an argument\n");
            return -1;
        }
        if (r > 0) {
            if (!parse_volume_size(val, &o->volume_size)) {
                fprintf(stderr, "rkarc: invalid volume size '%s'\n", val);
                return -1;
            }
            continue;
        }
        r = opt_take(argc, argv, argi, "-m", "--method", &val);
        if (r < 0) {
            fprintf(stderr, "rkarc: option requires an argument\n");
            return -1;
        }
        if (r > 0) {
            o->method = parse_method(val);
            if (o->method < 0) {
                fprintf(stderr, "rkarc: unknown method '%s'\n", val);
                return -1;
            }
            o->method_set = 1;
            o->legacy_opts.method_set = 1;
            continue;
        }
        r = opt_take(argc, argv, argi, "-e", "--encrypt", &val);
        if (r == 0) r = opt_take(argc, argv, argi, "-e", "--cipher", &val);
        if (r < 0) {
            fprintf(stderr, "rkarc: option requires an argument\n");
            return -1;
        }
        if (r > 0) {
            o->enc_method = rk_cipher_from_name(val);
            if (o->enc_method < 0) {
                fprintf(stderr, "rkarc: unknown cipher '%s'\n", val);
                return -1;
            }
            o->enc_set = 1;
            continue;
        }
        fprintf(stderr, "rkarc: unknown option '%s'\n", a);
        return -1;
    }
    return 0;
}

static char *rk_full_path_dup(const char *path)
{
    WCHAR *wp = rk_utf8_to_wide(path);
    WCHAR wbuf[4096];
    DWORD n;
    if (!wp) return xstrdup(path);
    n = GetFullPathNameW(wp, (DWORD)(sizeof(wbuf) / sizeof(wbuf[0])), wbuf, 0);
    free(wp);
    if (n == 0u || n >= sizeof(wbuf) / sizeof(wbuf[0]))
        return xstrdup(path);
    return rk_wide_to_utf8_dup(wbuf);
}

static int rk_ends_with_rk(const char *p)
{
    size_t n = strlen(p);
    return n >= 3u && p[n - 3u] == '.' &&
           (p[n - 2u] == 'r' || p[n - 2u] == 'R') &&
           (p[n - 1u] == 'k' || p[n - 1u] == 'K');
}

static int rk_join_path(char *out, size_t cap, const char *a, const char *b)
{
    size_t la = strlen(a), lb = b ? strlen(b) : 0;
    int need_sep = (la > 0u && a[la - 1u] != '\\' && a[la - 1u] != '/');
    if (la + (size_t)need_sep + (b && lb ? 1u : 0u) + lb + 1u > cap)
        return 0;
    memcpy(out, a, la);
    out[la] = 0;
    if (need_sep && ((b && lb) || 0)) {
        out[la++] = '\\';
        out[la] = 0;
    } else if (need_sep && (!b || !lb)) {
        out[la++] = '\\';
        out[la] = 0;
    }
    if (b && lb) {
        if (la > 0u && out[la - 1u] != '\\' && out[la - 1u] != '/') {
            if (la + 1u >= cap) return 0;
            out[la++] = '\\';
        }
        if (la + lb + 1u > cap) return 0;
        memcpy(out + la, b, lb);
        la += lb;
    }
    out[la] = 0;
    return 1;
}

static void rk_clear_readonly_attr(const char *path)
{
    DWORD a = rk_get_attr(path);
    if (a == INVALID_FILE_ATTRIBUTES) return;
    if (a & FILE_ATTRIBUTE_READONLY)
        rk_set_attr(path, a & ~FILE_ATTRIBUTE_READONLY);
}

static int rk_remove_tree(const char *root)
{
    char pattern[4096];
    HANDLE h;
    RkFindData fd;
    int ok = 1;
    if (!rk_join_path(pattern, sizeof(pattern), root, "*")) return 0;
    h = rk_find_first(pattern, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            char full[4096];
            DWORD a;
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
                continue;
            if (!rk_join_path(full, sizeof(full), root, fd.cFileName)) {
                ok = 0;
                continue;
            }
            a = fd.dwFileAttributes;
            if (a & FILE_ATTRIBUTE_READONLY)
                rk_set_attr(full, a & ~FILE_ATTRIBUTE_READONLY);
            if (a & FILE_ATTRIBUTE_DIRECTORY) {
                if (!rk_remove_tree(full)) ok = 0;
            } else {
                if (!rk_delete_file(full)) ok = 0;
            }
        } while (rk_find_next(h, &fd));
        FindClose(h);
    }
    rk_clear_readonly_attr(root);
    if (!rk_remove_dir(root)) ok = 0;
    return ok;
}

static char *rk_create_temp_dir(void)
{
    char tmp[4096];
    DWORD n = rk_get_temp(tmp, (DWORD)sizeof(tmp));
    DWORD pid = GetCurrentProcessId();
    DWORD tick = GetTickCount();
    u32 i;
    size_t l;
    if (n == 0u || n >= sizeof(tmp)) return 0;
    l = strlen(tmp);
    if (l && tmp[l - 1u] != '\\' && tmp[l - 1u] != '/' && l + 1u < sizeof(tmp)) {
        tmp[l++] = '\\';
        tmp[l] = 0;
    }
    for (i = 0; i < 10000u; ++i) {
        char path[4096];
        if (l + 64u >= sizeof(path)) return 0;
        sprintf(path, "%s~rkarc_mod_%lu_%lu_%u", tmp,
                (unsigned long)pid, (unsigned long)tick, (unsigned)i);
        if (rk_create_dir(path, 0)) return xstrdup(path);
        if (GetLastError() != ERROR_ALREADY_EXISTS) return 0;
    }
    return 0;
}

static int rk_copy_file_replace(const char *src, const char *dst)
{
    if (!rk_copy_file(src, dst, FALSE)) {
        if (!rk_move_file_ex(src, dst, MOVEFILE_REPLACE_EXISTING))
            return 0;
    }
    return 1;
}

static int rk_move_file_replace(const char *src, const char *dst)
{
    if (rk_get_attr(dst) != INVALID_FILE_ATTRIBUTES) {
        rk_clear_readonly_attr(dst);
        rk_delete_file(dst);
    }
    if (rk_move_file(src, dst)) return 1;
    if (rk_copy_file(src, dst, FALSE)) {
        rk_clear_readonly_attr(src);
        rk_delete_file(src);
        return 1;
    }
    return 0;
}

static char *rk_make_temp_archive(const char *dst_arc)
{
    const char *last = 0;
    const char *p = dst_arc;
    size_t dirlen = 0;
    DWORD pid = GetCurrentProcessId();
    DWORD tick = GetTickCount();
    u32 i;
    while (*p) {
        if (*p == '\\' || *p == '/') last = p;
        ++p;
    }
    if (last) dirlen = (size_t)(last - dst_arc) + 1u;
    for (i = 0; i < 10000u; ++i) {
        char path[4096];
        char k00[4096];
        int len;
        if (dirlen + 80u >= sizeof(path)) return 0;
        memcpy(path, dst_arc, dirlen);
        path[dirlen] = 0;
        len = sprintf(path + dirlen, "~rkarc_tmp_%lu_%lu_%u",
                      (unsigned long)pid, (unsigned long)tick,
                      (unsigned)i);
        if (len <= 0 || dirlen + (size_t)len + 8u >= sizeof(path)) return 0;
        strcpy(k00, path);
        strcat(path, ".rk");
        strcat(k00, ".k00");
        if (rk_get_attr(path) == INVALID_FILE_ATTRIBUTES &&
            rk_get_attr(k00) == INVALID_FILE_ATTRIBUTES)
            return xstrdup(path);
    }
    return 0;
}

static int rk_move_archive_output(const char *tmp_arc, const char *dst_arc)
{
    char wildcard[4096];
    char *tmp_stem;
    char *dst_stem;
    HANDLE h;
    RkFindData fd;
    u32 i;
    int ok = 1;
    tmp_stem = rk_replace_ext(tmp_arc, "");
    dst_stem = rk_replace_ext(dst_arc, "");
    if (!tmp_stem || !dst_stem) {
        free(tmp_stem); free(dst_stem); return 0;
    }
    if (strlen(dst_stem) + 6u >= sizeof(wildcard)) {
        free(tmp_stem); free(dst_stem); return 0;
    }
    sprintf(wildcard, "%s.k??", dst_stem);
    h = rk_find_first(wildcard, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        char dst_dir[4096];
        const char *sl = strrchr(dst_arc, '\\');
        const char *sl2 = strrchr(dst_arc, '/');
        if (sl2 && (!sl || sl2 > sl)) sl = sl2;
        if (sl) {
            size_t dl = (size_t)(sl - dst_arc);
            if (dl >= sizeof(dst_dir)) { FindClose(h); free(tmp_stem); free(dst_stem); return 0; }
            memcpy(dst_dir, dst_arc, dl);
            dst_dir[dl] = 0;
        } else {
            strcpy(dst_dir, ".");
        }
        do {
            char full[4096];
            if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
                continue;
            if (rk_join_path(full, sizeof(full), dst_dir, fd.cFileName)) {
                rk_clear_readonly_attr(full);
                rk_delete_file(full);
            }
        } while (rk_find_next(h, &fd));
        FindClose(h);
    }
    for (i = 0; i < 4096u; ++i) {
        char sv[4096], dv[4096];
        if (strlen(tmp_stem) + 8u >= sizeof(sv) ||
            strlen(dst_stem) + 8u >= sizeof(dv)) { ok = 0; break; }
        sprintf(sv, "%s.k%02u", tmp_stem, (unsigned)i);
        if (rk_get_attr(sv) == INVALID_FILE_ATTRIBUTES) break;
        sprintf(dv, "%s.k%02u", dst_stem, (unsigned)i);
        if (!rk_move_file_replace(sv, dv)) { ok = 0; break; }
    }
    if (ok && !rk_move_file_replace(tmp_arc, dst_arc)) ok = 0;
    free(tmp_stem);
    free(dst_stem);
    return ok;
}

static int rk_collect_add(char ***list, u32 *count, u32 *cap,
                          const char *name)
{
    char **nl;
    char *copy;
    u32 ncap;
    if (*count == *cap) {
        ncap = *cap ? *cap * 2u : 16u;
        nl = (char**)realloc(*list, sizeof(char*) * (size_t)ncap);
        if (!nl) return 0;
        *list = nl;
        *cap = ncap;
    }
    copy = xstrdup(name);
    if (!copy) return 0;
    (*list)[(*count)++] = copy;
    return 1;
}

static int rk_collect_walk(const char *root, const char *rel,
                           char ***list, u32 *count, u32 *cap)
{
    char dirfull[4096];
    char pattern[4096];
    HANDLE h;
    RkFindData fd;
    int ok = 1;
    if (!rk_join_path(dirfull, sizeof(dirfull), root, rel)) return 0;
    if (!rk_join_path(pattern, sizeof(pattern), dirfull, "*")) return 0;
    h = rk_find_first(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return 1;
    do {
        char relnew[4096];
        char full[4096];
        if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
            continue;
        if (!rel || !rel[0]) {
            if (strlen(fd.cFileName) >= sizeof(relnew)) { ok = 0; continue; }
            strcpy(relnew, fd.cFileName);
        } else {
            if (strlen(rel) + strlen(fd.cFileName) + 2u >= sizeof(relnew)) {
                ok = 0; continue;
            }
            sprintf(relnew, "%s\\%s", rel, fd.cFileName);
        }
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (!rk_collect_walk(root, relnew, list, count, cap)) ok = 0;
        } else {
            (void)full;
            if (!rk_collect_add(list, count, cap, relnew)) ok = 0;
        }
    } while (rk_find_next(h, &fd));
    FindClose(h);
    return ok;
}

static char *rk_member_from_path(const char *path)
{
    const char *s = path;
    char *d;
    size_t k;
    int absolute = 0;
    if (s[0] && s[1] == ':') { s += 2; absolute = 1; }
    if (*s == '\\' || *s == '/') absolute = 1;
    if (absolute) {
        const char *base = s;
        while (*s) {
            if (*s == '\\' || *s == '/') base = s + 1;
            s++;
        }
        s = base;
    } else {
        while (*s == '\\' || *s == '/') s++;
        if (s[0] == '.' && (s[1] == '\\' || s[1] == '/')) s += 2;
        while (s[0] == '.' && s[1] == '\\') s += 2;
    }
    d = xstrdup(s);
    if (!d) return 0;
    for (k = 0; d[k]; ++k)
        if (d[k] == '/') d[k] = '\\';
    return d;
}

static char *rk_normalize_member(const char *arg)
{
    const char *s = arg;
    char *d;
    size_t k;
    if (!s || !*s) return 0;
    while (s[0] == '.' &&
           (s[1] == '\\' || s[1] == '/')) s += 2;
    while (*s == '\\' || *s == '/') ++s;
    d = xstrdup(s);
    if (!d) return 0;
    for (k = 0; d[k]; ++k)
        if (d[k] == '/') d[k] = '\\';
    if (!member_path_safe(d) || !*d) { free(d); return 0; }
    return d;
}

static int rk_path_join_stage(const char *root, const char *rel, char *out,
                              size_t cap)
{
    return rk_join_path(out, cap, root, rel);
}

static void rk_ensure_parent_dirs(const char *fullpath)
{
    char *tmp = xstrdup(fullpath);
    if (!tmp) return;
    mkdirs_for(tmp);
    free(tmp);
}

static int rk_probe_archive_format(const char *arcname, int *legacy_out,
                                   int *encrypted_out, int *enc_method_out)
{
    RkVolSet vs;
    char *resolved_name;
    const char *load_name;
    int lr;
    RkVolume *fv;
    const u8 *arc;
    u32 arclen, cd, hdr, hl;
    int ok = 0;
    memset(&vs, 0, sizeof(vs));
    *legacy_out = 0;
    *encrypted_out = 0;
    *enc_method_out = 0;
    resolved_name = rk_sfx_final_volume(arcname);
    load_name = resolved_name ? resolved_name : arcname;
    lr = rk_load_volumes(load_name, resolved_name ? arcname : 0, &vs);
    if (lr <= 0) { free(resolved_name); return 0; }
    fv = &vs.vols[vs.nvols - 1u];
    arc = fv->data;
    arclen = fv->len;
    if (arclen < 55u) goto done;
    {
        u32 vol = arclen - 46u;
        if (vol < 4u) goto done;
        hl = get32le(arc + vol - 4u);
        if (hl < 68u || hl > arclen - 55u) goto done;
        cd = arclen - 55u - hl;
        if (arc[cd] != 0xCD) goto done;
        if (get32le(arc + cd + 1u) != hl) goto done;
        hdr = cd + 5u;
    }
    *legacy_out = (get16le(arc + hdr + 4u) == 0x0101) ? 1 : 0;
    if (get32le(arc + hdr + 56u) & 1u) {
        u32 moff = hdr + 60u;
        u8 mb;
        if (moff >= arclen) goto done;
        *encrypted_out = 1;
        mb = arc[moff];
        if (mb & 0x80u) *enc_method_out = (int)(mb & 0x7Fu);
        else *enc_method_out = (int)mb;
    }
    ok = 1;
done:
    rk_free_volumes(&vs);
    free(resolved_name);
    return ok;
}

static char *rk_make_temp_sfx(const char *reference, const char *ext)
{
    const char *last = 0;
    const char *p = reference;
    size_t dirlen = 0;
    DWORD pid = GetCurrentProcessId();
    DWORD tick = GetTickCount();
    u32 i;
    while (*p) {
        if (*p == '\\' || *p == '/') last = p;
        ++p;
    }
    if (last) dirlen = (size_t)(last - reference) + 1u;
    for (i = 0; i < 10000u; ++i) {
        char stem[4096];
        char path[4096];
        char k00[4096];
        char rkp[4096];
        int len;
        if (dirlen + 80u >= sizeof(stem)) return 0;
        memcpy(stem, reference, dirlen);
        stem[dirlen] = 0;
        len = sprintf(stem + dirlen, "~rkarc_sfx_%lu_%lu_%u",
                      (unsigned long)pid, (unsigned long)tick,
                      (unsigned)i);
        if (len <= 0 || dirlen + (size_t)len + 16u >= sizeof(path)) return 0;
        sprintf(path, "%s%s", stem, ext);
        sprintf(k00, "%s.k00", stem);
        sprintf(rkp, "%s.rk", stem);
        if (rk_get_attr(path) == INVALID_FILE_ATTRIBUTES &&
            rk_get_attr(k00) == INVALID_FILE_ATTRIBUTES &&
            rk_get_attr(rkp) == INVALID_FILE_ATTRIBUTES)
            return xstrdup(path);
    }
    return 0;
}

static char *rk_find_sfx_vol0(const char *src_full)
{
    u32 fidx = 0;
    if (!rk_ends_with_rk(src_full)) {
        if (!rk_file_footer_index(src_full, &fidx) || fidx != 0u) return 0;
        return xstrdup(src_full);
    }
    if (!rk_file_footer_index(src_full, &fidx) || fidx == 0u) return 0;
    {
        char *k00 = rk_replace_ext(src_full, ".k00");
        DWORD a = k00 ? rk_get_attr(k00) : INVALID_FILE_ATTRIBUTES;
        free(k00);
        if (a != INVALID_FILE_ATTRIBUTES) return 0;
    }
    {
        static const char *const exts[2] = { ".exe", ".sfx" };
        int i;
        for (i = 0; i < 2; ++i) {
            char *cand = rk_replace_ext(src_full, exts[i]);
            u32 idx = 0;
            if (cand && rk_get_attr(cand) != INVALID_FILE_ATTRIBUTES &&
                rk_file_footer_index(cand, &idx) && idx == 0u)
                return cand;
            free(cand);
        }
    }
    return 0;
}

static char *rk_extract_sfx_prefix(const char *vol0_path, const char *dir)
{
    u32 len = 0;
    u8 *data = read_whole_file(vol0_path, &len);
    char *outpath;
    FILE *f;
    U64 base;
    if (!data) return 0;
    if (len < 59u) { free(data); return 0; }
    if (data[len - 46u] != 0xACu || get32le(data + len - 46u + 1u) != 32u ||
        data[len - 46u + 37u] != 32u) {
        free(data);
        return 0;
    }
    base = get64le(data + len - 46u + 5u);
    if (base.hi != 0u || base.lo < 13u || base.lo > len - 59u ||
        data[base.lo] != 0xAAu) {
        free(data);
        return 0;
    }
    outpath = (char*)xmalloc(strlen(dir) + 32u);
    if (!outpath) { free(data); return 0; }
    sprintf(outpath, "%s\\sfx_prefix.bin", dir);
    f = rk_fopen(outpath, "wb");
    if (!f) { free(outpath); free(data); return 0; }
    if (base.lo && fwrite(data, 1, (size_t)base.lo, f) != (size_t)base.lo) {
        fclose(f);
        rk_remove_file(outpath);
        free(outpath);
        free(data);
        return 0;
    }
    fclose(f);
    free(data);
    return outpath;
}

static int rk_move_sfx_output(const char *tmp_vol0, const char *dst_vol0,
                              int multi_out)
{
    char *tmp_stem = rk_replace_ext(tmp_vol0, "");
    char *dst_stem = rk_replace_ext(dst_vol0, "");
    char wildcard[4096];
    HANDLE h;
    RkFindData fd;
    u32 i;
    int ok = 1;
    if (!tmp_stem || !dst_stem) {
        free(tmp_stem); free(dst_stem);
        return 0;
    }
    {
        char chk[4096];
        if (strlen(tmp_stem) + 4u < sizeof(chk)) {
            sprintf(chk, "%s.rk", tmp_stem);
            multi_out = (rk_get_attr(chk) != INVALID_FILE_ATTRIBUTES) ? 1 : 0;
        } else {
            multi_out = 0;
        }
    }
    /* Remove old destination volume files. */
    if (strlen(dst_stem) + 6u < sizeof(wildcard)) {
        sprintf(wildcard, "%s.k??", dst_stem);
        h = rk_find_first(wildcard, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            const char *sl = strrchr(dst_vol0, '\\');
            const char *sl2 = strrchr(dst_vol0, '/');
            char dir[4096];
            if (sl2 && (!sl || sl2 > sl)) sl = sl2;
            if (sl) {
                size_t dl = (size_t)(sl - dst_vol0);
                if (dl < sizeof(dir)) {
                    memcpy(dir, dst_vol0, dl);
                    dir[dl] = 0;
                } else dir[0] = 0;
            } else strcpy(dir, ".");
            do {
                char full[4096];
                if (!strcmp(fd.cFileName, ".") || !strcmp(fd.cFileName, ".."))
                    continue;
                if (rk_join_path(full, sizeof(full), dir, fd.cFileName)) {
                    rk_clear_readonly_attr(full);
                    rk_delete_file(full);
                }
            } while (rk_find_next(h, &fd));
            FindClose(h);
        }
        {
            char dst_rk[4096];
            sprintf(dst_rk, "%s.rk", dst_stem);
            rk_clear_readonly_attr(dst_rk);
            rk_delete_file(dst_rk);
        }
    }
    /* Move intermediate SFX volumes .k01 .. .kNN. */
    for (i = 1u; i < 4096u; ++i) {
        char sv[4096], dv[4096];
        if (strlen(tmp_stem) + 8u >= sizeof(sv) ||
            strlen(dst_stem) + 8u >= sizeof(dv)) { ok = 0; break; }
        sprintf(sv, "%s.k%02u", tmp_stem, (unsigned)i);
        if (rk_get_attr(sv) == INVALID_FILE_ATTRIBUTES) break;
        if (!multi_out) {
            rk_clear_readonly_attr(sv);
            rk_delete_file(sv);
            continue;
        }
        sprintf(dv, "%s.k%02u", dst_stem, (unsigned)i);
        if (!rk_move_file_replace(sv, dv)) { ok = 0; break; }
    }
    if (ok && multi_out) {
        char tmp_rk[4096], dst_rk[4096];
        if (strlen(tmp_stem) + 4u >= sizeof(tmp_rk) ||
            strlen(dst_stem) + 4u >= sizeof(dst_rk)) ok = 0;
        else {
            sprintf(tmp_rk, "%s.rk", tmp_stem);
            sprintf(dst_rk, "%s.rk", dst_stem);
            if (!rk_move_file_replace(tmp_rk, dst_rk)) ok = 0;
        }
    }
    if (ok && !rk_move_file_replace(tmp_vol0, dst_vol0)) ok = 0;
    free(tmp_stem);
    free(dst_stem);
    return ok;
}

static void rk_cleanup_temp_output(const char *tmp_arc)
{
    char *stem;
    u32 i;
    if (!tmp_arc) return;
    rk_clear_readonly_attr(tmp_arc);
    rk_delete_file(tmp_arc);
    stem = rk_replace_ext(tmp_arc, "");
    if (!stem) return;
    {
        char rkp[4096];
        if (strlen(stem) + 4u < sizeof(rkp)) {
            sprintf(rkp, "%s.rk", stem);
            rk_clear_readonly_attr(rkp);
            rk_delete_file(rkp);
        }
    }
    for (i = 0; i < 4096u; ++i) {
        char path[4096];
        if (strlen(stem) + 8u >= sizeof(path)) break;
        sprintf(path, "%s.k%02u", stem, (unsigned)i);
        if (rk_get_attr(path) != INVALID_FILE_ATTRIBUTES) {
            rk_clear_readonly_attr(path);
            rk_delete_file(path);
        }
    }
    free(stem);
}

static int cmd_modify(int kind, int argc, char **argv, int argi,
                      ModifyOpts *opts)
{
    const char *action = "Modified";
    const char *src_arg;
    const char *dst_arg = 0;
    char *src_full = 0;
    char *dst_full = 0;
    char *stage = 0;
    char *tmp_arc = 0;
    char **names = 0;
    u32 nnames = 0, ncap = 0;
    char oldcwd[4096];
    int have_cwd = 0;
    int src_legacy = 0, src_encrypted = 0, src_enc_method = 0;
    int target_legacy, target_enc;
    int rc = 1, i;
    int need_files = 0;
    int npos;
    int src_is_sfx = 0;
    char *sfx_vol0 = 0;
    char *sfx_prefix_dir = 0;
    char *sfx_prefix_file = 0;
    /* kinds: 0=append 1=update 2=delete 3=rename 4=repack/repair 5=convert */
    npos = argc - argi;
    if (kind == 0) { action = "Appended to"; need_files = npos - 1; if (npos < 2) goto usage_err; }
    else if (kind == 1) { action = "Updated"; need_files = npos - 1; if (npos < 2) goto usage_err; }
    else if (kind == 2) { action = "Deleted from"; need_files = npos - 1; if (npos < 2) goto usage_err; }
    else if (kind == 3) { action = "Renamed in"; if (npos != 3) goto usage_err; }
    else if (kind == 4) { action = "Repacked"; if (npos != 1) goto usage_err; }
    else { action = "Converted"; if (npos != 2) goto usage_err; }

    src_arg = argv[argi];
    if (kind == 5) dst_arg = argv[argi + 1];
    src_full = rk_full_path_dup(src_arg);
    if (!src_full) goto done;
    if (kind != 5) {
        char *vol0 = rk_find_sfx_vol0(src_full);
        if (vol0) {
            src_is_sfx = 1;
            sfx_vol0 = vol0;
            dst_full = xstrdup(vol0);
        } else {
            if (!rk_ends_with_rk(src_full)) {
                fprintf(stderr, "rkarc: modify operations require a final .rk archive or SFX .exe\n");
                goto done;
            }
            dst_full = xstrdup(src_full);
        }
    } else {
        dst_full = rk_full_path_dup(dst_arg);
        if (!rk_ends_with_rk(dst_full)) {
            fprintf(stderr, "rkarc: target archive must end in .rk\n");
            goto done;
        }
    }
    if (!dst_full) goto done;
    if (!strcmp(src_full, dst_full) && kind == 5) {
        fprintf(stderr, "rkarc: source and destination are the same file\n");
        goto done;
    }
    if (rk_get_attr(src_full) == INVALID_FILE_ATTRIBUTES) {
        fprintf(stderr, "rkarc: cannot open '%s'\n", src_arg);
        goto done;
    }
    if (!rk_probe_archive_format(src_full, &src_legacy, &src_encrypted,
                                 &src_enc_method)) {
        fprintf(stderr, "rkarc: not a WinRK archive '%s'\n", src_arg);
        goto done;
    }
    if (src_encrypted && !opts->password) {
        fprintf(stderr, "rkarc: archive is encrypted; password required (-p)\n");
        goto done;
    }
    if (opts->password && !opts->enc_set && !src_encrypted) {
        fprintf(stderr, "rkarc: --password requires --encrypt <cipher>\n");
        goto done;
    }
    target_legacy = (opts->legacy >= 0) ? opts->legacy : src_legacy;
    target_enc = opts->enc_set ? opts->enc_method
                               : (src_encrypted ? src_enc_method : 0);
    if (target_enc && !opts->password) {
        fprintf(stderr, "rkarc: target archive is encrypted; password required\n");
        goto done;
    }
    if (src_is_sfx) {
        sfx_prefix_dir = rk_create_temp_dir();
        if (!sfx_prefix_dir) goto done;
        sfx_prefix_file = rk_extract_sfx_prefix(sfx_vol0, sfx_prefix_dir);
        if (!sfx_prefix_file) {
            fprintf(stderr, "rkarc: cannot preserve SFX header/config\n");
            goto done;
        }
    }

    stage = rk_create_temp_dir();
    if (!stage) {
        fprintf(stderr, "rkarc: cannot create temporary directory\n");
        goto done;
    }
    g_rk_quiet = 1;
    g_rk_preserve_meta = 1;
    g_rk_detected_method = -1;
    rc = cmd_extract_or_list(src_full, stage, 0, 0, opts->password,
                             opts->password_utf8);
    g_rk_preserve_meta = 0;
    g_rk_quiet = 0;
    if (rc != 0) { rc = 1; goto done_after_extract; }
    rc = 1;

    if (kind == 0 || kind == 1) {
        for (i = argi + 1; i < argc; ++i) {
            const char *src = argv[i];
            RkFindData fd;
            HANDLE hf = rk_find_first(src, &fd);
            char *member = 0;
            char path[4096];
            if (hf == INVALID_HANDLE_VALUE) {
                fprintf(stderr, "rkarc: cannot find '%s'\n", src);
                goto done_after_extract;
            }
            FindClose(hf);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                fprintf(stderr, "rkarc: '%s' is a directory\n", src);
                goto done_after_extract;
            }
            member = rk_member_from_path(src);
            if (!member || !member_path_safe(member) || !*member) {
                fprintf(stderr, "rkarc: invalid member name for '%s'\n", src);
                if (member) free(member);
                goto done_after_extract;
            }
            if (!rk_path_join_stage(stage, member, path, sizeof(path))) {
                fprintf(stderr, "rkarc: path too long\n");
                free(member);
                goto done_after_extract;
            }
            if (rk_get_attr(path) != INVALID_FILE_ATTRIBUTES) {
                if (kind == 0) {
                    fprintf(stderr, "rkarc: member '%s' already exists\n", member);
                    free(member);
                    goto done_after_extract;
                }
                rk_clear_readonly_attr(path);
                if (!rk_delete_file(path)) {
                    fprintf(stderr, "rkarc: cannot replace '%s'\n", member);
                    free(member);
                    goto done_after_extract;
                }
            }
            rk_ensure_parent_dirs(path);
            if (!rk_copy_file(src, path, FALSE)) {
                fprintf(stderr, "rkarc: cannot copy '%s'\n", src);
                free(member);
                goto done_after_extract;
            }
            free(member);
        }
    } else if (kind == 2) {
        for (i = argi + 1; i < argc; ++i) {
            char *member = rk_normalize_member(argv[i]);
            char path[4096];
            if (!member) {
                fprintf(stderr, "rkarc: invalid member '%s'\n", argv[i]);
                goto done_after_extract;
            }
            if (!rk_path_join_stage(stage, member, path, sizeof(path))) {
                fprintf(stderr, "rkarc: path too long\n");
                free(member);
                goto done_after_extract;
            }
            if (rk_get_attr(path) == INVALID_FILE_ATTRIBUTES) {
                fprintf(stderr, "rkarc: member '%s' not found\n", argv[i]);
                free(member);
                goto done_after_extract;
            }
            rk_clear_readonly_attr(path);
            if (!rk_delete_file(path)) {
                fprintf(stderr, "rkarc: cannot delete '%s'\n", argv[i]);
                free(member);
                goto done_after_extract;
            }
            free(member);
        }
    } else if (kind == 3) {
        char *oldm = rk_normalize_member(argv[argi + 1]);
        char *newm = rk_normalize_member(argv[argi + 2]);
        char oldp[4096], newp[4096];
        if (!oldm || !newm) {
            fprintf(stderr, "rkarc: invalid rename member\n");
            if (oldm) free(oldm);
            if (newm) free(newm);
            goto done_after_extract;
        }
        if (!rk_path_join_stage(stage, oldm, oldp, sizeof(oldp)) ||
            !rk_path_join_stage(stage, newm, newp, sizeof(newp))) {
            fprintf(stderr, "rkarc: path too long\n");
            free(oldm); free(newm);
            goto done_after_extract;
        }
        if (rk_get_attr(oldp) == INVALID_FILE_ATTRIBUTES) {
            fprintf(stderr, "rkarc: member '%s' not found\n", argv[argi + 1]);
            free(oldm); free(newm);
            goto done_after_extract;
        }
        if (rk_get_attr(newp) != INVALID_FILE_ATTRIBUTES) {
            fprintf(stderr, "rkarc: member '%s' already exists\n", argv[argi + 2]);
            free(oldm); free(newm);
            goto done_after_extract;
        }
        rk_ensure_parent_dirs(newp);
        if (!rk_move_file(oldp, newp)) {
            fprintf(stderr, "rkarc: cannot rename member\n");
            free(oldm); free(newm);
            goto done_after_extract;
        }
        free(oldm); free(newm);
    }
    (void)need_files;

    if (!rk_collect_walk(stage, "", &names, &nnames, &ncap)) {
        fprintf(stderr, "rkarc: cannot enumerate staged files\n");
        goto done_after_extract;
    }
    rk_ensure_parent_dirs(dst_full);
    if (src_is_sfx) {
        const char *base_name = sfx_vol0;
        const char *p = sfx_vol0;
        const char *dot = 0;
        while (*p) {
            if (*p == '\\' || *p == '/') { base_name = p + 1; dot = 0; }
            else if (*p == '.') dot = p;
            ++p;
        }
        if (!dot || strlen(dot) >= 6u) dot = ".exe";
        tmp_arc = rk_make_temp_sfx(sfx_vol0, dot);
    } else {
        tmp_arc = rk_make_temp_archive(dst_full);
    }
    if (!tmp_arc) {
        fprintf(stderr, "rkarc: cannot create temporary archive name\n");
        goto done_after_extract;
    }
    if (rk_get_cwd((DWORD)sizeof(oldcwd), oldcwd) == 0u) {
        fprintf(stderr, "rkarc: cannot get current directory\n");
        goto done_after_extract;
    }
    have_cwd = 1;
    if (!rk_set_cwd(stage)) {
        fprintf(stderr, "rkarc: cannot enter staging directory\n");
        goto done_after_extract;
    }
    g_rk_quiet = 1;
    {
        int use_method = 0;
        if (opts->method_set) use_method = opts->method;
        else if (g_rk_detected_method >= 0 &&
                 rk_method_compatible(g_rk_detected_method, target_legacy))
            use_method = g_rk_detected_method;
        if (src_is_sfx) g_sfx_template_has_config = 1;
        rc = cmd_create(tmp_arc, src_is_sfx ? sfx_prefix_file : 0,
                        use_method,
                        target_enc, opts->password, opts->password_utf8,
                        (int)nnames, names, opts->volume_size,
                        target_legacy, &opts->legacy_opts);
        g_sfx_template_has_config = 0;
    }
    g_rk_quiet = 0;
    rk_set_cwd(oldcwd);
    have_cwd = 0;
    if (rc != 0) { rc = 1; goto done_after_extract; }
    if (src_is_sfx) {
        if (!rk_move_sfx_output(tmp_arc, sfx_vol0,
                                opts->volume_size > 0u ? 1 : 0)) {
            fprintf(stderr, "rkarc: cannot replace destination SFX archive\n");
            goto done_after_extract;
        }
    } else if (!rk_move_archive_output(tmp_arc, dst_full)) {
        fprintf(stderr, "rkarc: cannot replace destination archive\n");
        goto done_after_extract;
    }
    rc = 0;
    if (kind == 5)
        printf("Converted '%s' to '%s'\n", src_arg, dst_arg);
    else
        printf("%s archive '%s'\n", action, src_arg);

done_after_extract:
    if (tmp_arc) rk_cleanup_temp_output(tmp_arc);
    if (have_cwd) rk_set_cwd(oldcwd);
    if (stage) {
        rk_remove_tree(stage);
        free(stage);
    }
    if (names) {
        u32 ni;
        for (ni = 0; ni < nnames; ++ni) free(names[ni]);
        free(names);
    }
    free(src_full);
    free(dst_full);
    free(tmp_arc);
    free(sfx_vol0);
    if (sfx_prefix_dir) {
        rk_remove_tree(sfx_prefix_dir);
        free(sfx_prefix_dir);
    }
    free(sfx_prefix_file);
    free(opts->password_owned);
    opts->password_owned = 0;
    return rc;
usage_err:
    fprintf(stderr, "rkarc: missing or extra arguments for modification command\n");
    rc = 1;
    goto done;
done:
    free(src_full);
    free(dst_full);
    free(sfx_vol0);
    if (sfx_prefix_dir) {
        rk_remove_tree(sfx_prefix_dir);
        free(sfx_prefix_dir);
    }
    free(sfx_prefix_file);
    free(opts->password_owned);
    opts->password_owned = 0;
    return rc;
}

static void usage(void)
{
    fprintf(stderr,
        "WinRK archive tool (rkarc)\n"
        "Usage:\n"
        "  rkarc create [-m <method>] [-e <cipher> -p <password>] [-v <bytes>] [--legacy] <archive.rk> [<file>...]\n"
        "                                        create a WinRK archive (modern v2 by default;\n"
        "                                        --legacy writes WinRK 1.14 format)\n");
    fprintf(stderr,
        "  rkarc create-sfx [-m <method>] [-e <cipher> -p <password>] [-v <bytes>] [--legacy] <out.exe> <stub.exe> [<file>...]\n"
        "                                        create a self-extracting archive\n");
    fprintf(stderr,
        "  rkarc extract [-p <password>] <archive.rk> [dir]\n"
        "                                        extract archive files\n"
        "  rkarc list [-p <password>] <archive.rk>\n"
        "                                        list archive contents\n");
    fprintf(stderr,
        "  rkarc test [-p <password>] <archive.rk>\n"
        "                                        decompress and verify CRCs\n");
    fprintf(stderr,
        "  rkarc append [opts] <archive.rk|sfx.exe> <file>...\n"
        "  rkarc update [opts] <archive.rk|sfx.exe> <file>...\n"
        "  rkarc delete [opts] <archive.rk|sfx.exe> <member>...\n"
        "  rkarc rename [opts] <archive.rk|sfx.exe> <old> <new>\n"
        "  rkarc repack|repair [opts] <archive.rk|sfx.exe>\n"
        "  rkarc convert [opts] <src.rk> <dst.rk>\n"
        "                                        modify or repack existing archives\n");
    fprintf(stderr,
        "Aliases: c/a/add = create, x/unpack = extract, l = list, t = test,\n"
        "         ap = append, upd = update, del/rm = delete, ren = rename,\n"
        "         conv = convert\n");
    fprintf(stderr,
        "Methods: store (0, default), pwcm (5), fpw1..fpw4 (6..9),\n"
        "         fast/rolz2 (11), lz77 (12), ppmd/ppmdj (14), rolz3/fast15 (15)\n"
        "Legacy methods (--legacy): store/0, rolz, ppmd/legacy-ppmd/1,\n"
        "         ppmz/legacy-ppmz, bitstream-lsb/3, bitstream-msb/4\n"
        "Ciphers: square (1), rijndael-128/aes (2), rijndael-192 (3),\n"
        "         rijndael-256 (4), twofish-128 (5), twofish-192 (6), twofish-256 (7)\n");
    fprintf(stderr,
        "Compression profiles (-P/--profile/--compression-profile):\n"
        "         store, fast, normal, high, max (aliases fastest, mobile, rolz,\n"
        "         maximum, best).  Modern: 0, 11, 15, 14(32MiB/order12),\n"
        "         14(128MiB/order16); legacy: 0, ROLZ, ROLZ, PPMD, PPMZ.\n"
        "Block splitting:\n"
        "         -b/--block-size/--split-size/--max-block-size/--block-split <bytes>[k|m]\n"
        "         split each input file into independent data blocks of at most\n"
        "         this size (0 or --no-block-split/--no-split = one block/file)\n");
    fprintf(stderr,
        "Text wrapper creation options:\n"
        "         --legacy-text <2|3|4>   legacy raw-text outer type (English/German/Russian)\n"
        "         --text-outer <2|3|4>    outer type for --legacy text or modern -m 14\n"
        "         --legacy-charset <ranges>  hex byte ranges, e.g. 80-ff,c0-d6\n"
        "         --charset <ranges>      alias also accepted for modern -m 14\n"
        "         --legacy-text-fragment <byte>  legacy descriptor (0x00 or 0x80, repeatable)\n");
    fprintf(stderr,
        "         --side-channel          complex formatting side-channel streams\n");
    fprintf(stderr,
        "         --ppmd-memory <1..1024> modern method 14 model memory in MiB (default 20)\n"
        "         --ppmd-order <1..16>    modern method 14 model order (default 12)\n");
    fprintf(stderr,
        "Options: -p/--password <pw>, -e/--encrypt/--cipher <cipher>,\n"
        "         -m/--method <method>, -v/--volume-size <bytes>[k|m],\n"
        "         --legacy (WinRK 1.14 container, compatible codecs);\n"
        "         attached forms (-pPW, --password=PW) work too\n"
        "Password sources: -p/--password <pw>, --password-utf8 <pw>,\n"
        "         --password-env <var>, --password-env-utf8 <var>,\n"
        "         --password-file <file>, --password-file-utf8 <file>,\n"
        "        --password-stdin, --password-stdin-utf8, --password-prompt\n");
    fprintf(stderr,
        "         (password files auto-detect UTF-8/UTF-16 BOMs)\n");
}

static int rk_main(int argc, char **argv)
{
    const char *cmd;
    const char *val;
    if (argc < 2) { usage(); return 1; }
    cmd = argv[1];
    if (!strcmp(cmd, "create") || !strcmp(cmd, "c") || !strcmp(cmd, "a") || !strcmp(cmd, "add")) {
        int argi = 2;
        int method = 0;
        int enc_method = 0;
        u32 volume_size = 0;
        int legacy = 0;
        const char *password = 0;
        char *password_owned = 0;
        int password_utf8 = 0;
        LegacyCreateOpts legacy_opts;
        legacy_opts_init(&legacy_opts);
        while (argi < argc) {
            const char *a = argv[argi];
            int r;
            if (!strcmp(a, "--")) { argi++; break; }
            if (a[0] != '-' || !a[1]) break;
            r = password_option(argc, argv, &argi, &password, &password_owned,
                                &password_utf8);
            if (r < 0) return 1;
            if (r > 0) continue;
            r = legacy_parse_option(argc, argv, &argi, &legacy_opts);
            if (r < 0) { free(password_owned); return 1; }
            if (r > 0) continue;
            if (!strcmp(a, "--legacy")) { legacy = 1; argi++; continue; }
            r = opt_take_long(argc, argv, &argi, "--format", &val);
            if (r < 0) { fprintf(stderr, "rkarc: option '%s' requires an argument\n", a); return 1; }
            if (r > 0) {
                if (!strcmp(val, "legacy") || !strcmp(val, "1.14") ||
                    !strcmp(val, "winrk114"))
                    legacy = 1;
                else if (!strcmp(val, "modern") || !strcmp(val, "v2"))
                    legacy = 0;
                else {
                    fprintf(stderr, "rkarc: unknown format '%s'\n", val);
                    return 1;
                }
                continue;
            }
            r = opt_take(argc, argv, &argi, "-v", "--volume-size", &val);
            if (r < 0) { fprintf(stderr, "rkarc: option requires an argument\n"); return 1; }
            if (r > 0) {
                if (!parse_volume_size(val, &volume_size)) {
                    fprintf(stderr, "rkarc: invalid volume size '%s'\n", val);
                    return 1;
                }
                continue;
            }
            r = opt_take(argc, argv, &argi, "-m", "--method", &val);
            if (r < 0) { fprintf(stderr, "rkarc: option requires an argument\n"); return 1; }
            if (r > 0) {
                method = parse_method(val);
                if (method < 0) { fprintf(stderr, "rkarc: unknown method '%s'\n", val); return 1; }
                legacy_opts.method_set = 1;
                continue;
            }
            r = opt_take(argc, argv, &argi, "-e", "--encrypt", &val);
            if (r == 0) r = opt_take(argc, argv, &argi, "-e", "--cipher", &val);
            if (r < 0) { fprintf(stderr, "rkarc: option requires an argument\n"); return 1; }
            if (r > 0) {
                enc_method = rk_cipher_from_name(val);
                if (enc_method < 0) { fprintf(stderr, "rkarc: unknown cipher '%s'\n", val); return 1; }
                continue;
            }
            fprintf(stderr, "rkarc: unknown option '%s'\n", a);
            return 1;
        }
        if (argc - argi < 1) { usage(); return 1; }
        if (password && !enc_method) {
            fprintf(stderr, "rkarc: --password requires --encrypt <cipher>\n");
            free(password_owned);
            return 1;
        }
        {
            int rc = cmd_create(argv[argi], 0, method, enc_method, password,
                                password_utf8, argc - argi - 1,
                                argv + argi + 1, volume_size, legacy,
                                &legacy_opts);
            free(password_owned);
            return rc;
        }
    }
    if (!strcmp(cmd, "create-sfx") || !strcmp(cmd, "sfx")) {
        int argi = 2;
        int method = 0;
        int enc_method = 0;
        u32 volume_size = 0;
        int legacy = 0;
        const char *password = 0;
        char *password_owned = 0;
        int password_utf8 = 0;
        LegacyCreateOpts legacy_opts;
        legacy_opts_init(&legacy_opts);
        while (argi < argc) {
            const char *a = argv[argi];
            int r;
            if (!strcmp(a, "--")) { argi++; break; }
            if (a[0] != '-' || !a[1]) break;
            r = password_option(argc, argv, &argi, &password, &password_owned,
                                &password_utf8);
            if (r < 0) return 1;
            if (r > 0) continue;
            r = legacy_parse_option(argc, argv, &argi, &legacy_opts);
            if (r < 0) { free(password_owned); return 1; }
            if (r > 0) continue;
            if (!strcmp(a, "--legacy")) { legacy = 1; argi++; continue; }
            r = opt_take_long(argc, argv, &argi, "--format", &val);
            if (r < 0) { fprintf(stderr, "rkarc: option '%s' requires an argument\n", a); return 1; }
            if (r > 0) {
                if (!strcmp(val, "legacy") || !strcmp(val, "1.14") ||
                    !strcmp(val, "winrk114"))
                    legacy = 1;
                else if (!strcmp(val, "modern") || !strcmp(val, "v2"))
                    legacy = 0;
                else {
                    fprintf(stderr, "rkarc: unknown format '%s'\n", val);
                    return 1;
                }
                continue;
            }
            r = opt_take(argc, argv, &argi, "-v", "--volume-size", &val);
            if (r < 0) { fprintf(stderr, "rkarc: option requires an argument\n"); return 1; }
            if (r > 0) {
                if (!parse_volume_size(val, &volume_size)) {
                    fprintf(stderr, "rkarc: invalid volume size '%s'\n", val);
                    return 1;
                }
                continue;
            }
            r = opt_take(argc, argv, &argi, "-m", "--method", &val);
            if (r < 0) { fprintf(stderr, "rkarc: option requires an argument\n"); return 1; }
            if (r > 0) {
                method = parse_method(val);
                if (method < 0) { fprintf(stderr, "rkarc: unknown method '%s'\n", val); return 1; }
                legacy_opts.method_set = 1;
                continue;
            }
            r = opt_take(argc, argv, &argi, "-e", "--encrypt", &val);
            if (r == 0) r = opt_take(argc, argv, &argi, "-e", "--cipher", &val);
            if (r < 0) { fprintf(stderr, "rkarc: option requires an argument\n"); return 1; }
            if (r > 0) {
                enc_method = rk_cipher_from_name(val);
                if (enc_method < 0) { fprintf(stderr, "rkarc: unknown cipher '%s'\n", val); return 1; }
                continue;
            }
            fprintf(stderr, "rkarc: unknown option '%s'\n", a);
            return 1;
        }
        if (argc - argi < 2) { usage(); return 1; }
        if (password && !enc_method) {
            fprintf(stderr, "rkarc: --password requires --encrypt <cipher>\n");
            free(password_owned);
            return 1;
        }
        {
            int rc = cmd_create(argv[argi], argv[argi + 1], method, enc_method,
                                password, password_utf8, argc - argi - 2,
                                argv + argi + 2, volume_size, legacy,
                                &legacy_opts);
            free(password_owned);
            return rc;
        }
    }
    if (!strcmp(cmd, "append") || !strcmp(cmd, "ap") ||
        !strcmp(cmd, "update") || !strcmp(cmd, "upd") ||
        !strcmp(cmd, "delete") || !strcmp(cmd, "del") || !strcmp(cmd, "rm") ||
        !strcmp(cmd, "rename") || !strcmp(cmd, "ren") ||
        !strcmp(cmd, "repack") || !strcmp(cmd, "repair") ||
        !strcmp(cmd, "convert") || !strcmp(cmd, "conv")) {
        int kind;
        int argi = 2;
        ModifyOpts mo;
        int rc;
        if (!strcmp(cmd, "append") || !strcmp(cmd, "ap")) kind = 0;
        else if (!strcmp(cmd, "update") || !strcmp(cmd, "upd")) kind = 1;
        else if (!strcmp(cmd, "delete") || !strcmp(cmd, "del") || !strcmp(cmd, "rm")) kind = 2;
        else if (!strcmp(cmd, "rename") || !strcmp(cmd, "ren")) kind = 3;
        else if (!strcmp(cmd, "repack") || !strcmp(cmd, "repair")) kind = 4;
        else kind = 5;
        modify_opts_init(&mo);
        if (parse_modify_options(argc, argv, &argi, &mo) < 0) {
            free(mo.password_owned);
            return 1;
        }
        rc = cmd_modify(kind, argc, argv, argi, &mo);
        return rc;
    }
    if (!strcmp(cmd, "extract") || !strcmp(cmd, "x") || !strcmp(cmd, "unpack") ||
        !strcmp(cmd, "list") || !strcmp(cmd, "l") || !strcmp(cmd, "t") || !strcmp(cmd, "test")) {
        int listonly = (!strcmp(cmd, "list") || !strcmp(cmd, "l"));
        int testonly = (!strcmp(cmd, "t") || !strcmp(cmd, "test"));
        int argi = 2;
        int npos = 0;
        const char *arcname = 0;
        const char *dest = ".";
        const char *password = 0;
        char *password_owned = 0;
        int password_utf8 = 0;
        while (argi < argc) {
            const char *a = argv[argi];
            int r;
            if (!strcmp(a, "--")) {
                argi++;
                while (argi < argc) {
                    if (npos == 0) arcname = argv[argi];
                    else if (npos == 1) dest = argv[argi];
                    else { fprintf(stderr, "rkarc: too many arguments\n"); free(password_owned); return 1; }
                    npos++;
                    argi++;
                }
                break;
            }
            if (a[0] == '-' && a[1]) {
                r = password_option(argc, argv, &argi, &password, &password_owned,
                                    &password_utf8);
                if (r < 0) return 1;
                if (r > 0) continue;
                fprintf(stderr, "rkarc: unknown option '%s'\n", a);
                free(password_owned);
                return 1;
            }
            if (npos == 0) arcname = a;
            else if (npos == 1) dest = a;
            else { fprintf(stderr, "rkarc: too many arguments\n"); free(password_owned); return 1; }
            npos++;
            argi++;
        }
        if (!arcname) { usage(); free(password_owned); return 1; }
        if ((listonly || testonly) && npos > 1) { fprintf(stderr, "rkarc: too many arguments\n"); free(password_owned); return 1; }
        {
            int rc = cmd_extract_or_list(arcname, dest, listonly, testonly,
                                         password, password_utf8);
            free(password_owned);
            return rc;
        }
    }
    usage();
    return 1;
}

static char **rk_wide_argv(int *out_argc)
{
    const WCHAR *cmd = GetCommandLineW();
    size_t total = cmd ? wcslen(cmd) + 2u : 2u;
    WCHAR *buf = (WCHAR*)xmalloc(total * sizeof(WCHAR));
    char **args = 0;
    int n = 0, cap = 0;
    size_t i = 0;
    while (cmd && cmd[i]) {
        size_t blen = 0;
        int in_quote = 0;
        while (cmd[i] == L' ' || cmd[i] == L'\t') ++i;
        if (!cmd[i]) break;
        while (cmd[i]) {
            WCHAR c = cmd[i];
            if (!in_quote && (c == L' ' || c == L'\t')) break;
            if (c == L'\\') {
                size_t bs = 0, j;
                while (cmd[i] == L'\\') { ++bs; ++i; }
                if (cmd[i] == L'"') {
                    for (j = 0; j < bs / 2u; ++j) buf[blen++] = L'\\';
                    if (bs & 1u) { buf[blen++] = L'"'; ++i; }
                    else { in_quote = !in_quote; ++i; }
                } else {
                    for (j = 0; j < bs; ++j) buf[blen++] = L'\\';
                }
            } else if (c == L'"') {
                in_quote = !in_quote;
                ++i;
            } else {
                buf[blen++] = c;
                ++i;
            }
        }
        buf[blen] = 0;
        if (n + 2 > cap) {
            cap = cap ? cap * 2 : 8;
            args = (char**)xrealloc(args, sizeof(char*) * (size_t)cap);
        }
        args[n++] = rk_wide_to_utf8_dup(buf);
    }
    if (!args) args = (char**)xmalloc(sizeof(char*));
    args[n] = 0;
    free(buf);
    *out_argc = n;
    return args;
}

int main(void)
{
    int argc = 0, i, rc;
    char **argv = rk_wide_argv(&argc);
    rc = rk_main(argc, argv);
    for (i = 0; i < argc; ++i) free(argv[i]);
    free(argv);
    return rc;
}
