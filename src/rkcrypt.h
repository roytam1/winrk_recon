/*
 * rkcrypt.h - WinRK archive encryption helpers
 *
 * Implements WinRK's password-based key derivation and verifier (both the
 * legacy unsalted scheme used by WinRK 1.14 and the salted scheme used by
 * newer WinRK versions), plus a block-cipher dispatch for Square, AES and
 * Twofish.  Block cipher mode in WinRK archives is ECB with zero padding.
 */
#ifndef RKCRYPT_H
#define RKCRYPT_H

#include "square_cipher.h"
#include "aes_cipher.h"
#include "twofish_cipher.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RK_CIPHER_SQUARE       1
#define RK_CIPHER_RIJNDAEL128  2
#define RK_CIPHER_RIJNDAEL192  3
#define RK_CIPHER_RIJNDAEL256  4
#define RK_CIPHER_TWOFISH128   5
#define RK_CIPHER_TWOFISH192   6
#define RK_CIPHER_TWOFISH256   7

typedef struct {
    int method;
    int keylen;
    union {
        RkSquareCtx sq;
        RkAesCtx aes;
        RkTwofishCtx tf;
    } u;
} RkBlockCipher;

/* Parse a case-insensitive cipher name; accepts short aliases like aes128,
 * twofish-256, square.  Returns method 1..7 or -1. */
int rk_cipher_from_name(const char *name);
int rk_cipher_keylen(int method);

/* Key derivation.
 * Legacy WinRK 1.14 (unsalted):
 *   H = SHA256(password UTF-16LE), then 20000x H = SHA256(H),
 *   key = first keylen bytes of H.
 * Newer WinRK (salted):
 *   H = SHA256(password UTF-16LE), then 20000x H = SHA256(H || salt),
 *   key = first keylen bytes of H.  saltlen is keylen. */
void rk_kdf_legacy(int method, const char *password, unsigned char key[32]);
void rk_kdf_salted(int method, const char *password,
                   const unsigned char *salt, unsigned int saltlen,
                   unsigned char key[32]);
void rk_kdf_legacy_utf8(int method, const char *password_utf8,
                        unsigned char key[32]);
void rk_kdf_salted_utf8(int method, const char *password_utf8,
                        const unsigned char *salt, unsigned int saltlen,
                        unsigned char key[32]);

/* WinRK's 20-byte archive key verifier: raw SHA-1(key) (state words in
 * little-endian order, as WinRK's SHA-1 stores them), then 10000 more
 * SHA-1 rounds over the 20-byte value. */
void rk_verifier(const unsigned char *key, unsigned int keylen,
                 unsigned char out[20]);

int rk_block_setkey(RkBlockCipher *ctx, int method,
                    const unsigned char *key, unsigned int keylen);
void rk_block_encrypt_block(const RkBlockCipher *ctx,
                            const unsigned char in[16],
                            unsigned char out[16]);
void rk_block_decrypt_block(const RkBlockCipher *ctx,
                            const unsigned char in[16],
                            unsigned char out[16]);

/* Zero-padded ECB helpers.  inlen may be any size; padded length is rounded
 * up to a multiple of 16 (zero bytes appended). */
unsigned char *rk_encrypt_zeros(const RkBlockCipher *ctx,
                                const unsigned char *in, unsigned int inlen,
                                unsigned int *outlen);
/* Decrypt len bytes (must be a multiple of 16) into out. Returns 1 on ok. */
int rk_decrypt_buffer(const RkBlockCipher *ctx,
                      const unsigned char *in, unsigned int inlen,
                      unsigned char *out);

#ifdef __cplusplus
}
#endif

#endif /* RKCRYPT_H */
