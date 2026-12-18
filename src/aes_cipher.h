/*
 * aes_cipher.h - Standard AES/Rijndael block cipher (128-bit block)
 *
 * Supports 128-, 192- and 256-bit keys.  This is the plain FIPS-197 AES
 * single-block primitive (ECB block operation only); block chaining,
 * padding and password-based key derivation are the caller's job.
 *
 * The context is a fixed-size value type; no heap allocation is used.
 * It may be copied freely after rk_aes_setkey succeeds.
 */
#ifndef AES_CIPHER_H
#define AES_CIPHER_H

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { unsigned char opaque[512]; int rounds; } RkAesCtx;

/* Expand a 16-, 24- or 32-byte key into ctx.
 * Returns 1 on success, 0 on a bad key length or null pointer. */
int rk_aes_setkey(RkAesCtx *ctx, const unsigned char *key,
                  unsigned int keylen);

/* Encrypt or decrypt one 16-byte block.  in and out may be the same
 * buffer.  ctx must have been initialized by a successful setkey. */
void rk_aes_encrypt_block(const RkAesCtx *ctx, const unsigned char in[16],
                          unsigned char out[16]);
void rk_aes_decrypt_block(const RkAesCtx *ctx, const unsigned char in[16],
                          unsigned char out[16]);

#ifdef __cplusplus
}
#endif

#endif /* AES_CIPHER_H */
