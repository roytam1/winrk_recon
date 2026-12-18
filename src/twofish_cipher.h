#ifndef RK_TWOFISH_CIPHER_H
#define RK_TWOFISH_CIPHER_H

#ifdef __cplusplus
extern "C" {
#endif

/* Fixed-size Twofish context (no dynamic allocation).
 * opaque holds the 40 round subkeys and key-dependent S-box bytes.
 * rounds is set to 16 on success and 0 on a rejected key. */
typedef struct {
    unsigned char opaque[2048];
    int rounds;
} RkTwofishCtx;

/* keylen must be 16, 24, or 32 bytes. Returns 1 on success, 0 on bad input. */
int rk_twofish_setkey(RkTwofishCtx *ctx, const unsigned char *key,
                      unsigned int keylen);

/* Encrypt/decrypt one 128-bit block (16 bytes). in and out may alias. */
void rk_twofish_encrypt_block(const RkTwofishCtx *ctx,
                              const unsigned char in[16],
                              unsigned char out[16]);
void rk_twofish_decrypt_block(const RkTwofishCtx *ctx,
                              const unsigned char in[16],
                              unsigned char out[16]);

#ifdef __cplusplus
}
#endif

#endif /* RK_TWOFISH_CIPHER_H */
