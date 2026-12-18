#ifndef RK_SQUARE_CIPHER_H
#define RK_SQUARE_CIPHER_H

/* WinRK Square block cipher: 128-bit block, 128-bit key, 8 rounds.
   Public context is fixed-size and self-contained (no heap allocation). */
typedef struct {
    unsigned char rk[144];
    int rounds;
} RkSquareCtx;

void rk_square_setkey(RkSquareCtx *ctx, const unsigned char key[16]);
void rk_square_encrypt_block(const RkSquareCtx *ctx, const unsigned char in[16],
                             unsigned char out[16]);
void rk_square_decrypt_block(const RkSquareCtx *ctx, const unsigned char in[16],
                             unsigned char out[16]);

#endif /* RK_SQUARE_CIPHER_H */
