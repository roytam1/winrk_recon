#ifndef BSLEGENC_H
#define BSLEGENC_H

#ifdef __cplusplus
extern "C" {
#endif

/* Compress data to a legacy WinRK BitStream LSB/MSB stream (methods 3/4).
 * order is the model order byte (WinRK default 20). lsb != 0 selects
 * method 3, otherwise method 4. Returns malloc'ed stream or NULL. */
unsigned char *bsleg_compress(const unsigned char *in, unsigned int inlen,
                              int order, int lsb, unsigned int *outlen);

#ifdef __cplusplus
}
#endif

#endif /* BSLEGENC_H */
