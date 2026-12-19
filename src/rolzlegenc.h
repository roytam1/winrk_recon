#ifndef ROLZLEGENC_H
#define ROLZLEGENC_H

#ifdef __cplusplus
extern "C" {
#endif

/* Encode a legacy WinRK 1.14 ROLZ stream using literal, hash-match,
 * rep-match and short-rep tokens.  The output is decodable by original
 * WinRK 1.14 and rolzlegdec.  Returns a malloc'ed buffer or NULL on failure. */
unsigned char *rolzleg_compress(const unsigned char *in,
                                unsigned int inlen,
                                unsigned int model_size,
                                unsigned int *outlen);

#ifdef __cplusplus
}
#endif

#endif /* ROLZLEGENC_H */
