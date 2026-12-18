#ifndef FPWDEC_H
#define FPWDEC_H

#ifdef __cplusplus
extern "C" {
#endif

int fpw_decompress(const unsigned char *payload, unsigned int len,
                   unsigned char *out, unsigned int outlen);

unsigned char *fpw_compress(int method, const unsigned char *in,
                            unsigned int inlen, unsigned int *outlen);

#ifdef __cplusplus
}
#endif

#endif
