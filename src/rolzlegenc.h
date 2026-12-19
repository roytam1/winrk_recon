#ifndef ROLZLEGENC_H
#define ROLZLEGENC_H

#ifdef __cplusplus
extern "C" {
#endif

/* Encode a legacy WinRK 1.14 metadata stream using a literal-only token
 * stream (no matches).  The output is a valid legacy ROLZ/arithmetic stream
 * decodable by rolzlegdec.  Returns malloc'ed buffer or NULL on failure. */
unsigned char *rolzleg_compress_literals(const unsigned char *in,
                                         unsigned int inlen,
                                         unsigned int model_size,
                                         unsigned int *outlen);

#ifdef __cplusplus
}
#endif

#endif /* ROLZLEGENC_H */
