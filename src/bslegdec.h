#ifndef BSLEGDEC_H
#define BSLEGDEC_H

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Legacy WinRK 1.x BitStream decoder (compression methods 3 and 4).
 *
 * Each stream is an arithmetic-coded stream with an adaptive bit-context
 * model (the "BitStreamBase" class in WinRK 1.14) and a match model.  A stream
 * has no explicit end marker: decoding stops when the requested byte count has
 * been produced.  Input is consumed lazily (four bytes at open, then as the
 * arithmetic decoder renormalizes).  bsleg_consumed() reports how many input
 * bytes were actually read by this stream, so a caller can place the next
 * stream at src + bsleg_consumed().
 */

typedef struct bsleg_dec bsleg_dec;

/*
 * Open a decoder on src[0..len-1].
 *   order : model order / context bits (header byte; WinRK default is 20)
 *   lsb   : non-zero for method 3/bitstream_lsb (bit 0 first),
 *           zero for method 4/bitstream_msb (bit 7 first)
 * Returns NULL on bad parameters or if the initial four input bytes are not
 * available.
 */
bsleg_dec *bsleg_open(const unsigned char *src, unsigned int len,
                      int order, int lsb);

/*
 * Decode one output byte (0..255).  Returns -1 if the arithmetic coder needs
 * an input byte beyond the supplied buffer (or if an internal malformed state
 * is detected).  After -1 the decoder is marked eof/failed and stays failed.
 */
int bsleg_decode_byte(bsleg_dec *d);

/* Number of input bytes consumed so far by this stream. */
unsigned int bsleg_consumed(const bsleg_dec *d);

/* Non-zero once a read past the supplied input or an internal error occurred. */
int bsleg_eof(const bsleg_dec *d);

/* Release all memory owned by the decoder. */
void bsleg_close(bsleg_dec *d);

#ifdef __cplusplus
}
#endif

#endif /* BSLEGDEC_H */
