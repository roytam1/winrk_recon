/*
 * rolzlegdec.h - Legacy WinRK 1.14 ROLZ decompressor
 *
 * This module is a clean C89 port of the ROLZ stream decoder used by
 * WinRK 1.14 (ROLZDecompressor.cpp, method id 0).  The same raw stream
 * format is used for:
 *   - archive data payload streams (after the legacy wrapper header),
 *   - auxiliary streams inside that wrapper,
 *   - legacy metadata sections (markers 0xA2/0xA4/0xA6 in old .rk files).
 *
 * Stream format notes
 * -------------------
 * A legacy ROLZ stream is a raw arithmetic-coded bit stream with no
 * header and no end-of-stream marker.  The caller must know how many
 * output bytes to decode (from file metadata, wrapper side-stream counts,
 * or the text-frame handler).  The arithmetic decoder is flushed by the
 * encoder so that decoding the exact output length consumes the exact
 * compressed byte range without reading into a following stream.
 *
 * `model_size` comes from the legacy block header (0x200000 for normal
 * WinRK 1.14 archives).  Passing 0 selects ROLZLEG_DEFAULT_MODEL_SIZE.
 *
 * Memory/lifetime
 * ---------------
 * `rolzleg_open` does not copy the input buffer; the caller must keep
 * `src` valid and unmodified until `rolzleg_close`.
 *
 * Error handling
 * --------------
 *   rolzleg_open()          returns NULL on bad arguments or OOM.
 *   rolzleg_decode_byte()   returns 0..255, or -1 on malformed data or
 *                           if decoding would read past the input buffer.
 *                           There is no normal EOF value; stop after the
 *                           expected number of output bytes.
 *   rolzleg_decode()        returns 1 on success, 0 on error.
 *   rolzleg_decompress()    returns 1 on success, 0 on error; if
 *                           src_consumed is non-NULL it receives the number
 *                           of input bytes read.  For dstlen == 0 it does
 *                           not read any input and reports src_consumed=0.
 */
#ifndef ROLZLEGDEC_H
#define ROLZLEGDEC_H

#ifdef __cplusplus
extern "C" {
#endif

#define ROLZLEG_DEFAULT_MODEL_SIZE 0x00200000u

typedef struct RolzLegDec RolzLegDec;

/* Open a decoder over src[0..srclen-1].  The arithmetic decoder consumes
 * the first 4 bytes during open, so srclen must be at least 4. */
RolzLegDec *rolzleg_open(const unsigned char *src, unsigned int srclen,
                         unsigned int model_size);

/* Decode one output byte.  Returns 0..255, or -1 on error/input exhaustion. */
int rolzleg_decode_byte(RolzLegDec *d);

/* Decode exactly outlen bytes.  Returns 1 on success, 0 on failure. */
int rolzleg_decode(RolzLegDec *d, unsigned char *out, unsigned int outlen);

/* Number of input bytes consumed so far (includes the 4 initial bytes). */
unsigned int rolzleg_input_consumed(const RolzLegDec *d);

/* Release the decoder and all internal buffers. */
void rolzleg_close(RolzLegDec *d);

/* One-shot helper: decode exactly dstlen bytes from src and report how many
 * compressed input bytes were consumed.  Does not read input when dstlen==0. */
int rolzleg_decompress(const unsigned char *src, unsigned int srclen,
                       unsigned char *dst, unsigned int dstlen,
                       unsigned int model_size,
                       unsigned int *src_consumed);

#ifdef __cplusplus
}
#endif

#endif /* ROLZLEGDEC_H */
