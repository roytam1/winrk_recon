#ifndef PPMDLEGDEC_H
#define PPMDLEGDEC_H

#ifdef __cplusplus
extern "C" {
#endif

/* Legacy WinRK 1.14 PPMD/PPMZ decompressor (archive inner method 1).
 *
 * One PpmdLegDec instance decodes one independent arithmetic-coded stream
 * (the WinRK text wrapper starts a fresh model for each auxiliary stream and
 * for the main stream).  The caller advances its input pointer by
 * ppmdleg_consumed() after finishing a stream.
 *
 * The bytes returned are the raw codec symbols.  For WinRK text blocks the
 * outer test/TextDecompressHandler applies its text transform (lowercase
 * words, separated punctuation, etc.) on top of these bytes.
 */

typedef struct PpmdLegDec PpmdLegDec;

/* Open a decoder on an in-memory compressed stream.
 *   model_size : u32 value from the method-1 header (bytes of model memory)
 *   order      : high 16 bits of the composite header value
 *   flags      : low 16 bits of the composite header value (variant 6 or 7),
 *                optionally OR'ed with 0x10 for the main text stream
 *                (auxiliary streams use variant only).
 * Returns NULL on invalid parameters / allocation failure.
 */
PpmdLegDec *ppmdleg_open(const unsigned char *src, unsigned int len,
                         unsigned int model_size, int order, int flags);

/* Decode one byte (0..255).  Returns -1 on malformed/truncated input. */
int ppmdleg_decode(PpmdLegDec *d);

/* Number of compressed input bytes actually read so far. */
unsigned int ppmdleg_consumed(const PpmdLegDec *d);

/* Release all memory associated with the decoder. */
void ppmdleg_close(PpmdLegDec *d);

#ifdef __cplusplus
}
#endif

#endif /* PPMDLEGDEC_H */
