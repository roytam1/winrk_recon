#ifndef PPMDLEGENC_H
#define PPMDLEGENC_H

#include "ppmdlegdec.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Legacy WinRK 1.x PPMD/PPMZ encoder (archive inner method 1).
 * `flags` is passed to the model init: low bits select the variant
 * (6 = PPMD, 7 = PPMZ); generic outer-type-1 streams use it directly,
 * while the text-wrapper main stream adds 0x10.  Initialize with
 * model_size/order matching the generic block header, feed bytes with
 * ppmdleg_enc_put(), then take the malloc'ed arithmetic stream with
 * ppmdleg_enc_finish() and close the encoder with ppmdleg_close(). */
PpmdLegDec *ppmdleg_enc_open(unsigned int model_size, int order, int flags);
int ppmdleg_enc_put(PpmdLegDec *d, int ch);
unsigned char *ppmdleg_enc_finish(PpmdLegDec *d, unsigned int *outlen);

#ifdef __cplusplus
}
#endif

#endif /* PPMDLEGENC_H */
