/* WinRK Fast compressor public interface (methods 11, 12, 15). */
#ifndef FASTENC_H
#define FASTENC_H

/* Returns a malloc'ed WinRK Fast block payload (outer header + arithmetic
   stream), or NULL on an unsupported method/allocation failure.
   The caller frees the returned buffer. */
unsigned char *fast_compress(int method, const unsigned char *in,
                             unsigned int inlen, unsigned int *outlen);

#endif
