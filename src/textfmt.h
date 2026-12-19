#ifndef TEXTFMT_H
#define TEXTFMT_H

#ifdef __cplusplus
extern "C" {
#endif

/* Fragment plan for the WinRK text-handler complex (side-channel formatting)
 * branch.  The plan describes a format-preserving encoding that uses only:
 *   - the raw-text newline handling path (side stream A carries EOL style),
 *   - short fragments/lines (<= 56 bytes), so per-line formatting is emitted
 *     without invoking the arithmetic side model.
 * Each fragment has a 4-byte zero arithmetic side buffer (f4=4), side stream
 * B is unused (fc=0), and a single spacer byte is appended to the logical
 * text stream for every fragment because the decoder consumes one extra
 * text symbol when leaving a fragment. */
typedef struct {
    unsigned int frag_count;
    unsigned char *descs;       /* one descriptor byte per fragment (0x80) */
    unsigned int *f4;           /* side arithmetic buffer length (4) */
    unsigned int *f8;           /* side A bytes consumed / produced */
    unsigned int *fc;           /* side B bytes consumed / produced (0) */
    unsigned int *f10;          /* main logical text bytes in fragment */
    unsigned char *main_text;   /* fragment text plus spacer byte per fragment */
    unsigned int main_text_len;
    unsigned char *side_a;      /* side stream A output bytes ('0' per LF) */
    unsigned int side_a_len;
} WinrkTextFormatPlan;

int winrk_text_format_plan_build(const unsigned char *in, unsigned int inlen,
                                 WinrkTextFormatPlan *out);
void winrk_text_format_plan_free(WinrkTextFormatPlan *p);

#ifdef __cplusplus
}
#endif

#endif /* TEXTFMT_H */
