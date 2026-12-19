#ifndef TEXTFMT_H
#define TEXTFMT_H

#ifdef __cplusplus
extern "C" {
#endif

/* Fragment plan for the WinRK text-handler complex (side-channel formatting)
 * branch.  The plan emits:
 *   - side stream A with EOL codes for newline placeholders,
 *   - side stream B indentation byte counts (leading spaces stripped from
 *     subsequent/trailing lines when the decoder's indentation path reads
 *     them),
 *   - per-fragment arithmetic side buffers carrying the adaptive long-line
 *     decisions (LapModel/BitModel coded), or a 4-byte placeholder when the
 *     fragment uses only the short raw-text path,
 *   - a single spacer byte in the logical text stream per fragment because
 *     the decoder consumes one extra text symbol when leaving a fragment. */
typedef struct {
    unsigned int frag_count;
    unsigned char *descs;       /* one descriptor byte per fragment (0x80) */
    unsigned int *f4;           /* side arithmetic buffer length */
    unsigned int *f8;           /* side A bytes consumed / produced */
    unsigned int *fc;           /* side B bytes consumed / produced */
    unsigned int *f10;          /* main logical text bytes in fragment */
    unsigned int *out_lens;     /* original output bytes represented by fragment */
    unsigned char *side_ar;     /* concatenated per-fragment arithmetic side buffers */
    unsigned int side_ar_len;
    unsigned char *main_text;   /* fragment text plus spacer byte per fragment */
    unsigned int main_text_len;
    unsigned char *side_a;      /* side stream A output bytes ('0' per LF) */
    unsigned int side_a_len;
    unsigned char *side_b;      /* side stream B indentation byte(s) */
    unsigned int side_b_len;
} WinrkTextFormatPlan;

int winrk_text_format_plan_build(const unsigned char *in, unsigned int inlen,
                                 WinrkTextFormatPlan *out);
void winrk_text_format_plan_free(WinrkTextFormatPlan *p);

#ifdef __cplusplus
}
#endif

#endif /* TEXTFMT_H */
