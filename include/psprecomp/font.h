
#ifndef PSPRECOMP_FONT_H
#define PSPRECOMP_FONT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const uint8_t *data;
    size_t size;
    int32_t revision;
    int32_t map_len, ptr_len, map_bpe, ptr_bpe;
    uint32_t first_glyph, last_glyph;
    uint32_t max_glyph_w, max_glyph_h;
    const uint8_t *tab[4];
    int tab_len[4];
    const uint8_t *map, *ptrs, *glyphs;
    size_t glyphs_size;
} psp_pgf;

typedef struct {
    int w, h, left, top;
    int flags, shadow_flags, shadow_id;
    int32_t dimension[2], x_adjust[2], y_adjust[2], advance[2];
    uint64_t bitmap_bit;
} psp_pgf_glyph;

int psp_pgf_parse(psp_pgf *f, const uint8_t *data, size_t size);
int psp_pgf_find(const psp_pgf *f, uint32_t code, psp_pgf_glyph *g);
int psp_pgf_decode(const psp_pgf *f, const psp_pgf_glyph *g, uint8_t *out);
uint32_t psp_pgf_bits(const uint8_t *base, size_t limit_bytes, uint64_t pos, int n);

typedef int (*psp_font_host_fn)(uint32_t code, psp_pgf_glyph *g, uint8_t *px, size_t cap);

void psp_font_set_host(psp_font_host_fn fn);
/* Called after each sceFontGetCharGlyphImage with where the glyph was drawn: buffer, bytes per
   line, pixel format (0/1: 4-bit, 2: 8-bit, 3: 24-bit, 4: 32-bit), buffer size, top-left of the
   bitmap and the character drawn (after any fallback). */
typedef void (*psp_font_glyph_fn)(uint32_t buf, uint32_t bpl, int fmt, int bw, int bh, int x0, int y0,
                                  uint32_t code, const psp_pgf_glyph *g);
void psp_font_set_glyph_hook(psp_font_glyph_fn fn);

#ifdef __cplusplus
}
#endif

#endif
