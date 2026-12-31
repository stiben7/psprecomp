
#ifndef PSPRECOMP_RENDER_H
#define PSPRECOMP_RENDER_H

#include <stdint.h>
#include <stdio.h>

typedef struct {
    int      x, y;
    uint32_t rgba;
} psp_vertex;

enum {
    PSP_PRIM_POINTS = 0,
    PSP_PRIM_LINES,
    PSP_PRIM_LINE_STRIP,
    PSP_PRIM_TRIANGLES,
    PSP_PRIM_TRIANGLE_STRIP,
    PSP_PRIM_TRIANGLE_FAN,
    PSP_PRIM_SPRITES
};

typedef struct {
    const char *name;

    int  (*init)(int width, int height);
    void (*shutdown)(void);

    void (*set_target)(uint32_t addr, uint32_t stride, int fmt);

    void (*draw)(int prim, const psp_vertex *v, int count);

    void (*finish)(void);

    void (*present)(void);
} psp_render_backend;

int psp_render_select(const char *name);

const psp_render_backend *psp_render_current(void);

extern const psp_render_backend psp_render_software;
extern const psp_render_backend psp_render_null;

uint64_t psp_render_pixels(void);
void     psp_render_reset_pixels(void);

typedef struct {
    float x, y;
    float z;
    float rhw;
    float u, v;
    float r, g, b, a;
    float fog;
} psp_gpu_vertex;

typedef struct {
    uint32_t fb_addr, fb_stride;
    int      fb_fmt;
    uint32_t zb_addr, zb_stride;
    int      sx0, sy0, sx1, sy1;
    int      clear;
    uint32_t clear_which;
    int      tex;
    uint32_t tex_addr, tex_w, tex_h, tex_bufw;
    int      tex_psm, tex_swz;
    uint64_t tex_key;
    int      tex_linear, tex_clamp_u, tex_clamp_v;
    int      tfunc, trgba, tdbl;
    uint32_t env;
    int      atest; int afunc; uint32_t aref, amask;
    int      ztest; int zfunc; int zwrite;
    int      blend; int bsrc, bdst, beq; uint32_t fixa, fixb;
    uint32_t mask_rgb, mask_a;
    int      fog;
    uint32_t fog_color;
    int      through;
} psp_gpu_state;

enum {
    PSP_TL_U_WORLD = 0,
    PSP_TL_U_VIEW = 3,
    PSP_TL_U_PROJ = 6,
    PSP_TL_U_TGEN = 10,
    PSP_TL_U_BONES = 13,
    PSP_TL_U_VSCALE = 37,
    PSP_TL_U_VCENTRE = 38,
    PSP_TL_U_UV = 39,
    PSP_TL_U_TEXSIZE = 40,
    PSP_TL_U_EMISSIVE = 41,
    PSP_TL_U_AMBIENT = 42,
    PSP_TL_U_DIFFUSE = 43,
    PSP_TL_U_SPECULAR = 44,
    PSP_TL_U_GLOBAL = 45,
    PSP_TL_U_SHINE = 46,
    PSP_TL_U_LIGHTS = 47,
    PSP_TL_U_SHADE = 79,
    PSP_TL_U_FOG = 81,
    PSP_TL_NU = 82
};
enum {
    PSP_TL_I_LAYOUT0 = 0,
    PSP_TL_I_LAYOUT1 = 1,
    PSP_TL_I_LAYOUT2 = 2,
    PSP_TL_I_LIGHT = 3,
    PSP_TL_NI = 4
};
enum { PSP_TL_F_LIT = 1, PSP_TL_F_SKIN = 2, PSP_TL_F_REVERSE_NORMALS = 4 };

typedef struct {
    const uint8_t  *vdata;
    uint32_t        vbytes;
    const uint32_t *idx;
    int             nidx;
    uint32_t        nverts;
    const float    *u;
    const int32_t  *i;
    int             cull;

} psp_gpu_tl;

typedef struct {
    const char *name;

    int  (*draw)(const psp_gpu_state *st, const psp_gpu_vertex *v, int nverts);

    void (*sync_vram)(uint32_t addr, uint32_t bytes);
    void (*vram_written)(uint32_t addr, uint32_t bytes);

    int  coherent_on_access;

    int  (*draw_tl)(const psp_gpu_state *st, const psp_gpu_tl *tl);
} psp_gpu_backend;

void psp_gpu_set_backend(const psp_gpu_backend *be);

void psp_gpu_set_gpu_transform(int on);

void psp_gpu_pos_override_add(uint32_t addr, uint32_t stride, uint32_t nverts, const float *pos);
void psp_gpu_pos_override_clear(void);
int psp_gpu_pos_override_has(uint32_t addr);

/* A strip's fuller stand-in: corners as float u, v, RGBA8, float x, y, z (24 bytes; the place in the strip's own units), triangles as
   16-bit indices. The hook gets an unindexed strip's corner count, vertex type and bytes; 1 = draw *out instead (GPU vertex path only). */
typedef struct { const uint8_t *v; uint32_t nv; const uint16_t *idx; uint32_t nidx; } psp_gpu_mesh;
void psp_gpu_set_mesh_hook(int (*fn)(uint32_t count, uint32_t vt, const uint8_t *data, uint32_t bytes, psp_gpu_mesh *out));
void psp_gpu_set_prim_hook(void (*fn)(uint32_t vaddr, uint32_t count, uint32_t vt, uint32_t iaddr, uint32_t tex));
int  psp_gpu_gpu_transform(void);
const psp_gpu_backend *psp_gpu_get_backend(void);

void psp_gpu_cpu_sync(void);

void psp_gpu_dump_next_frame(const char *path);

FILE *psp_gpu_dump_out(void);

void psp_gpu_decode_texture(uint32_t *out);
/* The current palette mode's colours for indexes 0..255, RGBA8. */
void psp_gpu_palette256(uint32_t out[256]);
uint64_t psp_gpu_texture_hash(void);

#endif