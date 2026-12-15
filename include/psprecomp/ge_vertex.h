
#ifndef PSPRECOMP_GE_VERTEX_H
#define PSPRECOMP_GE_VERTEX_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void psp_ge_mul43(const float *m, const float in[3], float out[3]);
void psp_ge_mul33(const float *m, const float in[3], float out[3]);

void psp_ge_skin(const float *bones, const float *weights, int n,
                 const float pos[3], const float nrm[3], float pos_out[3], float nrm_out[3]);

typedef struct {
    int   enabled[4];
    int   type[4];
    int   comp[4];
    float pos[4][3], dir[4][3], att[4][3];
    float spot_exp[4], spot_cut[4];
    float ambient[4][3], diffuse[4][3], specular[4][3];
    float mat_emissive[3], mat_ambient[4], mat_diffuse[3], mat_specular[3];
    float global_ambient[4];
    float shininess;
    int   mat_update;
} psp_ge_lighting;

void psp_ge_lighting_from_regs(const uint32_t *regs, int vertex_has_color, psp_ge_lighting *L);

void psp_ge_light(const psp_ge_lighting *L, const float color[4], const float pos[3],
                  const float nrm[3], float out[4]);

void psp_ge_shade_map(const uint32_t *regs, const float nrm[3], float uv[2]);

#ifdef __cplusplus
}
#endif

#endif
