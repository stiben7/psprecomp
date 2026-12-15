
#ifndef PSPRECOMP_VFPU_H
#define PSPRECOMP_VFPU_H

#include "cpu.h"
#include "mem.h"

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int psp_vfpu_regs(uint32_t vreg, int size, int out[4]);

void psp_lv_s(uint32_t vt, uint32_t addr);
void psp_lv_q(uint32_t vt, uint32_t addr);
void psp_sv_s(uint32_t vt, uint32_t addr);
void psp_sv_q(uint32_t vt, uint32_t addr);

void psp_vadd(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vsub(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vmul(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vdiv(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vmin(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vmax(uint32_t vd, uint32_t vs, uint32_t vt, int size);

void psp_vdot(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vscl(uint32_t vd, uint32_t vs, uint32_t vt, int size);

void psp_vcmp(uint32_t cond, uint32_t vs, uint32_t vt, int size);

enum {
    PSP_VU_MOV = 0, PSP_VU_ABS, PSP_VU_NEG, PSP_VU_ZERO, PSP_VU_ONE,
    PSP_VU_RCP, PSP_VU_RSQ, PSP_VU_SQRT, PSP_VU_SIN, PSP_VU_COS,
    PSP_VU_EXP2, PSP_VU_LOG2, PSP_VU_SAT0, PSP_VU_SAT1,
    PSP_VU_NRCP, PSP_VU_NSIN, PSP_VU_REXP2, PSP_VU_ASIN,
    PSP_VU_F2IZ, PSP_VU_I2F
};
void psp_vunary(int op, uint32_t vd, uint32_t vs, int size);

void psp_vmidt(uint32_t vd, int size);
void psp_vidt(uint32_t vd, int size);
void psp_vimm(uint32_t vd, float value);
void psp_vcst(uint32_t vd, uint32_t which, int size);
void psp_vmzero(uint32_t vd, int size);
void psp_vmone(uint32_t vd, int size);
void psp_vmmov(uint32_t vd, uint32_t vs, int size);

void psp_vmscl(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vtfm(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vmmul(uint32_t vd, uint32_t vs, uint32_t vt, int size);

void psp_vhtfm(uint32_t vd, uint32_t vs, uint32_t vt, int size);

void psp_vsge(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vslt(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vcrs(uint32_t vd, uint32_t vs, uint32_t vt, int size);
void psp_vcrsp(uint32_t vd, uint32_t vs, uint32_t vt, int size);

enum { PSP_VF2I_NEAREST = 0, PSP_VF2I_ZERO, PSP_VF2I_UP, PSP_VF2I_DOWN };
void psp_vf2i(int mode, uint32_t vd, uint32_t vs, uint32_t scale, int size);
void psp_vi2f(uint32_t vd, uint32_t vs, uint32_t scale, int size);

void psp_vcmov(uint32_t vd, uint32_t vs, int size, int tf, int imm3);
void psp_vrot(uint32_t vd, uint32_t vs, uint32_t imm5, int size);

enum {
    PSP_V9_BFY1 = 0x02, PSP_V9_BFY2 = 0x03, PSP_V9_OCP = 0x04, PSP_V9_SOCP = 0x05,
    PSP_V9_FAD = 0x06, PSP_V9_AVG = 0x07, PSP_V9_SGN = 0x0A
};
void psp_vfpu9(int op, uint32_t vd, uint32_t vs, int size);

enum {
    PSP_V7_UC2I = 0x18, PSP_V7_C2I = 0x19, PSP_V7_US2I = 0x1A, PSP_V7_S2I = 0x1B,
    PSP_V7_I2UC = 0x1C, PSP_V7_I2C = 0x1D, PSP_V7_I2US = 0x1E, PSP_V7_I2S = 0x1F
};
void psp_vconv(int op, uint32_t vd, uint32_t vs, int size);

void     psp_mtv(uint32_t reg, uint32_t value);
uint32_t psp_mfv(uint32_t reg);

void psp_vfpu_set_prefix(int which, uint32_t value);
int  psp_vfpu_prefix_pending(void);

extern int psp_vfpu_pfx_any;
void psp_vfpu_consume(void);
void psp_vfpu_force_runtime(int on);
void psp_vfpu_reset(void);

void psp_vfpu_unimplemented(uint32_t addr, const char *what);
uint64_t psp_vfpu_trap_count(void);

#ifdef __cplusplus
}
#endif

#endif
