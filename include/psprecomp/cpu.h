
#ifndef PSPRECOMP_CPU_H
#define PSPRECOMP_CPU_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    PSP_REG_ZERO = 0, PSP_REG_AT,
    PSP_REG_V0, PSP_REG_V1,
    PSP_REG_A0, PSP_REG_A1, PSP_REG_A2, PSP_REG_A3,
    PSP_REG_T0, PSP_REG_T1, PSP_REG_T2, PSP_REG_T3,
    PSP_REG_T4, PSP_REG_T5, PSP_REG_T6, PSP_REG_T7,
    PSP_REG_S0, PSP_REG_S1, PSP_REG_S2, PSP_REG_S3,
    PSP_REG_S4, PSP_REG_S5, PSP_REG_S6, PSP_REG_S7,
    PSP_REG_T8, PSP_REG_T9,
    PSP_REG_K0, PSP_REG_K1,
    PSP_REG_GP, PSP_REG_SP, PSP_REG_FP, PSP_REG_RA,
    PSP_NUM_GPR = 32
};

extern const char *const psp_reg_names[PSP_NUM_GPR];

typedef struct {
    uint32_t r[PSP_NUM_GPR];
    uint32_t hi, lo;
    uint32_t pc;

    float    f[32];
    uint32_t fcr31;

    float    v[128];
    uint32_t vfpu_cc;
} psp_cpu_state;

extern psp_cpu_state psp_cpu;

static inline void psp_set_reg(uint32_t idx, uint32_t val) {
    if (idx != PSP_REG_ZERO) psp_cpu.r[idx] = val;
}

void psp_cpu_reset(void);

#define PSP_FCR31_C (1u << 23)

static inline int  psp_fpu_cond(void)      { return (psp_cpu.fcr31 & PSP_FCR31_C) != 0; }
static inline void psp_fpu_set_cond(int c) {
    psp_cpu.fcr31 = c ? (psp_cpu.fcr31 | PSP_FCR31_C) : (psp_cpu.fcr31 & ~PSP_FCR31_C);
}

#ifdef __cplusplus
}
#endif

#endif
