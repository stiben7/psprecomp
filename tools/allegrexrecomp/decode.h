
#ifndef ALLEGREX_DECODE_H
#define ALLEGREX_DECODE_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PSP_RA_INDEX 31

typedef enum {
    A_INVALID = 0,

    A_SLL, A_SRL, A_SRA, A_SLLV, A_SRLV, A_SRAV, A_ROTR, A_ROTRV,
    A_JR, A_JALR, A_MOVZ, A_MOVN, A_SYSCALL, A_BREAK, A_SYNC,
    A_MFHI, A_MTHI, A_MFLO, A_MTLO,
    A_CLZ, A_CLO,
    A_MULT, A_MULTU, A_DIV, A_DIVU, A_MADD, A_MADDU, A_MSUB, A_MSUBU,
    A_ADD, A_ADDU, A_SUB, A_SUBU, A_AND, A_OR, A_XOR, A_NOR,
    A_SLT, A_SLTU, A_MAX, A_MIN,

    A_BLTZ, A_BGEZ, A_BLTZL, A_BGEZL, A_BLTZAL, A_BGEZAL, A_BLTZALL, A_BGEZALL,

    A_J, A_JAL,
    A_BEQ, A_BNE, A_BLEZ, A_BGTZ,
    A_BEQL, A_BNEL, A_BLEZL, A_BGTZL,

    A_ADDI, A_ADDIU, A_SLTI, A_SLTIU, A_ANDI, A_ORI, A_XORI, A_LUI,

    A_EXT, A_INS, A_WSBH, A_WSBW, A_SEB, A_SEH, A_BITREV,

    A_LB, A_LH, A_LWL, A_LW, A_LBU, A_LHU, A_LWR,
    A_SB, A_SH, A_SWL, A_SW, A_SWR,
    A_LL, A_SC, A_CACHE, A_PREF,

    A_MFC0, A_MTC0, A_CFC0, A_CTC0, A_MFIC, A_MTIC, A_ERET,

    A_MFC1, A_CFC1, A_MTC1, A_CTC1,
    A_BC1F, A_BC1T, A_BC1FL, A_BC1TL,
    A_ADD_S, A_SUB_S, A_MUL_S, A_DIV_S, A_SQRT_S, A_ABS_S, A_MOV_S, A_NEG_S,
    A_ROUND_W_S, A_TRUNC_W_S, A_CEIL_W_S, A_FLOOR_W_S,
    A_CVT_W_S, A_CVT_S_W, A_C_COND_S,
    A_LWC1, A_SWC1,

    A_MFV, A_MTV, A_MFVC, A_MTVC, A_BVF, A_BVT, A_BVFL, A_BVTL,
    A_LV_S, A_LV_Q, A_SV_S, A_SV_Q, A_LVL_Q, A_LVR_Q, A_SVL_Q, A_SVR_Q,
    A_VADD, A_VSUB, A_VDIV, A_VMUL, A_VDOT, A_VSCL, A_VHDP, A_VCRS, A_VDET,
    A_VCMP, A_VMIN, A_VMAX, A_VSCMP, A_VSGE, A_VSLT,
    A_VMOV, A_VABS, A_VNEG, A_VZERO, A_VONE, A_VRCP, A_VRSQ, A_VSQRT,
    A_VSIN, A_VCOS, A_VEXP2, A_VLOG2, A_VI2F, A_VF2I,

    A_VPFXS, A_VPFXT, A_VPFXD,
    A_VIDT, A_VSAT0, A_VSAT1, A_VASIN, A_VNRCP, A_VNSIN, A_VREXP2,
    A_VCST, A_VF2IN, A_VF2IZ, A_VF2IU, A_VF2ID, A_VCMOV, A_VWBN,
    A_VMMUL, A_VTFM2, A_VTFM3, A_VTFM4, A_VMSCL, A_VCRSP, A_VROT,
    A_VMMOV, A_VMIDT, A_VMZERO, A_VMONE,

    A_VIIM,
    A_VFIM,

    A_VFPU7,
    A_VFPU9,
    A_VFPU_UNKNOWN,

    A_NOP,
    A_OP_COUNT
} a_op;

typedef enum {
    F_NONE, F_RD_RS_RT, F_RT_RS_IMM, F_RT_RS_UIMM, F_RD_RT_SA, F_RD_RT_RS,
    F_RS_RT_OFF, F_RS_OFF, F_TARGET, F_RS, F_RD_RS, F_RD_RT, F_RD, F_RS_RT,
    F_RT_IMM, F_RT_OFF_BASE, F_FT_OFF_BASE, F_RT_FS, F_FD_FS_FT, F_FD_FS,
    F_FS_FT, F_OFF, F_CODE, F_RT_RS_POS_SZ, F_RD_RS_RT_SA,
    F_VD_VS_VT, F_VD_VS, F_VT_OFF_BASE, F_RT_VD, F_UNKNOWN
} a_fmt;

typedef struct {
    uint32_t raw;
    uint32_t addr;
    a_op     op;
    a_fmt    fmt;

    uint8_t  rs, rt, rd, sa;
    int32_t  imm;
    uint32_t target;

    uint8_t  fs, ft, fd;
    uint8_t  fcond;

    uint8_t  vs, vt, vd;
    uint8_t  vsize;

    unsigned has_target     : 1;
    unsigned is_branch      : 1;
    unsigned is_jump        : 1;
    unsigned is_call        : 1;
    unsigned is_indirect    : 1;
    unsigned is_return      : 1;
    unsigned is_likely      : 1;
    unsigned has_delay_slot : 1;
    unsigned ends_block     : 1;
} a_insn;

int a_decode(uint32_t word, uint32_t addr, a_insn *out);

const char *a_mnemonic(a_op op);

int a_format(const a_insn *in, char *buf, int buflen);

const char *a_reg_name(unsigned idx);
const char *a_freg_name(unsigned idx);

#ifdef __cplusplus
}
#endif

#endif
