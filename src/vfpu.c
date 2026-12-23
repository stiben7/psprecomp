
#include "psprecomp/vfpu.h"
#include "psprecomp/recomp_rt.h"

#include <math.h>

#include <stdio.h>
#include <string.h>
#if defined(__ARM_NEON) && defined(__aarch64__)
#include <arm_neon.h>
#endif

static uint32_t g_prefix[3];
static int      g_prefix_set[3];

int psp_vfpu_pfx_any;

static int g_force_runtime;
void psp_vfpu_force_runtime(int on) { g_force_runtime = on != 0; psp_vfpu_pfx_any = g_force_runtime; }
static uint64_t g_traps;

static void build_tabs(void);
static int  g_tabs_ready;
static int8_t g_regs_tab[4][128][4], g_quad_tab[4][128][4], g_regs_len[4][128];

void psp_vfpu_reset(void) {
    if (!g_tabs_ready) build_tabs();
    memset(g_prefix, 0, sizeof g_prefix);
    memset(g_prefix_set, 0, sizeof g_prefix_set);
    psp_vfpu_pfx_any = g_force_runtime;
    g_traps = 0;
}

typedef struct { int8_t lane[4], neg[4], abs_[4], cst[4]; float k[4]; } src_pfx;
static src_pfx g_spfx[2];
static const float PFX_CONST[8];

void psp_vfpu_set_prefix(int which, uint32_t value) {
    if (which < 0 || which > 2) return;
    g_prefix[which] = value & 0xFFFFFu;
    g_prefix_set[which] = 1;
    psp_vfpu_pfx_any = 1;
    if (which < 2) {
        const uint32_t p = g_prefix[which];
        src_pfx *d = &g_spfx[which];
        for (int i = 0; i < 4; i++) {
            const int swz = (int)(p >> (2 * i)) & 3;
            d->lane[i] = (int8_t)swz;
            d->abs_[i] = (int8_t)((p >> (8 + i)) & 1);
            d->cst[i]  = (int8_t)((p >> (12 + i)) & 1);
            d->neg[i]  = (int8_t)((p >> (16 + i)) & 1);
            d->k[i] = PFX_CONST[swz + 4 * d->abs_[i]];
        }
    }
}

int psp_vfpu_prefix_pending(void) {
    return g_prefix_set[0] || g_prefix_set[1] || g_prefix_set[2];
}

uint64_t psp_vfpu_trap_count(void) { return g_traps; }

void psp_vfpu_unimplemented(uint32_t addr, const char *what) {

    if (g_traps < 16)
        fprintf(stderr, "psprecomp: VFPU %s at 0x%08X not implemented\n", what, addr);
    else if (g_traps == 16)
        fprintf(stderr, "psprecomp: (further VFPU traps suppressed)\n");
    g_traps++;
}

static void consume(void) { memset(g_prefix_set, 0, sizeof g_prefix_set); psp_vfpu_pfx_any = g_force_runtime; }
void psp_vfpu_consume(void) { consume(); }

static int  regs_compute(uint32_t vreg, int size, int out[4]);
static void quad_compute(uint32_t vreg, int size, int out[4]);

static void build_tabs(void) {
    for (int sz = 1; sz <= 4; sz++)
        for (uint32_t v = 0; v < 128; v++) {
            int r[4] = { 0, 0, 0, 0 }, q[4];
            g_regs_len[sz - 1][v] = (int8_t)regs_compute(v, sz, r);
            quad_compute(v, sz, q);
            for (int i = 0; i < 4; i++) { g_regs_tab[sz - 1][v][i] = (int8_t)r[i]; g_quad_tab[sz - 1][v][i] = (int8_t)q[i]; }
        }
    g_tabs_ready = 1;
}

int psp_vfpu_regs(uint32_t vreg, int size, int out[4]) {
    if (!g_tabs_ready) build_tabs();
    const int sz = (size < 1 || size > 4) ? 4 : size;
    const int8_t *t = g_regs_tab[sz - 1][vreg & 127];
    const int len = g_regs_len[sz - 1][vreg & 127];
    for (int i = 0; i < len; i++) out[i] = t[i];
    return len;
}

static const struct { uint8_t shift, mask; } FIRST_LANE[5] = { { 5, 2 }, { 5, 3 }, { 5, 2 }, { 6, 1 }, { 5, 2 } };

static int regs_compute(uint32_t vreg, int size, int out[4]) {
    const int n = size >= 1 && size <= 4 ? size : 4;
    const int base = (int)((vreg >> 2) & 7) * 4, fixed = (int)(vreg & 3);
    const int first = (int)((vreg >> FIRST_LANE[n].shift) & FIRST_LANE[n].mask);

    const int across = n > 1 && ((vreg >> 5) & 1);
    for (int i = 0; i < n; i++) {
        const int lane = (first + i) & 3;
        out[i] = base + (across ? lane * 32 + fixed : fixed * 32 + lane);
    }
    return n;
}

static void quad_regs(uint32_t vreg, int size, int out[4]) {
    if (!g_tabs_ready) build_tabs();
    const int sz = (size < 1 || size > 4) ? 4 : size;
    const int8_t *t = g_quad_tab[sz - 1][vreg & 127];
    out[0] = t[0]; out[1] = t[1]; out[2] = t[2]; out[3] = t[3];
}

static void quad_compute(uint32_t vreg, int size, int out[4]) {
    const int mtx = (vreg >> 2) & 7;
    const int col = vreg & 3;
    int transpose = (vreg >> 5) & 1;
    int row;
    switch (size) {
    case 1: row = (vreg >> 5) & 3; transpose = 0; break;
    case 3: row = (vreg >> 6) & 1; break;
    default: row = (vreg >> 5) & 2; break;
    }
    for (int i = 0; i < 4; i++) {
        const int step = (row + i) & 3;
        out[i] = transpose ? mtx * 4 + step * 32 + col : mtx * 4 + col * 32 + step;
    }
}

static const float PFX_CONST[8] = {
    0.0f, 1.0f, 2.0f, 0.5f, 3.0f, 1.0f / 3.0f, 0.25f, 1.0f / 6.0f
};

static int read_src(uint32_t vreg, int size, float out[4], int which) {
    if (!g_prefix_set[which] && g_tabs_ready && size >= 1 && size <= 4) {

        const int8_t *r = g_regs_tab[size - 1][vreg & 127];
        for (int i = 0; i < size; i++) out[i] = psp_cpu.v[r[i]];
        return size;
    }
    int q[4];
    quad_regs(vreg, size, q);
    if (!g_prefix_set[which]) {
        for (int i = 0; i < size; i++) out[i] = psp_cpu.v[q[i]];
        return size;
    }
    const src_pfx *d = &g_spfx[which];
    for (int i = 0; i < size; i++) {
        float x;
        if (d->cst[i]) x = d->k[i];
        else {
            x = psp_cpu.v[q[d->lane[i]]];
            if (d->abs_[i]) x = fabsf(x);
        }
        out[i] = d->neg[i] ? -x : x;
    }
    return size;
}

static void read_src_bits(uint32_t vreg, int size, uint32_t out[4], int which) {
    int q[4];
    quad_regs(vreg, size, q);
    uint32_t p = g_prefix_set[which] ? g_prefix[which] : 0xE4u;
    for (int i = 0; i < size; i++) out[i] = psp_f32_to_bits(psp_cpu.v[q[(p >> (2 * i)) & 3]]);
}

static void write_dst(uint32_t vreg, int size, const float in[4]) {
    if (!g_prefix_set[2] && g_tabs_ready && size >= 1 && size <= 4) {
        const int8_t *r = g_regs_tab[size - 1][vreg & 127];
        for (int i = 0; i < size; i++) psp_cpu.v[r[i]] = in[i];
        return;
    }
    int d[4];
    psp_vfpu_regs(vreg, size, d);
    const uint32_t p = g_prefix_set[2] ? g_prefix[2] : 0;
    for (int i = 0; i < size; i++) {
        if ((p >> (8 + i)) & 1) continue;
        float x = in[i];
        switch ((p >> (2 * i)) & 3) {
        case 1: x = x < 0.0f ? 0.0f : (x > 1.0f ? 1.0f : x); break;
        case 3: x = x < -1.0f ? -1.0f : (x > 1.0f ? 1.0f : x); break;
        default: break;
        }
        psp_cpu.v[d[i]] = x;
    }
}

static void write_dst_bits(uint32_t vreg, int size, const uint32_t in[4]) {
    int d[4];
    psp_vfpu_regs(vreg, size, d);
    const uint32_t p = g_prefix_set[2] ? g_prefix[2] : 0;
    for (int i = 0; i < size; i++) {
        if ((p >> (8 + i)) & 1) continue;
        psp_cpu.v[d[i]] = psp_bits_to_f32(in[i]);
    }
}

void psp_lv_s(uint32_t vt, uint32_t addr) {
    int r[4];
    psp_vfpu_regs(vt, 1, r);
    psp_cpu.v[r[0]] = psp_read_f32(addr & ~3u);
}

void psp_sv_s(uint32_t vt, uint32_t addr) {
    int r[4];
    psp_vfpu_regs(vt, 1, r);
    psp_write_f32(addr & ~3u, psp_cpu.v[r[0]]);
}

void psp_lv_q(uint32_t vt, uint32_t addr) {
    int r[4];
    psp_vfpu_regs(vt, 4, r);
    addr &= ~15u;
    for (int i = 0; i < 4; i++)
        psp_cpu.v[r[i]] = psp_read_f32(addr + (uint32_t)i * 4);
}

void psp_sv_q(uint32_t vt, uint32_t addr) {
    int r[4];
    psp_vfpu_regs(vt, 4, r);
    addr &= ~15u;
    for (int i = 0; i < 4; i++)
        psp_write_f32(addr + (uint32_t)i * 4, psp_cpu.v[r[i]]);
}

void psp_mtv(uint32_t reg, uint32_t value) {
    if (reg < 128) {
        int r[4];
        psp_vfpu_regs(reg, 1, r);
        psp_cpu.v[r[0]] = psp_bits_to_f32(value);
        return;
    }
    switch (reg - 128) {
    case 0: psp_vfpu_set_prefix(0, value); break;
    case 1: psp_vfpu_set_prefix(1, value); break;
    case 2: psp_vfpu_set_prefix(2, value); break;
    case 3: psp_cpu.vfpu_cc = value & 0x3F; break;
    default: break;
    }
}

uint32_t psp_mfv(uint32_t reg) {
    if (reg < 128) {
        int r[4];
        psp_vfpu_regs(reg, 1, r);
        return psp_f32_to_bits(psp_cpu.v[r[0]]);
    }
    switch (reg - 128) {
    case 0: return g_prefix[0];
    case 1: return g_prefix[1];
    case 2: return g_prefix[2];
    case 3: return psp_cpu.vfpu_cc;
    default: return 0;
    }
}

#define NO_PREFIX(size) (!(g_prefix_set[0] | g_prefix_set[1] | g_prefix_set[2]) && g_tabs_ready && \
                         (size) >= 1 && (size) <= 4)

#define BINOP(name, expr)                                                    \
    void psp_##name(uint32_t vd, uint32_t vs, uint32_t vt, int size) {       \
        if (NO_PREFIX(size)) {                                               \
            const int8_t *S = g_regs_tab[size - 1][vs & 127];                \
            const int8_t *T = g_regs_tab[size - 1][vt & 127];                \
            const int8_t *D = g_regs_tab[size - 1][vd & 127];                \
            float o_[4];                                                     \
            for (int i = 0; i < size; i++) {                                 \
                const float a = psp_cpu.v[S[i]], b = psp_cpu.v[T[i]];        \
                o_[i] = (expr);                                              \
            }                                                                \
            for (int i = 0; i < size; i++) psp_cpu.v[D[i]] = o_[i];          \
            return;                                                          \
        }                                                                    \
        float s[4], t[4], out[4];                                            \
        read_src(vs, size, s, 0);                                            \
        read_src(vt, size, t, 1);                                            \
        for (int i = 0; i < size; i++) {                                     \
            float a = s[i], b = t[i];                                        \
            out[i] = (expr);                                                 \
        }                                                                    \
        write_dst(vd, size, out);                                            \
        consume();                                                           \
    }

BINOP(vadd, a + b)
BINOP(vsub, a - b)
BINOP(vmul, a * b)
BINOP(vdiv, a / b)
BINOP(vmin, a < b ? a : b)
BINOP(vmax, a > b ? a : b)
BINOP(vsge, a >= b ? 1.0f : 0.0f)
BINOP(vslt, a <  b ? 1.0f : 0.0f)

void psp_vdot(uint32_t vd, uint32_t vs, uint32_t vt, int size) {
    if (NO_PREFIX(size)) {
        const int8_t *S = g_regs_tab[size - 1][vs & 127], *T = g_regs_tab[size - 1][vt & 127];
        float sum = 0.0f;
        for (int i = 0; i < size; i++) sum += psp_cpu.v[S[i]] * psp_cpu.v[T[i]];
        psp_cpu.v[g_regs_tab[0][vd & 127][0]] = sum;
        return;
    }
    float s[4], t[4], out[4];
    read_src(vs, size, s, 0);
    read_src(vt, size, t, 1);
    float sum = 0.0f;
    for (int i = 0; i < size; i++) sum += s[i] * t[i];
    out[0] = sum;
    write_dst(vd, 1, out);
    consume();
}

void psp_vscl(uint32_t vd, uint32_t vs, uint32_t vt, int size) {
    if (NO_PREFIX(size)) {
        const int8_t *S = g_regs_tab[size - 1][vs & 127], *D = g_regs_tab[size - 1][vd & 127];
        const float k = psp_cpu.v[g_regs_tab[0][vt & 127][0]];
        float o[4];
        for (int i = 0; i < size; i++) o[i] = psp_cpu.v[S[i]] * k;
        for (int i = 0; i < size; i++) psp_cpu.v[D[i]] = o[i];
        return;
    }
    float s[4], t[4], out[4];
    read_src(vs, size, s, 0);
    read_src(vt, 1, t, 1);
    for (int i = 0; i < size; i++) out[i] = s[i] * t[0];
    write_dst(vd, size, out);
    consume();
}

void psp_vcrs(uint32_t vd, uint32_t vs, uint32_t vt, int size) {
    float s[4], t[4], out[4];
    read_src(vs, 3, s, 0);
    read_src(vt, 3, t, 1);
    out[0] = s[1] * t[2];
    out[1] = s[2] * t[0];
    out[2] = s[0] * t[1];
    write_dst(vd, size < 3 ? size : 3, out);
    consume();
}

void psp_vcrsp(uint32_t vd, uint32_t vs, uint32_t vt, int size) {
    float s[4], t[4], out[4];
    if (size == 4) {
        read_src(vs, 4, s, 0);
        read_src(vt, 4, t, 1);
        out[0] =  s[0] * t[3] + s[1] * t[2] - s[2] * t[1] + s[3] * t[0];
        out[1] = -s[0] * t[2] + s[1] * t[3] + s[2] * t[0] + s[3] * t[1];
        out[2] =  s[0] * t[1] - s[1] * t[0] + s[2] * t[3] + s[3] * t[2];
        out[3] = -s[0] * t[0] - s[1] * t[1] - s[2] * t[2] + s[3] * t[3];
        write_dst(vd, 4, out);
    } else {
        read_src(vs, 3, s, 0);
        read_src(vt, 3, t, 1);
        out[0] = s[1] * t[2] - s[2] * t[1];
        out[1] = s[2] * t[0] - s[0] * t[2];
        out[2] = s[0] * t[1] - s[1] * t[0];
        write_dst(vd, 3, out);
    }
    consume();
}

static float sat0(float v) { return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v); }
static float sat1(float v) { return v < -1.0f ? -1.0f : (v > 1.0f ? 1.0f : v); }

void psp_vunary(int op, uint32_t vd, uint32_t vs, int size) {
    if (NO_PREFIX(size) && op <= PSP_VU_NEG) {
        const int8_t *S = g_regs_tab[size - 1][vs & 127], *D = g_regs_tab[size - 1][vd & 127];
        float o[4];
        for (int i = 0; i < size; i++) {
            const float a = psp_cpu.v[S[i]];
            o[i] = op == PSP_VU_MOV ? a : op == PSP_VU_ABS ? fabsf(a) : -a;
        }
        for (int i = 0; i < size; i++) psp_cpu.v[D[i]] = o[i];
        return;
    }
    float s[4], out[4];
    read_src(vs, size, s, 0);
    for (int i = 0; i < size; i++) {
        const float a = s[i];
        float r;
        switch (op) {
        case PSP_VU_MOV:  r = a;            break;
        case PSP_VU_ABS:  r = fabsf(a);     break;
        case PSP_VU_NEG:  r = -a;           break;
        case PSP_VU_ZERO: r = 0.0f;         break;
        case PSP_VU_ONE:  r = 1.0f;         break;
        case PSP_VU_RCP:  r = 1.0f / a;     break;
        case PSP_VU_NRCP: r = -1.0f / a;    break;
        case PSP_VU_RSQ:  r = 1.0f / psp_fsqrt(a); break;
        case PSP_VU_SQRT: r = psp_fsqrt(a); break;

        case PSP_VU_SIN:  r = sinf(a * 1.5707963267948966f);  break;
        case PSP_VU_COS:  r = cosf(a * 1.5707963267948966f);  break;
        case PSP_VU_NSIN: r = -sinf(a * 1.5707963267948966f); break;
        case PSP_VU_ASIN: r = asinf(a) * 0.6366197723675814f; break;
        case PSP_VU_EXP2: r = powf(2.0f, a);   break;
        case PSP_VU_REXP2:r = 1.0f / powf(2.0f, a); break;
        case PSP_VU_LOG2: r = logf(a) * 1.4426950408889634f; break;
        case PSP_VU_SAT0: r = sat0(a);      break;
        case PSP_VU_SAT1: r = sat1(a);      break;
        case PSP_VU_F2IZ: r = psp_bits_to_f32((uint32_t)(int32_t)a); break;
        case PSP_VU_I2F:  r = (float)(int32_t)psp_f32_to_bits(a);    break;
        default:          psp_vfpu_unimplemented(psp_cpu.pc, "vunary"); consume(); return;
        }
        out[i] = r;
    }
    write_dst(vd, size, out);
    consume();
}

static double pow2_up(uint32_t k)   { return (double)(1u << (k & 31)); }
static double pow2_down(uint32_t k) { return 1.0 / (double)(1u << (k & 31)); }

void psp_vf2i(int mode, uint32_t vd, uint32_t vs, uint32_t scale, int size) {
    float s[4];
    uint32_t out[4];
    read_src(vs, size, s, 0);
    for (int i = 0; i < size; i++) {
        double x = (double)s[i] * pow2_up(scale);
        int32_t r;
        if (x != x)                     r = 0x7FFFFFFF;
        else if (x >= 2147483647.0)     r = 0x7FFFFFFF;
        else if (x <= -2147483648.0)    r = (int32_t)0x80000000u;
        else {
            switch (mode) {
            case PSP_VF2I_NEAREST: r = (int32_t)nearbyint(x); break;
            case PSP_VF2I_ZERO:    r = (int32_t)x;            break;
            case PSP_VF2I_UP:      r = (int32_t)ceil(x);      break;
            default:               r = (int32_t)floor(x);     break;
            }
        }
        out[i] = (uint32_t)r;
    }
    write_dst_bits(vd, size, out);
    consume();
}

void psp_vi2f(uint32_t vd, uint32_t vs, uint32_t scale, int size) {
    uint32_t s[4];
    float out[4];
    read_src_bits(vs, size, s, 0);
    for (int i = 0; i < size; i++) out[i] = (float)((double)(int32_t)s[i] * pow2_down(scale));
    write_dst(vd, size, out);
    consume();
}

void psp_vcmov(uint32_t vd, uint32_t vs, int size, int tf, int imm3) {
    float s[4], cur[4];
    int d[4];
    read_src(vs, size, s, 0);
    psp_vfpu_regs(vd, size, d);
    for (int i = 0; i < size; i++) cur[i] = psp_cpu.v[d[i]];
    const uint32_t cc = psp_cpu.vfpu_cc;
    const int want = tf ? 0 : 1;
    for (int i = 0; i < size; i++) {
        int bit = imm3 < 6 ? imm3 : (imm3 == 6 ? i : -1);
        if (bit >= 0 && (int)((cc >> bit) & 1) == want) cur[i] = s[i];
    }
    write_dst(vd, size, cur);
    consume();
}

void psp_vrot(uint32_t vd, uint32_t vs, uint32_t imm5, int size) {
    float a[4], out[4];
    read_src(vs, 1, a, 0);
    const float ang = a[0] * 1.5707963267948966f;
    float sn = sinf(ang);
    const float cs = cosf(ang);
    if (imm5 & 0x10) sn = -sn;
    const int ci = (int)(imm5 & 3), si = (int)((imm5 >> 2) & 3);
    for (int i = 0; i < size; i++) {
        if (si == ci) out[i] = (i == ci) ? cs : sn;
        else          out[i] = (i == ci) ? cs : (i == si ? sn : 0.0f);
    }
    write_dst(vd, size, out);
    consume();
}

void psp_vfpu9(int op, uint32_t vd, uint32_t vs, int size) {
    float s[4], out[8];
    int osize = size;
    read_src(vs, size, s, 0);
    switch (op) {
    case PSP_V9_BFY1:
        out[0] = s[0] + s[1]; out[1] = s[0] - s[1];
        if (size == 4) { out[2] = s[2] + s[3]; out[3] = s[2] - s[3]; }
        break;
    case PSP_V9_BFY2:
        out[0] = s[0] + s[2]; out[1] = s[1] + s[3];
        out[2] = s[0] - s[2]; out[3] = s[1] - s[3];
        break;
    case PSP_V9_OCP:
        for (int i = 0; i < size; i++) out[i] = 1.0f - s[i];
        break;
    case PSP_V9_SOCP:
        for (int i = 0; i < size; i++) { out[2 * i] = sat0(1.0f - s[i]); out[2 * i + 1] = sat0(s[i]); }
        osize = size * 2;
        if (osize > 4) osize = 4;
        break;
    case PSP_V9_FAD:
        out[0] = 0.0f;
        for (int i = 0; i < size; i++) out[0] += s[i];
        osize = 1;
        break;
    case PSP_V9_AVG:
        out[0] = 0.0f;
        for (int i = 0; i < size; i++) out[0] += s[i];
        out[0] /= (float)size;
        osize = 1;
        break;
    case PSP_V9_SGN:
        for (int i = 0; i < size; i++) out[i] = s[i] > 0.0f ? 1.0f : (s[i] < 0.0f ? -1.0f : 0.0f);
        break;
    default:
        psp_vfpu_unimplemented(psp_cpu.pc, "vfpu9");
        consume();
        return;
    }
    write_dst(vd, osize, out);
    consume();
}

void psp_vconv(int op, uint32_t vd, uint32_t vs, int size) {
    uint32_t s[4], out[4] = { 0, 0, 0, 0 };
    int osize;
    read_src_bits(vs, size, s, 0);
    switch (op) {
    case PSP_V7_UC2I:
        for (int i = 0; i < 4; i++) out[i] = (((s[0] >> (8 * i)) & 0xFF) * 0x01010101u) >> 1;
        osize = 4;
        break;
    case PSP_V7_C2I:
        for (int i = 0; i < 4; i++) out[i] = ((s[0] >> (8 * i)) & 0xFF) << 24;
        osize = 4;
        break;
    case PSP_V7_US2I:
    case PSP_V7_S2I:
        osize = size * 2;
        if (osize > 4) osize = 4;
        for (int i = 0; i < osize; i++) {
            uint32_t h = (s[i / 2] >> (16 * (i & 1))) & 0xFFFF;
            out[i] = op == PSP_V7_US2I ? h << 15 : h << 16;
        }
        break;
    case PSP_V7_I2UC:
    case PSP_V7_I2C:
        for (int i = 0; i < size; i++) {
            uint32_t b = op == PSP_V7_I2UC ? ((int32_t)s[i] < 0 ? 0 : (s[i] >> 23) & 0xFF)
                                           : (s[i] >> 24) & 0xFF;
            out[0] |= b << (8 * i);
        }
        osize = 1;
        break;
    case PSP_V7_I2US:
    case PSP_V7_I2S:
        osize = (size + 1) / 2;
        for (int i = 0; i < size; i++) {
            uint32_t h = op == PSP_V7_I2US ? ((int32_t)s[i] < 0 ? 0 : (s[i] >> 15) & 0xFFFF)
                                           : (s[i] >> 16) & 0xFFFF;
            out[i / 2] |= h << (16 * (i & 1));
        }
        break;
    default:
        psp_vfpu_unimplemented(psp_cpu.pc, "vfpu7");
        consume();
        return;
    }
    write_dst_bits(vd, osize, out);
    consume();
}

static void matrix_cols(uint32_t vd, int size, int cols[4][4]) {

    const uint32_t mtx       = (vd >> 2) & 7;
    const uint32_t transpose = (vd >> 5) & 1;
    for (int c = 0; c < size; c++) {
        uint32_t vreg = (mtx << 2) | (uint32_t)c | (transpose << 5);
        psp_vfpu_regs(vreg, size, cols[c]);
    }
}

/* A matrix sits in the registers as four columns 32 apart, or as rows when it is named transposed. */
static inline void matrix_read(uint32_t v, int size, float m[4][4]) {
    const float *p = &psp_cpu.v[((v >> 2) & 7) * 4];
    if ((v >> 5) & 1) {
        for (int c = 0; c < size; c++)
            for (int r = 0; r < size; r++) m[c][r] = p[r * 32 + c];
    } else for (int c = 0; c < size; c++) memcpy(m[c], p + c * 32, (size_t)size * sizeof(float));
}

static inline void matrix_write(uint32_t v, int size, const float m[4][4]) {
    float *p = &psp_cpu.v[((v >> 2) & 7) * 4];
    if ((v >> 5) & 1) {
        for (int c = 0; c < size; c++)
            for (int r = 0; r < size; r++) p[r * 32 + c] = m[c][r];
    } else for (int c = 0; c < size; c++) memcpy(p + c * 32, m[c], (size_t)size * sizeof(float));
}

void psp_vmidt(uint32_t vd, int size) {
    int cols[4][4];
    matrix_cols(vd, size, cols);
    for (int c = 0; c < size; c++)
        for (int r = 0; r < size; r++)
            psp_cpu.v[cols[c][r]] = (c == r) ? 1.0f : 0.0f;
    consume();
}

void psp_vidt(uint32_t vd, int size) {
    float out[4];
    const int one = (int)(vd & (size == 2 ? 1u : 3u));
    for (int i = 0; i < size; i++) out[i] = (i == one) ? 1.0f : 0.0f;
    write_dst(vd, size, out);
    consume();
}

void psp_vcst(uint32_t vd, uint32_t which, int size) {
    static const float K[20] = {
        0.0f,
        3.4028235e38f,
        1.41421356f,
        0.70710678f,
        1.12837917f,
        0.63661977f,
        0.31830989f,
        0.78539816f,
        1.57079633f,
        3.14159265f,
        2.71828183f,
        1.44269504f,
        0.43429448f,
        0.69314718f,
        2.30258509f,
        6.28318531f,
        0.52359878f,
        0.30103000f,
        3.32192809f,
        0.86602540f,
    };

    const float k = which < 20 ? K[which] : 0.0f;
    float out[4];
    for (int i = 0; i < size; i++) out[i] = k;
    write_dst(vd, size, out);
    consume();
}

void psp_vmzero(uint32_t vd, int size) {
    int cols[4][4];
    matrix_cols(vd, size, cols);
    for (int c = 0; c < size; c++)
        for (int r = 0; r < size; r++) psp_cpu.v[cols[c][r]] = 0.0f;
    consume();
}

void psp_vmone(uint32_t vd, int size) {
    int cols[4][4];
    matrix_cols(vd, size, cols);
    for (int c = 0; c < size; c++)
        for (int r = 0; r < size; r++) psp_cpu.v[cols[c][r]] = 1.0f;
    consume();
}

static inline void vmmov_n(uint32_t vd, uint32_t vs, int size) {
    float tmp[4][4];
    matrix_read(vs, size, tmp);
    matrix_write(vd, size, tmp);
}
void psp_vmmov(uint32_t vd, uint32_t vs, int size) {
    if (size == 4) vmmov_n(vd, vs, 4);
    else if (size == 3) vmmov_n(vd, vs, 3);
    else vmmov_n(vd, vs, size);
    consume();
}

void psp_vmscl(uint32_t vd, uint32_t vs, uint32_t vt, int size) {
    float m[4][4];
    int t[4];
    matrix_read(vs, size, m);
    psp_vfpu_regs(vt, 1, t);
    const float k = psp_cpu.v[t[0]];
    for (int c = 0; c < size; c++)
        for (int r = 0; r < size; r++) m[c][r] *= k;
    matrix_write(vd, size, m);
    consume();
}

static void transform(uint32_t vd, uint32_t vs, uint32_t vt, int order, int homogeneous) {
    float m[4][4];
    int d[4], t[4];
    matrix_read(vs, order, m);
    const int vn = homogeneous ? order - 1 : order;
    psp_vfpu_regs(vt, vn, t);
    psp_vfpu_regs(vd, order, d);

    float in[4], out[4];
    for (int i = 0; i < vn; i++) in[i] = psp_cpu.v[t[i]];
    if (homogeneous) in[order - 1] = 1.0f;
    for (int i = 0; i < order; i++) {
        float sum = 0.0f;
        for (int k = 0; k < order; k++) sum += m[i][k] * in[k];
        out[i] = sum;
    }

    for (int i = 0; i < order; i++) psp_cpu.v[d[i]] = out[i];
    consume();
}

void psp_vtfm(uint32_t vd, uint32_t vs, uint32_t vt, int size)  { transform(vd, vs, vt, size, 0); }
void psp_vhtfm(uint32_t vd, uint32_t vs, uint32_t vt, int size) { transform(vd, vs, vt, size, 1); }

static inline void vmmul_n(uint32_t vd, uint32_t vs, uint32_t vt, int size) {
    float a[4][4] = { { 0 } }, b[4][4], out[4][4];
    matrix_read(vt, size, b);
#if defined(__ARM_NEON) && defined(__aarch64__)
    /* the same sums in the same order, one column of the result at a time */
    matrix_read(vs ^ 0x20u, size, a);
    float32x4_t k[4];
    for (int i = 0; i < size; i++) k[i] = vld1q_f32(a[i]);
    for (int c = 0; c < size; c++) {
        float32x4_t sum = vdupq_n_f32(0.0f);
        for (int i = 0; i < size; i++) {
            /* rounded as the plain loop always was: four terms apart, fewer in one step */
            if (size == 4) { const float32x4_t p = vmulq_n_f32(k[i], b[c][i]); sum = vaddq_f32(sum, p); }
            else sum = vfmaq_n_f32(sum, k[i], b[c][i]);
        }
        vst1q_f32(out[c], sum);
    }
#else
    matrix_read(vs, size, a);
    for (int c = 0; c < size; c++)
        for (int r = 0; r < size; r++) {
            float sum = 0.0f;
            for (int k = 0; k < size; k++) sum += a[r][k] * b[c][k];
            out[c][r] = sum;
        }
#endif
    matrix_write(vd, size, out);
}
void psp_vmmul(uint32_t vd, uint32_t vs, uint32_t vt, int size) {
    if (size == 4) vmmul_n(vd, vs, vt, 4);
    else if (size == 3) vmmul_n(vd, vs, vt, 3);
    else vmmul_n(vd, vs, vt, size);
    consume();
}

void psp_vcmp(uint32_t cond, uint32_t vs, uint32_t vt, int size) {
    float s[4], t[4];
    read_src(vs, size, s, 0);
    read_src(vt, size, t, 1);

    uint32_t cc = 0;
    int all = 1, any = 0;
    for (int i = 0; i < size; i++) {
        float a = s[i], b = t[i];
        int r;
        switch (cond & 0xF) {
        case 0:  r = 0;                         break;
        case 1:  r = (a == b);                  break;
        case 2:  r = (a <  b);                  break;
        case 3:  r = (a <= b);                  break;
        case 4:  r = 1;                         break;
        case 5:  r = (a != b);                  break;
        case 6:  r = (a >= b);                  break;
        case 7:  r = (a >  b);                  break;
        case 8:  r = (a == 0.0f);               break;
        case 9:  r = (a != a);                  break;
        case 10: r = isinf(a) != 0;             break;
        case 11: r = (a != a) || isinf(a);      break;
        case 12: r = (a != 0.0f);               break;
        case 13: r = (a == a);                  break;
        case 14: r = !isinf(a);                 break;
        default: r = !((a != a) || isinf(a));   break;
        }
        if (r) { cc |= 1u << i; any = 1; } else { all = 0; }
    }
    if (any) cc |= 1u << 4;
    if (all) cc |= 1u << 5;
    const uint32_t affected = ((1u << size) - 1) | (1u << 4) | (1u << 5);
    psp_cpu.vfpu_cc = (psp_cpu.vfpu_cc & ~affected) | cc;
    consume();
}

void psp_vimm(uint32_t vd, float value) {
    float out[4] = { value, 0, 0, 0 };
    write_dst(vd, 1, out);
    consume();
}
