
#ifndef ALLEGREX_EMIT_H
#define ALLEGREX_EMIT_H

#include "analyze.h"
#include "container.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *outdir;
    const char *prefix;
    const char *module;

    const psp_import_entry *imports;
    int                     nimports;

    const uint32_t *hooks;
    int             nhooks;

    const uint32_t *sw_addr, *sw_word;
    const uint8_t  *sw_id;
    int             nsw;

    const uint32_t *fps30_load, *fps30_call;
    int             nfps30_load, nfps30_call;

    const uint32_t *count_at;
    int             ncount;

    const uint32_t *site_load;
    int             nsite_load;

    int             hook_all;
} emit_opts;

int a_emit(const a_analysis *an, const emit_opts *o);

typedef struct { int reg; int cst; int abs, neg; } a_vpfx_src;
typedef struct { int reg; int masked; int sat; } a_vpfx_dst;
int a_vpfx_plan_src(unsigned vreg, int size, long prefix, a_vpfx_src out[4]);
int a_vpfx_plan_dst(unsigned vreg, int size, long prefix, a_vpfx_dst out[4]);

#ifdef __cplusplus
}
#endif

#endif
