
#ifndef ALLEGREX_ANALYZE_H
#define ALLEGREX_ANALYZE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint32_t addr;

    uint32_t start;
    uint32_t end;
    uint32_t insns;
    unsigned has_return  : 1;
    unsigned has_indirect: 1;
    unsigned has_vfpu    : 1;
} a_func;

typedef struct {
    const uint8_t *code;
    uint32_t base;
    uint32_t size;
    uint32_t stub_addr, stub_size;

    int scan_calls;

    uint32_t scan_base;
    uint32_t scan_size;

    const uint8_t *image;
    uint32_t       image_base;
    uint32_t       image_size;

    a_func   *funcs;
    int       nfuncs;
    uint32_t *imports;
    int       nimports;
    uint32_t *indirects;
    int       nindirects;

    int       ntables;
    int       ntable_targets;

    uint64_t insns;
    uint64_t vfpu;
    uint64_t invalid;
    uint32_t bytes_reached;

    uint32_t text_size;

    uint32_t *owner;
    uint32_t  nwords;
} a_analysis;

#define A_NO_OWNER 0xFFFFFFFFu

int a_discover(a_analysis *an, const uint32_t *seeds, int nseeds);

int a_scan_data_pointers(const a_analysis *an,
                         const uint8_t *region, uint32_t region_len,
                         uint32_t *out, int max);

void a_analysis_free(a_analysis *an);

int a_in_range(const a_analysis *an, uint32_t addr);

int a_scan_code_pointers(const a_analysis *an, uint32_t *out, int max);

#ifdef __cplusplus
}
#endif

#endif
