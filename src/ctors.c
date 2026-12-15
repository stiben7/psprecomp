

#include "psprecomp/ctors.h"
#include "psprecomp/mem.h"
#include "psprecomp/dispatch.h"
#include "psprecomp/cpu.h"

#include <stdio.h>

int psp_ctors_find(uint32_t lo, uint32_t hi, uint32_t code_lo, uint32_t code_hi,
                   uint32_t *out_addr, int *out_count) {
    uint32_t best_addr = 0;
    int best_count = 0;

    for (uint32_t a = lo; a + 4 < hi; a += 4) {
        int n = 0;
        uint32_t p = a;
        for (;; p += 4) {
            uint32_t v = psp_read32(p);
            if (v < code_lo || v >= code_hi || (v & 3)) break;
            n++;
            if (n > 4096) break;
        }
        if (n >= 2 && psp_read32(p) == 0 && n > best_count) {
            best_count = n;
            best_addr = a;
        }
        if (n) a = p - 4;
    }

    if (!best_count) return -1;
    if (out_addr)  *out_addr = best_addr;
    if (out_count) *out_count = best_count;
    return 0;
}

int psp_ctors_run(uint32_t table) {
    int n = 0;
    for (uint32_t p = table; ; p += 4) {
        uint32_t fn = psp_read32(p);
        if (!fn) break;

        psp_cpu.r[PSP_REG_RA] = 0;
        psp_dispatch(fn);
        n++;
        if (n > 4096) break;
    }
    return n;
}
