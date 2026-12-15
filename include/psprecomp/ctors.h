#ifndef PSPRECOMP_CTORS_H
#define PSPRECOMP_CTORS_H

#include <stdint.h>

int psp_ctors_find(uint32_t lo, uint32_t hi, uint32_t code_lo, uint32_t code_hi,
                   uint32_t *out_addr, int *out_count);

int psp_ctors_run(uint32_t table);

#endif