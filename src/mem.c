
#include "psprecomp/mem.h"
#include "psprecomp/dispatch.h"
#include "psprecomp/cpu.h"

#include <stdio.h>
#include <stdlib.h>

psp_memory psp_mem;
uint64_t   psp_mem_bad_access;
psp_mem_direct psp_mem_fast;
static void direct_update(void);

static uint32_t g_wwatch;
static int g_whits;
void psp_mem_watch_write(uint32_t addr) { g_wwatch = addr; g_whits = 0; direct_update(); }
int psp_mem_watch_hits(void) { return g_whits; }

static void (*g_watch_hook)(uint32_t addr, uint32_t value);
void psp_mem_set_watch_hook(void (*fn)(uint32_t addr, uint32_t value)) { g_watch_hook = fn; }

static void (*g_wtrace)(uint32_t addr, uint32_t width, uint32_t value);
void psp_mem_trace_writes(void (*fn)(uint32_t addr, uint32_t width, uint32_t value)) { g_wtrace = fn; direct_update(); }

uint64_t psp_count_n[PSP_COUNT_MAX];
uint32_t psp_count_addr[PSP_COUNT_MAX];
void psp_count_hit(uint32_t k, uint32_t addr) {
    if (k >= PSP_COUNT_MAX) return;
    psp_count_n[k]++;
    psp_count_addr[k] = addr;
}

static void note_write(uint32_t addr, uint32_t width, uint32_t value) {
    if (g_wtrace) g_wtrace(addr, width, value);
    if (!g_wwatch || addr + width <= g_wwatch || addr > g_wwatch) return;
    if (g_whits++ < 32) {
        fprintf(stderr, "write%u 0x%08X to 0x%08X (watch 0x%08X) from fn 0x%08X\n",
                width * 8, value, addr, g_wwatch, psp_trace_last());
        if (g_watch_hook) g_watch_hook(addr, value);
    }
}

#define MAX_RWATCH 4
static uint32_t g_rwatch[MAX_RWATCH];
static int g_rwatch_n;
static void (*g_rwatch_hook)(uint32_t watched, uint32_t addr);
void psp_mem_watch_read(uint32_t addr) {
    if (!addr) { g_rwatch_n = 0; direct_update(); return; }
    for (int i = 0; i < g_rwatch_n; i++) if (g_rwatch[i] == addr) return;
    if (g_rwatch_n < MAX_RWATCH) g_rwatch[g_rwatch_n++] = addr;
    direct_update();
}
void psp_mem_set_read_watch_hook(void (*fn)(uint32_t watched, uint32_t addr)) { g_rwatch_hook = fn; }

static void note_read(uint32_t addr, uint32_t width) {
    for (int i = 0; i < g_rwatch_n; i++)
        if (addr < g_rwatch[i] + 4 && addr + width > g_rwatch[i]) {
            if (g_rwatch_hook) g_rwatch_hook(g_rwatch[i], addr);
            return;
        }
}

static void (*g_first_bad_hook)(uint32_t addr);
void psp_mem_set_first_bad_hook(void (*fn)(uint32_t addr)) { g_first_bad_hook = fn; }

static void (*g_bad_hook)(uint32_t addr, int write, int width);
void psp_mem_set_bad_hook(void (*fn)(uint32_t addr, int write, int width)) { g_bad_hook = fn; }

static void bad_access(uint32_t addr, int write, int width) {
    if (g_bad_hook) g_bad_hook(addr, write, width);

    if (psp_mem_bad_access == 0 && g_first_bad_hook) g_first_bad_hook(addr);
    if (psp_mem_bad_access == 0) {
        static const char *N[32] = {
            "zero","at","v0","v1","a0","a1","a2","a3","t0","t1","t2","t3",
            "t4","t5","t6","t7","s0","s1","s2","s3","s4","s5","s6","s7",
            "t8","t9","k0","k1","gp","sp","fp","ra" };
        fprintf(stderr, "\n--- first bad access: %s%d at 0x%08X (last fn 0x%08X) ---\n",
                write ? "write" : "read", width * 8, addr, psp_trace_last());
        for (int i = 0; i < 32; i += 4)
            fprintf(stderr, "  %-3s=0x%08X  %-3s=0x%08X  %-3s=0x%08X  %-3s=0x%08X\n",
                    N[i], psp_cpu.r[i], N[i+1], psp_cpu.r[i+1],
                    N[i+2], psp_cpu.r[i+2], N[i+3], psp_cpu.r[i+3]);
    }
    if (psp_mem_bad_access < 32)
        fprintf(stderr, "psprecomp: bad %s%d at 0x%08X (last fn 0x%08X)\n",
                write ? "write" : "read", width * 8, addr, psp_trace_last());
    psp_mem_bad_access++;
}

int psp_mem_init(void) {
    psp_mem.ram     = (uint8_t *)calloc(1, PSP_RAM_SIZE);
    psp_mem.vram    = (uint8_t *)calloc(1, PSP_VRAM_SIZE);
    psp_mem.scratch = (uint8_t *)calloc(1, PSP_SCRATCH_SIZE);
    if (!psp_mem.ram || !psp_mem.vram || !psp_mem.scratch) {
        fprintf(stderr, "psp_mem_init: ram=%p vram=%p scratch=%p\n",
                (void *)psp_mem.ram, (void *)psp_mem.vram, (void *)psp_mem.scratch);
        psp_mem_free();
        return -1;
    }
    psp_mem_bad_access = 0;
    direct_update();
    return 0;
}

void psp_mem_free(void) {
    psp_mem_fast.lim_r = psp_mem_fast.lim_w = 0;
    free(psp_mem.ram);
    free(psp_mem.vram);
    free(psp_mem.scratch);
    psp_mem.ram = psp_mem.vram = psp_mem.scratch = NULL;
}

static uint8_t *g_module;
static uint32_t g_module_base, g_module_size;

/* the last three bytes take the slow way, so one limit serves every width */
static void direct_update(void) {
    const uint32_t lim = psp_mem.ram && !g_module_size ? PSP_RAM_SIZE - 3u : 0u;
    psp_mem_fast.ram = psp_mem.ram;
    psp_mem_fast.lim_r = g_rwatch_n ? 0u : lim;
    psp_mem_fast.lim_w = g_wwatch || g_wtrace ? 0u : lim;
}

int psp_mem_map_module(uint32_t base, uint32_t size) {
    free(g_module);
    g_module = (uint8_t *)calloc(1, size ? size : 1);
    if (!g_module) { g_module_size = 0; direct_update(); return -1; }
    g_module_base = base;
    g_module_size = size;
    direct_update();
    return 0;
}

static void (*g_vram_hook)(uint32_t off, uint32_t size);
void psp_mem_set_vram_hook(void (*fn)(uint32_t off, uint32_t size)) { g_vram_hook = fn; }

void *psp_mem_ptr(uint32_t addr, uint32_t size) {
    const uint32_t a = addr & PSP_ADDR_MASK;

    if (g_module_size && a >= g_module_base && a < g_module_base + g_module_size) {
        uint32_t off = a - g_module_base;
        if (off + size > g_module_size) return NULL;
        return g_module + off;
    }

    if (a >= PSP_RAM_BASE && a < PSP_RAM_BASE + PSP_RAM_SIZE) {
        uint32_t off = a - PSP_RAM_BASE;
        if (off + size > PSP_RAM_SIZE) return NULL;
        return psp_mem.ram + off;
    }
    if (a >= PSP_VRAM_BASE && a < PSP_VRAM_BASE + PSP_VRAM_SIZE) {
        uint32_t off = a - PSP_VRAM_BASE;
        if (off + size > PSP_VRAM_SIZE) return NULL;
        if (g_vram_hook) g_vram_hook(off, size ? size : 1);
        return psp_mem.vram + off;
    }
    if (a >= PSP_SCRATCH_BASE && a < PSP_SCRATCH_BASE + PSP_SCRATCH_SIZE) {
        uint32_t off = a - PSP_SCRATCH_BASE;
        if (off + size > PSP_SCRATCH_SIZE) return NULL;
        return psp_mem.scratch + off;
    }
    return NULL;
}

#define RAM_FAST_READ(TYPE)                                                     \
    {                                                                           \
        const uint32_t off_ = (addr & PSP_ADDR_MASK) - PSP_RAM_BASE;            \
        if (!g_module_size && off_ <= PSP_RAM_SIZE - (uint32_t)sizeof(TYPE)) {  \
            TYPE v_;                                                            \
            memcpy(&v_, psp_mem.ram + off_, sizeof v_);                         \
            return v_;                                                          \
        }                                                                       \
    }

#define READ_BODY(TYPE)                              \
    if (g_rwatch_n) note_read(addr, (uint32_t)sizeof(TYPE)); \
    RAM_FAST_READ(TYPE)                              \
    void *p = psp_mem_ptr(addr, (uint32_t)sizeof(TYPE)); \
    if (!p) { bad_access(addr, 0, (int)sizeof(TYPE)); return 0; }      \
    TYPE v;                                          \
    memcpy(&v, p, sizeof v);                         \
    return v;

uint8_t  psp_read8_slow(uint32_t addr) { READ_BODY(uint8_t)  }
uint16_t psp_read16_slow(uint32_t addr) { READ_BODY(uint16_t) }
uint32_t psp_read32_slow(uint32_t addr) { READ_BODY(uint32_t) }
float    psp_read_f32_slow(uint32_t addr) { READ_BODY(float)  }

#define WRITE_BODY(TYPE)                             \
    void *p;                                         \
    {                                                \
        const uint32_t off_ = (addr & PSP_ADDR_MASK) - PSP_RAM_BASE;           \
        if (!g_module_size && off_ <= PSP_RAM_SIZE - (uint32_t)sizeof(TYPE))   \
            p = psp_mem.ram + off_;                                            \
        else p = psp_mem_ptr(addr, (uint32_t)sizeof(TYPE));                    \
    }                                                \
    if (!p) { bad_access(addr, 1, (int)sizeof(TYPE)); return; }         \
    if (g_wwatch || g_wtrace) { uint32_t v_ = 0; memcpy(&v_, &val, sizeof(TYPE) < 4 ? sizeof(TYPE) : 4); \
      note_write(addr, (uint32_t)sizeof(TYPE), v_); }            \
    memcpy(p, &val, sizeof(TYPE));

void psp_write8_slow(uint32_t addr, uint8_t  val) { WRITE_BODY(uint8_t)  }
void psp_write16_slow(uint32_t addr, uint16_t val) { WRITE_BODY(uint16_t) }
void psp_write32_slow(uint32_t addr, uint32_t val) { WRITE_BODY(uint32_t) }
void psp_write_f32_slow(uint32_t addr, float  val) { WRITE_BODY(float)    }

int psp_mem_write_block(uint32_t addr, const void *src, uint32_t len) {
    void *p = psp_mem_ptr(addr, len);
    if (!p) return -1;
    memcpy(p, src, len);
    return 0;
}

int psp_mem_read_block(void *dst, uint32_t addr, uint32_t len) {
    void *p = psp_mem_ptr(addr, len);
    if (!p) return -1;
    memcpy(dst, p, len);
    return 0;
}
