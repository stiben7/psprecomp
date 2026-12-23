
#ifndef PSPRECOMP_MEM_H
#define PSPRECOMP_MEM_H

#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PSP_ADDR_MASK       0x3FFFFFFFu

#define PSP_SCRATCH_BASE    0x00010000u
#define PSP_SCRATCH_SIZE    0x00004000u
#define PSP_VRAM_BASE       0x04000000u
#define PSP_VRAM_SIZE       0x00200000u
#define PSP_RAM_BASE        0x08000000u
#if defined(__ANDROID__)
#define PSP_RAM_SIZE        0x08000000u
#else
#define PSP_RAM_SIZE        0x38000000u
#endif
#define PSP_HOST_RAM_BASE   0x0A000000u
#define PSP_GE_RAM_TOP      0x10000000u
#define PSP_LOW_RAM_SIZE    (PSP_GE_RAM_TOP - PSP_RAM_BASE)

typedef struct {
    uint8_t *ram;
    uint8_t *vram;
    uint8_t *scratch;
} psp_memory;

extern psp_memory psp_mem;

int  psp_mem_init(void);
void psp_mem_free(void);

int psp_mem_map_module(uint32_t base, uint32_t size);

void *psp_mem_ptr(uint32_t addr, uint32_t size);

void psp_mem_set_vram_hook(void (*fn)(uint32_t off, uint32_t size));

extern uint64_t psp_mem_bad_access;
void psp_mem_watch_write(uint32_t addr);
void psp_mem_set_first_bad_hook(void (*fn)(uint32_t addr));
void psp_mem_set_bad_hook(void (*fn)(uint32_t addr, int write, int width));
int psp_mem_watch_hits(void);

void psp_mem_set_watch_hook(void (*fn)(uint32_t addr, uint32_t value));

void psp_mem_watch_read(uint32_t addr);
void psp_mem_trace_writes(void (*fn)(uint32_t addr, uint32_t width, uint32_t value));
void psp_mem_set_read_watch_hook(void (*fn)(uint32_t watched, uint32_t addr));

/* Main memory is read and written in place; everything else (VRAM, scratch, a mapped module, watches,
   bad addresses) goes through the functions in mem.c. The game code does this at 600,000 places, and a
   call for each took a third of its time. lim_*: how many bytes may be reached directly, 0 for none. */
typedef struct { uint8_t *ram; uint32_t lim_r, lim_w; } psp_mem_direct;
#if defined(__GNUC__) || defined(__clang__)
#define PSP_MEM_SLOW __attribute__((cold, noinline))
#define PSP_MEM_LIKELY(x) __builtin_expect(!!(x), 1)
extern __attribute__((visibility("hidden"))) psp_mem_direct psp_mem_fast;
#else
#define PSP_MEM_SLOW
#define PSP_MEM_LIKELY(x) (x)
extern psp_mem_direct psp_mem_fast;
#endif
PSP_MEM_SLOW uint8_t  psp_read8_slow (uint32_t addr);
PSP_MEM_SLOW uint16_t psp_read16_slow(uint32_t addr);
PSP_MEM_SLOW uint32_t psp_read32_slow(uint32_t addr);
PSP_MEM_SLOW float    psp_read_f32_slow(uint32_t addr);
PSP_MEM_SLOW void psp_write8_slow (uint32_t addr, uint8_t  val);
PSP_MEM_SLOW void psp_write16_slow(uint32_t addr, uint16_t val);
PSP_MEM_SLOW void psp_write32_slow(uint32_t addr, uint32_t val);
PSP_MEM_SLOW void psp_write_f32_slow(uint32_t addr, float val);
#define PSP_MEM_ACCESS(NAME, TYPE)                                                              \
    static inline TYPE psp_read##NAME(uint32_t addr) {                                          \
        const uint32_t off_ = (addr & PSP_ADDR_MASK) - PSP_RAM_BASE;                            \
        if (PSP_MEM_LIKELY(off_ < psp_mem_fast.lim_r)) {                                        \
            TYPE v_; memcpy(&v_, psp_mem_fast.ram + off_, sizeof v_); return v_;                \
        }                                                                                       \
        return psp_read##NAME##_slow(addr);                                                     \
    }                                                                                           \
    static inline void psp_write##NAME(uint32_t addr, TYPE val) {                               \
        const uint32_t off_ = (addr & PSP_ADDR_MASK) - PSP_RAM_BASE;                            \
        if (PSP_MEM_LIKELY(off_ < psp_mem_fast.lim_w)) memcpy(psp_mem_fast.ram + off_, &val, sizeof val); \
        else psp_write##NAME##_slow(addr, val);                                                 \
    }
PSP_MEM_ACCESS(8, uint8_t)
PSP_MEM_ACCESS(16, uint16_t)
PSP_MEM_ACCESS(32, uint32_t)
PSP_MEM_ACCESS(_f32, float)
#undef PSP_MEM_ACCESS

uint32_t psp_fps30_read32(uint32_t addr);
float    psp_fps30_read_f32(uint32_t addr);
void     psp_fps30_begin(void);
void     psp_fps30_end(void);

#define PSP_COUNT_MAX 16384
extern uint64_t psp_count_n[PSP_COUNT_MAX];
extern uint32_t psp_count_addr[PSP_COUNT_MAX];
void psp_count_hit(uint32_t k, uint32_t addr);

uint32_t psp_site_read32(uint32_t site, uint32_t addr);
float    psp_site_read_f32(uint32_t site, uint32_t addr);

int psp_mem_write_block(uint32_t addr, const void *src, uint32_t len);
int psp_mem_read_block(void *dst, uint32_t addr, uint32_t len);

#ifdef __cplusplus
}
#endif

#endif
