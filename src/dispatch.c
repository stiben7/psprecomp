
#include "psprecomp/dispatch.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t addr;
    psp_fn_t fn;
    int      used;
} slot;

static slot   *g_table;
static uint32_t g_cap;
static uint32_t g_count;
static uint64_t g_misses;
static psp_miss_fn_t g_miss;
static psp_miss_ctx_fn_t g_miss_ctx;

void psp_set_miss_context(psp_miss_ctx_fn_t fn) { g_miss_ctx = fn; }
void psp_miss_context(void) { if (g_miss_ctx) g_miss_ctx(); }

static uint32_t hash_addr(uint32_t a) {

    return (a >> 2) * 2654435761u;
}

static void grow(void) {
    uint32_t ncap = g_cap ? g_cap * 2 : 4096;
    slot *nt = (slot *)calloc(ncap, sizeof *nt);
    if (!nt) return;

    for (uint32_t i = 0; i < g_cap; i++) {
        if (!g_table[i].used) continue;
        uint32_t m = ncap - 1;
        uint32_t j = hash_addr(g_table[i].addr) & m;
        while (nt[j].used) j = (j + 1) & m;
        nt[j] = g_table[i];
    }
    free(g_table);
    g_table = nt;
    g_cap = ncap;
}

void psp_register(uint32_t addr, psp_fn_t fn) {
    if (!g_table || (g_count + 1) * 4 >= g_cap * 3) grow();
    if (!g_table) return;

    uint32_t m = g_cap - 1;
    uint32_t j = hash_addr(addr) & m;
    while (g_table[j].used) {
        if (g_table[j].addr == addr) { g_table[j].fn = fn; return; }
        j = (j + 1) & m;
    }
    g_table[j].addr = addr;
    g_table[j].fn = fn;
    g_table[j].used = 1;
    g_count++;
}

void psp_register_label(uint32_t addr, psp_fn_t fn) {
    if (!g_table || (g_count + 1) * 4 >= g_cap * 3) grow();
    if (!g_table) return;

    uint32_t m = g_cap - 1;
    uint32_t j = hash_addr(addr) & m;
    while (g_table[j].used) {
        if (g_table[j].addr == addr) return;
        j = (j + 1) & m;
    }
    g_table[j].addr = addr;
    g_table[j].fn = fn;
    g_table[j].used = 1;
    g_count++;
}

psp_fn_t psp_lookup(uint32_t addr) {
    if (!g_table) return NULL;
    uint32_t m = g_cap - 1;
    uint32_t j = hash_addr(addr) & m;
    while (g_table[j].used) {
        if (g_table[j].addr == addr) return g_table[j].fn;
        j = (j + 1) & m;
    }
    return NULL;
}

#define TRACE_DEPTH 32
static uint32_t g_trace[TRACE_DEPTH];
static uint64_t g_trace_n;

static uint32_t g_watch_addr;
static void (*g_watch_fn)(uint32_t);

#define MAX_HOOKS 64
static struct { uint32_t addr; psp_hook_fn fn; } g_hooks[MAX_HOOKS];
static int g_nhooks;

uint8_t psp_switch[32];

#define SLOT_BITS 18
static struct { uint32_t addr; psp_hook_fn *slot; } g_slots[1u << SLOT_BITS];
static int g_nslots;
uint32_t psp_hook_addr;

static uint32_t slot_index(uint32_t addr) {
    uint32_t h = (addr >> 2) * 2654435761u;
    return h >> (32 - SLOT_BITS);
}

static psp_hook_fn *slot_of(uint32_t addr) {
    if (!g_nslots || !addr) return NULL;
    for (uint32_t i = slot_index(addr);; i = (i + 1) & ((1u << SLOT_BITS) - 1)) {
        if (!g_slots[i].addr) return NULL;
        if (g_slots[i].addr == addr) return g_slots[i].slot;
    }
}

void psp_hook_slot(uint32_t addr, psp_hook_fn *slot) {
    if (!addr || g_nslots >= (1 << SLOT_BITS) - (1 << SLOT_BITS) / 4) return;
    uint32_t i = slot_index(addr);
    while (g_slots[i].addr && g_slots[i].addr != addr) i = (i + 1) & ((1u << SLOT_BITS) - 1);
    if (!g_slots[i].addr) g_nslots++;
    g_slots[i].addr = addr;
    g_slots[i].slot = slot;
    for (int k = 0; k < g_nhooks; k++)
        if (g_hooks[k].addr == addr) *slot = g_hooks[k].fn;
}

int psp_hook_hookable(uint32_t addr) { return slot_of(addr) != NULL; }

void psp_hook_set(uint32_t addr, psp_hook_fn fn) {
    psp_hook_fn *s = slot_of(addr);
    if (s) *s = fn;
    for (int i = 0; i < g_nhooks; i++)
        if (g_hooks[i].addr == addr) { g_hooks[i].fn = fn; return; }
    if (g_nhooks < MAX_HOOKS) { g_hooks[g_nhooks].addr = addr; g_hooks[g_nhooks].fn = fn; g_nhooks++; }
}

psp_hook_fn psp_hook_find(uint32_t addr) {
    psp_hook_fn *s = slot_of(addr);
    if (s) return *s;
    for (int i = 0; i < g_nhooks; i++) if (g_hooks[i].addr == addr) return g_hooks[i].fn;
    return NULL;
}

void psp_trace_watch(uint32_t addr, void (*fn)(uint32_t)) {
    g_watch_addr = addr;
    g_watch_fn = fn;
}

static void (*g_enter_hook)(uint32_t);
void psp_trace_set_enter_hook(void (*fn)(uint32_t)) { g_enter_hook = fn; }

void psp_trace_enter(uint32_t addr) {
    if (addr == g_watch_addr && g_watch_fn) g_watch_fn(addr);
    if (g_enter_hook) g_enter_hook(addr);
    g_trace[g_trace_n % TRACE_DEPTH] = addr;
    g_trace_n++;
}

void psp_trace_reset(void) { g_trace_n = 0; }

uint32_t psp_trace_last(void) {
    return g_trace_n ? g_trace[(g_trace_n - 1) % TRACE_DEPTH] : 0;
}

void psp_trace_dump(void) {
    if (!g_trace_n) {
        fprintf(stderr, "  (no function trace -- build the generated code with "
                        "PSPRECOMP_TRACE to enable it)\n");
        return;
    }
    uint64_t n = g_trace_n < TRACE_DEPTH ? g_trace_n : TRACE_DEPTH;
    fprintf(stderr, "  last %llu functions entered, newest first:\n",
            (unsigned long long)n);
    for (uint64_t i = 1; i <= n; i++) {
        uint64_t k = (g_trace_n - i) % TRACE_DEPTH;
        fprintf(stderr, "    psp_func_%08X\n", g_trace[k]);
    }
    fprintf(stderr, "  (%llu function entries total)\n",
            (unsigned long long)g_trace_n);
}

static void default_miss(uint32_t addr) {
    fprintf(stderr,
            "psprecomp: indirect call to 0x%08X, which is not a recompiled "
            "function.\n"
            "  Either discovery missed it, or it is data being called as code.\n",
            addr);
    psp_miss_context();
    abort();
}

void psp_set_miss_handler(psp_miss_fn_t fn) { g_miss = fn; }

static uint64_t g_calls, g_budget;
static void (*g_over)(void);

void psp_dispatch_set_budget(uint64_t calls, void (*on_exceeded)(void)) {
    g_budget = calls;
    g_over = on_exceeded;
    g_calls = 0;
}

uint64_t psp_dispatch_calls(void) { return g_calls; }

void psp_dispatch(uint32_t addr) {
    if (g_budget && ++g_calls >= g_budget) {
        g_budget = 0;
        if (g_over) g_over();
    }
    psp_fn_t fn = psp_lookup(addr);
    if (fn) {

        extern int psp_log_indirect;
        static int logged;
        if (psp_log_indirect && logged < 12) {
            logged++;
            fprintf(stderr, "indirect ok: target=0x%08X from fn 0x%08X\n",
                    addr, psp_trace_last());
        }
        fn();
        return;
    }

    g_misses++;

    (g_miss ? g_miss : default_miss)(addr);
}

uint32_t psp_dispatch_count(void)  { return g_count; }
uint64_t psp_dispatch_misses(void) { return g_misses; }

void psp_dispatch_reset(void) {
    free(g_table);
    g_table = NULL;
    g_cap = g_count = 0;
    g_misses = 0;
    g_miss = NULL;
}

static uint32_t g_loop_addr;
static uint64_t g_loop_hits;

void psp_trace_loop(uint32_t addr) { g_loop_addr = addr; g_loop_hits++; }
uint32_t psp_trace_loop_addr(void) { return g_loop_addr; }
uint64_t psp_trace_loop_hits(void) { return g_loop_hits; }

int psp_log_indirect;

static uint32_t g_mark_addr;
static void (*g_mark_fn)(uint32_t);
static uint8_t *g_marked;
static uint32_t g_marked_lo, g_marked_n;

static void (*g_mark_hook)(uint32_t);
void psp_trace_set_mark_hook(void (*fn)(uint32_t)) { g_mark_hook = fn; }

void psp_trace_mark(uint32_t addr) {
    if (g_marked && addr >= g_marked_lo && addr - g_marked_lo < g_marked_n * 4)
        g_marked[(addr - g_marked_lo) >> 2] = 1;
    if (addr == g_mark_addr && g_mark_fn) g_mark_fn(addr);
    if (g_mark_hook) g_mark_hook(addr);
}

void psp_trace_watch_label(uint32_t addr, void (*fn)(uint32_t)) {
    g_mark_addr = addr;
    g_mark_fn = fn;
}

void psp_trace_marks_init(uint32_t lo, uint32_t words) {
    free(g_marked);
    g_marked = (uint8_t *)calloc(words ? words : 1, 1);
    g_marked_lo = lo;
    g_marked_n = words;
}

int psp_trace_was_marked(uint32_t addr) {
    if (!g_marked || addr < g_marked_lo || addr - g_marked_lo >= g_marked_n * 4) return -1;
    return g_marked[(addr - g_marked_lo) >> 2];
}

static uint64_t g_sp_bad;
static uint32_t g_sp_first;
static int32_t  g_sp_delta;

void psp_trace_sp(uint32_t fn, uint32_t sp_in, uint32_t sp_out) {
    if (sp_in == sp_out) return;

    if (g_sp_bad < 24)
        fprintf(stderr, "sp UNBALANCED in 0x%08X: %+d%s\n", fn,
                (int)(sp_out - sp_in),
                (int32_t)(sp_out - sp_in) < 0 ? "   <-- leak" : "");
    if (!g_sp_bad) { g_sp_first = fn; g_sp_delta = (int32_t)(sp_out - sp_in); }
    g_sp_bad++;
}

uint64_t psp_sp_violations(void) { return g_sp_bad; }
uint32_t psp_sp_first_bad(void)  { return g_sp_first; }
int32_t  psp_sp_first_delta(void){ return g_sp_delta; }

static uint64_t g_spc_bad;
void psp_trace_sp_call(uint32_t callee, uint32_t sp_before, uint32_t sp_after) {
    if (sp_before == sp_after) return;
    if (g_spc_bad < 16)
        fprintf(stderr, "sp NOT RESTORED by callee 0x%08X: %+d\n",
                callee, (int)(sp_after - sp_before));
    g_spc_bad++;
}
uint64_t psp_sp_call_violations(void) { return g_spc_bad; }
