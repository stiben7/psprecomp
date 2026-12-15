
#ifndef PSPRECOMP_DISPATCH_H
#define PSPRECOMP_DISPATCH_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*psp_fn_t)(void);

void psp_register(uint32_t addr, psp_fn_t fn);
void psp_register_label(uint32_t addr, psp_fn_t fn);
void psp_dispatch_set_budget(uint64_t calls, void (*on_exceeded)(void));
uint64_t psp_dispatch_calls(void);

psp_fn_t psp_lookup(uint32_t addr);

void psp_dispatch(uint32_t addr);

void psp_park_thread(void);

void psp_trace_enter(uint32_t addr);
void psp_trace_dump(void);
void psp_trace_reset(void);
uint32_t psp_trace_last(void);
void psp_trace_watch(uint32_t addr, void (*fn)(uint32_t));

typedef void (*psp_hook_fn)(void (*original)(void));
void        psp_hook_set(uint32_t addr, psp_hook_fn fn);

void        psp_hook_slot(uint32_t addr, psp_hook_fn *slot);
int         psp_hook_hookable(uint32_t addr);
extern uint32_t psp_hook_addr;

extern uint8_t psp_switch[32];
psp_hook_fn psp_hook_find(uint32_t addr);
void psp_trace_loop(uint32_t addr);
void psp_trace_mark(uint32_t addr);
void psp_trace_sp(uint32_t fn, uint32_t sp_in, uint32_t sp_out);
void psp_trace_sp_call(uint32_t callee, uint32_t sp_before, uint32_t sp_after);
uint64_t psp_sp_call_violations(void);
uint64_t psp_sp_violations(void);
uint32_t psp_sp_first_bad(void);
int32_t  psp_sp_first_delta(void);
void psp_trace_watch_label(uint32_t addr, void (*fn)(uint32_t));

void psp_trace_set_mark_hook(void (*fn)(uint32_t));
void psp_trace_set_enter_hook(void (*fn)(uint32_t));
void psp_trace_marks_init(uint32_t lo, uint32_t words);
int psp_trace_was_marked(uint32_t addr);
uint32_t psp_trace_loop_addr(void);
uint64_t psp_trace_loop_hits(void);

typedef void (*psp_miss_ctx_fn_t)(void);
void psp_set_miss_context(psp_miss_ctx_fn_t fn);
void psp_miss_context(void);

typedef void (*psp_miss_fn_t)(uint32_t addr);
void psp_set_miss_handler(psp_miss_fn_t fn);

uint32_t psp_dispatch_count(void);
uint64_t psp_dispatch_misses(void);

void psp_dispatch_reset(void);

#ifdef __cplusplus
}
#endif

#endif
