

#include "psprecomp/hle.h"
#include "psprecomp/render.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#    define WIN32_LEAN_AND_MEAN
#    include <windows.h>
#else
#    include <pthread.h>
#endif

#define GE_NOP          0x00
#define GE_VADDR        0x01
#define GE_IADDR        0x02
#define GE_PRIM         0x04
#define GE_BEZIER       0x05
#define GE_SPLINE       0x06
#define GE_BBOX         0x07
#define GE_JUMP         0x08
#define GE_BJUMP        0x09
#define GE_CALL         0x0A
#define GE_RET          0x0B
#define GE_END          0x0C
#define GE_SIGNAL       0x0E
#define GE_FINISH       0x0F
#define GE_BASE         0x10
#define GE_VTYPE        0x12
#define GE_OFFSET_ADDR  0x13
#define GE_ORIGIN_ADDR  0x14

#define SIG_SUSPEND  0x01
#define SIG_CONTINUE 0x02
#define SIG_PAUSE    0x03
#define SIG_SYNC     0x08
#define SIG_JUMP     0x10
#define SIG_CALL     0x11
#define SIG_RET      0x12
#define SIG_RJUMP    0x13
#define SIG_RCALL    0x14
#define SIG_OJUMP    0x15
#define SIG_OCALL    0x16

#define MAX_QUEUES 16
#define GE_STACK   32
#define MAX_CB     16

void psp_gpu_reset(void);
void psp_gpu_cmd(uint32_t cmd, uint32_t arg);
void psp_gpu_prim(uint32_t type, uint32_t count, uint32_t vaddr, uint32_t iaddr);
uint32_t psp_gpu_reg(uint32_t cmd);
uint64_t psp_gpu_pixels(void);
void psp_gpu_dump_stats(FILE *out);
uint32_t psp_gpu_vertex_bytes(uint32_t count);
uint32_t psp_gpu_index_bytes(uint32_t count);
void psp_gpu_set_overlay(uint32_t base, uint32_t len, const uint8_t *p);

static const char *const PRIM_NAME[8] = {
    "points", "lines", "line-strip", "triangles",
    "triangle-strip", "triangle-fan", "sprites", "?"
};

typedef struct {
    uint32_t id;
    uint32_t start;
    uint32_t list;
    volatile uint32_t stall;
    int      cbid;
    unsigned job;      /* threaded: the job that may run it; not before */
    uint32_t stack[GE_STACK];
    int      sp;
    int      used;
    int      done;
} ge_queue;

typedef struct { uint32_t signal_func, signal_arg, finish_func, finish_arg; int used; } ge_cb;

static ge_queue g_queue[MAX_QUEUES];
static uint64_t n_walks, n_walk_fail, n_walk_cmds, n_walk_pages, n_walk_us, n_raced, n_raced_lists, n_live;

#define SNAP_MAX 0x100000u
#define SNAP_MIN 0x10000u
static uint8_t *g_snap[MAX_QUEUES];
static uint32_t g_snap_cap[MAX_QUEUES];
static uint32_t g_snap_len[MAX_QUEUES];
typedef struct { uint32_t start, want; } snap_size;
static snap_size g_sz[8];
static unsigned g_sz_next;
static const uint8_t *g_run_snap;
static uint32_t g_run_base, g_run_len, g_run_max, g_run_over;
static ge_cb    g_cb[MAX_CB];
static uint32_t g_next_id;

static uint32_t g_vaddr, g_iaddr, g_offset;

static struct {
    uint64_t commands, vertices, lists, finishes, signals;
    uint64_t prims[8];
    uint64_t by_cmd[256];
} g_ge;

void psp_ge_reset(void) {
    memset(g_queue, 0, sizeof g_queue);
    memset(g_cb, 0, sizeof g_cb);
    memset(&g_ge, 0, sizeof g_ge);
    g_vaddr = g_iaddr = g_offset = 0;
    psp_gpu_reset();
    psp_render_reset_pixels();
    g_next_id = 0x00080000u;
}

void psp_ge_init(void) { psp_ge_reset(); }

uint64_t psp_ge_command_count(void) { return g_ge.commands; }
uint64_t psp_ge_vertex_count(void)  { return g_ge.vertices; }
uint64_t psp_ge_pixels(void)        { return psp_gpu_pixels(); }

void psp_ge_dump_stats(FILE *out) {
    fprintf(out, "GE: %llu lists, %llu commands, %llu finishes, %llu signals\n",
            (unsigned long long)g_ge.lists, (unsigned long long)g_ge.commands,
            (unsigned long long)g_ge.finishes, (unsigned long long)g_ge.signals);
    fprintf(out, "    framebuffer 0x%06X stride %u format %u, vertex type 0x%06X\n",
            psp_gpu_reg(0x9C), psp_gpu_reg(0x9D) & 0x7FF, psp_gpu_reg(0xD2), psp_gpu_reg(0x12));
    fprintf(out, "    vertices submitted: %llu\n", (unsigned long long)g_ge.vertices);
    for (int i = 0; i < 8; i++)
        if (g_ge.prims[i])
            fprintf(out, "    %-15s %llu\n", PRIM_NAME[i], (unsigned long long)g_ge.prims[i]);
    fprintf(out, "    pixels written: %llu\n", (unsigned long long)psp_gpu_pixels());
    psp_gpu_dump_stats(out);
    fprintf(out, "    commands by opcode:");
    for (int c = 0, k = 0; c < 256; c++)
        if (g_ge.by_cmd[c])
            fprintf(out, "%s %02X:%llu", (k++ % 10) ? "" : "\n     ", c, (unsigned long long)g_ge.by_cmd[c]);
    fprintf(out, "\n");
}

static uint32_t rel(uint32_t arg) {
    return (((psp_gpu_reg(GE_BASE) & 0x0F0000u) << 8) | (arg & 0xFFFFFFu)) + g_offset;
}

#ifdef _WIN32
typedef SRWLOCK            ge_lock;
typedef CONDITION_VARIABLE ge_cond;
#    define LOCK()        AcquireSRWLockExclusive(&g_lk)
#    define UNLOCK()      ReleaseSRWLockExclusive(&g_lk)
#    define WAIT(c)       SleepConditionVariableSRW(&(c), &g_lk, INFINITE, 0)
#    define WAKE(c)       WakeAllConditionVariable(&(c))
static ge_lock g_lk = SRWLOCK_INIT;
static ge_cond g_work_cv = CONDITION_VARIABLE_INIT, g_idle_cv = CONDITION_VARIABLE_INIT;
static DWORD   g_worker_id;
static int on_worker(void) { return GetCurrentThreadId() == g_worker_id; }
#else
#    define LOCK()        pthread_mutex_lock(&g_lk)
#    define UNLOCK()      pthread_mutex_unlock(&g_lk)
#    define WAIT(c)       pthread_cond_wait(&(c), &g_lk)
#    define WAKE(c)       pthread_cond_broadcast(&(c))
static pthread_mutex_t g_lk = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_work_cv = PTHREAD_COND_INITIALIZER, g_idle_cv = PTHREAD_COND_INITIALIZER;
static pthread_t       g_worker;
static int on_worker(void) { return pthread_equal(pthread_self(), g_worker); }
#endif

#define JOBS 64
typedef struct { void (*fn)(void *); void *arg; } ge_job;
static ge_job   g_job[JOBS];
static unsigned g_job_head, g_job_tail;
static int      g_threaded, g_worker_busy;
static void   (*g_worker_init)(void);
static uint64_t g_waits, g_wait_us, g_job_us;
static unsigned g_jobs_done, g_pipe_mark;

#define PEND 64
typedef struct { uint32_t func, value, arg; } ge_pend;
static ge_pend  g_pend[PEND];
static unsigned g_pend_head, g_pend_tail;
static volatile int g_pend_any;

int psp_ge_threaded(void) { return g_threaded; }
int psp_ge_on_thread(void) { return g_threaded && on_worker(); }

static void callback(const ge_queue *q, int finish, uint32_t value) {
    if (q->cbid < 0 || q->cbid >= MAX_CB || !g_cb[q->cbid].used) return;
    const ge_cb *c = &g_cb[q->cbid];
    const uint32_t func = finish ? c->finish_func : c->signal_func, arg = finish ? c->finish_arg : c->signal_arg;
    if (g_threaded && on_worker()) {
        LOCK();
        if (g_pend_tail - g_pend_head < PEND) {
            g_pend[g_pend_tail++ % PEND] = (ge_pend){ func, value, arg };
            g_pend_any = 1;
        }
        UNLOCK();
        return;
    }
    psp_sched_call_interrupt(func, value, arg);
}

void psp_ge_poll(void) {
    if (!g_pend_any) return;
    for (;;) {
        LOCK();
        const int have = g_pend_head != g_pend_tail;
        ge_pend p = { 0, 0, 0 };
        if (have) p = g_pend[g_pend_head++ % PEND];
        if (g_pend_head == g_pend_tail) g_pend_any = 0;
        UNLOCK();
        if (!have) break;
        psp_sched_call_interrupt(p.func, p.value, p.arg);
    }
}

static void push_job(void (*fn)(void *), void *arg) {
    while (g_job_tail - g_job_head >= JOBS) WAIT(g_idle_cv);
    if (!fn && g_job_tail != g_job_head && !g_job[(g_job_tail - 1) % JOBS].fn) return;
    g_job[g_job_tail++ % JOBS] = (ge_job){ fn, arg };
    WAKE(g_work_cv);
}

void psp_ge_wait_idle(void) {
    if (!g_threaded || on_worker()) return;
    LOCK();
    if (g_job_head != g_job_tail || g_worker_busy) {
        const uint64_t t0 = psp_sched_now_us();
        while (g_job_head != g_job_tail || g_worker_busy) WAIT(g_idle_cv);
        g_waits++;
        g_wait_us += psp_sched_now_us() - t0;
    }
    UNLOCK();
}

typedef struct { void (*fn)(void *); void *arg; volatile int done; } ge_sync;
static void run_sync(void *p) {
    ge_sync *s = (ge_sync *)p;
    s->fn(s->arg);
    LOCK();
    s->done = 1;
    WAKE(g_idle_cv);
    UNLOCK();
}
void psp_ge_call(void (*fn)(void *), void *arg, int wait) {
    if (!g_threaded || on_worker()) { fn(arg); return; }
    LOCK();
    if (!wait) { push_job(fn, arg); UNLOCK(); return; }
    ge_sync s = { fn, arg, 0 };
    push_job(run_sync, &s);
    while (!s.done) WAIT(g_idle_cv);
    UNLOCK();
}

void psp_ge_thread_stats(uint64_t *waits, uint64_t *wait_us, uint64_t *job_us) {
    *waits = g_waits; *wait_us = g_wait_us; *job_us = g_job_us;
}

void psp_ge_thread_report(FILE *out) {
    if (!g_threaded) return;
    fprintf(out, "  GE thread           the game waited for it %llu times, %.1f ms in all\n",
            (unsigned long long)g_waits, (double)g_wait_us / 1000.0);
    if (n_walks)
        fprintf(out, "  GE lists copied     %llu, %.0f commands and %.0f outside pages each, %.3f ms each; %llu not followed; "
                     "%llu lists had %llu commands overwritten early; %llu read live\n",
                (unsigned long long)n_walks, (double)n_walk_cmds / (double)n_walks, (double)n_walk_pages / (double)n_walks,
                (double)n_walk_us / 1000.0 / (double)n_walks, (unsigned long long)n_walk_fail,
                (unsigned long long)n_raced_lists, (unsigned long long)n_raced, (unsigned long long)n_live);
}

static uint64_t g_list_us, g_prim_us;
uint64_t psp_ge_host_us(void)   { return g_list_us; }
uint64_t psp_gpu_host_us(void)  { return g_prim_us; }

static uint32_t snap_want(uint32_t start) {
    for (unsigned i = 0; i < 8; i++) if (g_sz[i].start == start && g_sz[i].want) return g_sz[i].want;
    return SNAP_MAX;
}

static void snap_learn(uint32_t start, uint32_t used) {
    uint32_t want = (used * 2u + 0xFFFFu) & ~0xFFFFu;
    if (want < SNAP_MIN) want = SNAP_MIN;
    if (want > SNAP_MAX) want = SNAP_MAX;
    LOCK();
    snap_size *e = NULL;
    for (unsigned i = 0; i < 8 && !e; i++) if (g_sz[i].start == start) e = &g_sz[i];
    if (!e) { e = &g_sz[g_sz_next++ % 8]; e->start = start; e->want = 0; }
    if (want > e->want) e->want = want;
    UNLOCK();
}

static uint32_t snap_take(int slot, uint32_t start, uint32_t len) {
    const uint8_t *src = NULL;
    while (len >= 0x1000u && !(src = (const uint8_t *)psp_mem_ptr(start, len))) len /= 2;
    if (!src) return 0;
    if (g_snap_cap[slot] < len) {
        uint8_t *p = (uint8_t *)realloc(g_snap[slot], len);
        if (!p) return 0;
        g_snap[slot] = p;
        g_snap_cap[slot] = len;
    }
    memcpy(g_snap[slot], src, len);
    return len;
}

/* The block copied by snap_take starts at the list; the sub-lists it calls can lie anywhere (this game
   keeps the poses of enemies, clothes and weapons in some), and the game writes the next frame's into
   them while the GE thread still draws this one. So the list is followed when it is queued and every
   1 KB page of commands outside the block is copied too. A list that cannot be followed is not copied
   at all: DrawSync then waits until it is drawn. */
#define PG_BITS   10
#define PG_BYTES  (1u << PG_BITS)
#define PG_HASH   16384u                /* a power of two, more than twice PG_MAX */
#define PG_MAX    6000u
#define WALK_MAX  2000000u
typedef struct {
    uint32_t key[PG_HASH];              /* page number + 1 */
    uint16_t at[PG_HASH];
    uint16_t used[PG_MAX];
    uint32_t n;
    uint8_t *data;
} snap_pages;
static snap_pages *g_pages[MAX_QUEUES];
static const snap_pages *g_run_pages;
static uint32_t g_run_pg_no, g_run_raced;
static const uint8_t *g_run_pg;
static uint32_t g_walk_base, g_walk_offset;   /* BASE and OFFSET outlive a list */

static const uint8_t *pages_find(const snap_pages *g, uint32_t no) {
    for (uint32_t h = (no * 2654435761u) >> 18; ; h = (h + 1) & (PG_HASH - 1)) {
        if (!g->key[h]) return NULL;
        if (g->key[h] == no + 1) return g->data + ((size_t)g->at[h] << PG_BITS);
    }
}

static const uint8_t *pages_add(snap_pages *g, uint32_t no) {
    uint32_t h = (no * 2654435761u) >> 18;
    for (; g->key[h]; h = (h + 1) & (PG_HASH - 1))
        if (g->key[h] == no + 1) return g->data + ((size_t)g->at[h] << PG_BITS);
    const void *src = g->n < PG_MAX ? psp_mem_ptr(no << PG_BITS, PG_BYTES) : NULL;
    if (!src) return NULL;
    g->key[h] = no + 1;
    g->at[h] = (uint16_t)g->n;
    g->used[g->n] = (uint16_t)h;
    uint8_t *d = g->data + ((size_t)g->n++ << PG_BITS);
    memcpy(d, src, PG_BYTES);
    return d;
}

static int snap_walk(int slot, uint32_t start, uint32_t len) {
    snap_pages *g = g_pages[slot];
    if (!g) {
        g = (snap_pages *)calloc(1, sizeof *g);
        if (!g) return 0;
        g->data = (uint8_t *)malloc((size_t)PG_MAX << PG_BITS);
        if (!g->data) { free(g); return 0; }
        g_pages[slot] = g;
    }
    for (uint32_t i = 0; i < g->n; i++) g->key[g->used[i]] = 0;
    g->n = 0;

    const uint64_t t0 = psp_sched_now_us();
    const uint32_t lo = start & PSP_ADDR_MASK;
    uint32_t at = start, base = g_walk_base, off = g_walk_offset, stack[GE_STACK], pno = ~0u, sig = 0, n = 0;
    const uint8_t *pg = NULL;
    int sp = 0, have_sig = 0, ok = 0;
#define WREL(a) (((((base & 0x0F0000u) << 8) | (a)) + off) & ~3u)
    while (n++ < WALK_MAX) {
        const uint32_t a = at & PSP_ADDR_MASK & ~3u, o = a - lo;
        uint32_t w;
        if (o <= len - 4u) memcpy(&w, g_snap[slot] + o, 4);
        else {
            if (a >> PG_BITS != pno) { pno = a >> PG_BITS; pg = pages_add(g, pno); if (!pg) break; }
            memcpy(&w, pg + (a & (PG_BYTES - 1)), 4);
        }
        const uint32_t cmd = w >> 24, arg = w & 0x00FFFFFFu, here = at;
        at += 4;
        switch (cmd) {
        case GE_JUMP: at = WREL(arg); break;
        case GE_CALL: if (sp < GE_STACK) stack[sp++] = at; at = WREL(arg); break;
        case GE_RET:  if (sp > 0) at = stack[--sp]; break;
        case GE_BASE: base = arg; break;
        case GE_OFFSET_ADDR: off = arg << 8; break;
        case GE_ORIGIN_ADDR: off = here; break;
        case GE_SIGNAL: sig = arg; have_sig = 1; continue;
        case GE_END: {
            if (!have_sig) { ok = 1; goto out; }
            const uint32_t beh = (sig >> 16) & 0xFF, to = (((sig & 0xFFFF) << 16) | (arg & 0xFFFF)) & 0x0FFFFFFCu;
            if (beh == SIG_JUMP || beh == SIG_CALL)        { if (beh == SIG_CALL && sp < GE_STACK) stack[sp++] = at; at = to; }
            else if (beh == SIG_RJUMP || beh == SIG_RCALL) { if (beh == SIG_RCALL && sp < GE_STACK) stack[sp++] = at; at = here + to; }
            else if (beh == SIG_OJUMP || beh == SIG_OCALL) { if (beh == SIG_OCALL && sp < GE_STACK) stack[sp++] = at; at = start + to; }
            else if (beh == SIG_RET) { if (sp > 0) at = stack[--sp]; }
            break;
        }
        default: break;
        }
        have_sig = 0;
    }
#undef WREL
out:
    g_walk_base = base; g_walk_offset = off;
    n_walks++; n_walk_cmds += n; n_walk_pages += g->n; n_walk_us += psp_sched_now_us() - t0;
    if (!ok) n_walk_fail++;
    return ok;
}

static uint32_t list_word(uint32_t at) {
    if (g_run_len) {
        const uint32_t o = (at & PSP_ADDR_MASK) - g_run_base;
        if (o <= g_run_len - 4u) {
            if (o > g_run_max) g_run_max = o;
            uint32_t w;
            memcpy(&w, g_run_snap + o, 4);
            return w;
        }
        if (o < SNAP_MAX && o > g_run_over) g_run_over = o;
        const uint32_t a = at & PSP_ADDR_MASK & ~3u, no = a >> PG_BITS;
        if (no != g_run_pg_no) { g_run_pg_no = no; g_run_pg = pages_find(g_run_pages, no); }
        if (g_run_pg) {
            uint32_t w;
            memcpy(&w, g_run_pg + (a & (PG_BYTES - 1)), 4);
            if (w != psp_read32(at)) g_run_raced++;
            return w;
        }
        n_live++;
    }
    return psp_read32(at);
}

static void run_list_inner(ge_queue *q);
static void run_list(ge_queue *q) {
    uint64_t t0 = psp_sched_now_us();
    const int slot = (int)(q - g_queue);
    const uint32_t sl = g_threaded ? g_snap_len[slot] : 0;
    if (sl) {
        g_run_snap = g_snap[slot];
        g_run_base = q->start & PSP_ADDR_MASK;
        g_run_max = g_run_over = 0;
        g_run_len = sl;
        g_run_pages = g_pages[slot];
        g_run_pg_no = ~0u;
        g_run_raced = 0;
        psp_gpu_set_overlay(g_run_base, sl, g_run_snap);
    }
    run_list_inner(q);
    if (sl) {
        psp_gpu_set_overlay(0, 0, NULL);
        g_run_len = 0;
        if (g_run_raced) { n_raced += g_run_raced; n_raced_lists++; }
        snap_learn(q->start, (g_run_over > g_run_max ? g_run_over : g_run_max) + 4u);
    }
    g_list_us += psp_sched_now_us() - t0;
}

static void run_list_inner(ge_queue *q) {
    uint64_t budget = 1u << 24;
    uint32_t pending_signal = 0;
    int have_signal = 0;

    g_ge.lists++;

    while (budget--) {
        if (q->stall && q->list == q->stall) return;

        const uint32_t at = q->list;
        uint32_t word = list_word(at);
        uint32_t cmd  = word >> 24;
        uint32_t arg  = word & 0x00FFFFFF;
        q->list += 4;
        g_ge.commands++;
        g_ge.by_cmd[cmd]++;

        switch (cmd) {
        case GE_NOP:
            break;
        case GE_VADDR: g_vaddr = rel(arg); break;
        case GE_IADDR: g_iaddr = rel(arg); break;

        case GE_PRIM: {
            uint32_t type  = (arg >> 16) & 7;
            uint32_t count = arg & 0xFFFF;
            g_ge.prims[type]++;
            g_ge.vertices += count;
            {   /* timed one draw in 64, for the share shown in the report: two clock reads for every draw
                   were some 10,000 a frame, 3% of this thread */
                static unsigned nth;
                if (++nth & 63u) psp_gpu_prim(type, count, g_vaddr, g_iaddr);
                else {
                    const uint64_t t1 = psp_sched_now_us();
                    psp_gpu_prim(type, count, g_vaddr, g_iaddr);
                    g_prim_us += (psp_sched_now_us() - t1) * 64u;
                }
            }

            if ((psp_gpu_reg(GE_VTYPE) >> 11) & 3) g_iaddr += psp_gpu_index_bytes(count);
            else                                    g_vaddr += psp_gpu_vertex_bytes(count);
            break;
        }

        case GE_JUMP:
            q->list = rel(arg) & ~3u;
            break;
        case GE_BJUMP:

            break;
        case GE_CALL:
            if (q->sp < GE_STACK) q->stack[q->sp++] = q->list;
            q->list = rel(arg) & ~3u;
            break;
        case GE_RET:
            if (q->sp > 0) q->list = q->stack[--q->sp];
            break;

        case GE_SIGNAL:
            pending_signal = arg;
            have_signal = 1;
            g_ge.signals++;
            continue;

        case GE_FINISH:
            g_ge.finishes++;
            callback(q, 1, arg & 0xFFFF);
            break;

        case GE_END:
            if (have_signal) {
                const uint32_t beh = (pending_signal >> 16) & 0xFF;
                const uint32_t target = (((pending_signal & 0xFFFF) << 16) | (arg & 0xFFFF)) & 0x0FFFFFFCu;
                have_signal = 0;
                switch (beh) {
                case SIG_SUSPEND: case SIG_CONTINUE: case SIG_PAUSE:
                    callback(q, 0, pending_signal & 0xFFFF);
                    break;
                case SIG_SYNC:
                    break;
                case SIG_JUMP:  q->list = target; break;
                case SIG_RJUMP: q->list = at + target; break;
                case SIG_OJUMP: q->list = q->start + target; break;
                case SIG_CALL: case SIG_RCALL: case SIG_OCALL:
                    if (q->sp < GE_STACK) q->stack[q->sp++] = q->list;
                    q->list = beh == SIG_CALL ? target : beh == SIG_RCALL ? at + target : q->start + target;
                    break;
                case SIG_RET:
                    if (q->sp > 0) q->list = q->stack[--q->sp];
                    break;
                default:
                    fprintf(stderr, "psprecomp: GE signal behaviour 0x%02X not handled\n", beh);
                    break;
                }
                continue;
            }
            q->done = 1;
            return;

        case GE_BASE:
            psp_gpu_cmd(cmd, arg);
            break;
        case GE_OFFSET_ADDR: g_offset = arg << 8; break;
        case GE_ORIGIN_ADDR: g_offset = at; break;

        default:
            {

                static long want = -2;
                if (want == -2) { const char *e = getenv("PSP2I_GE_MATRIX_FLIP"); want = e ? atol(e) : -1; }
                if (want >= 0 && psp_display_flips() == (uint64_t)want && cmd >= 0x3A && cmd <= 0x3F)
                    fprintf(stderr, "ge-matrix: cmd 0x%02X arg 0x%06X at list 0x%08X\n", cmd, arg, at);
            }
            psp_gpu_cmd(cmd, arg);
            break;
        }
        have_signal = 0;
    }
    fprintf(stderr, "psprecomp: GE list at 0x%08X exceeded its step budget\n", q->start);
    q->done = 1;
}

static ge_queue *find_queue(uint32_t id) {
    for (int i = 0; i < MAX_QUEUES; i++)
        if (g_queue[i].used && g_queue[i].id == id) return &g_queue[i];
    return NULL;
}

/* up to: no list handed over after this job. Taking a later one early would draw over a picture whose present still waits
   in between: the newer picture came up first, then the older one, then the newer again. */
static void run_queues(unsigned upto) {
    for (;;) {
        LOCK();
        ge_queue *q = NULL;
        for (int i = 0; i < MAX_QUEUES; i++) {
            ge_queue *c = &g_queue[i];
            if (!c->used || c->done || (c->stall && c->list == c->stall)) continue;
            if ((int)(c->job - upto) > 0) continue;
            if (!q || c->id < q->id) q = c;
        }
        UNLOCK();
        if (!q) return;
        run_list(q);
    }
}

static volatile int g_worker_ready;
static void worker_loop(void) {
    if (g_worker_init) g_worker_init();
    LOCK();
    g_worker_ready = 1;
    WAKE(g_idle_cv);
    for (;;) {
        while (g_job_head == g_job_tail) { g_worker_busy = 0; WAKE(g_idle_cv); WAIT(g_work_cv); }
        const unsigned at = g_job_head;
        const ge_job j = g_job[g_job_head++ % JOBS];
        g_worker_busy = 1;
        WAKE(g_idle_cv);
        UNLOCK();
        const uint64_t t0 = psp_sched_now_us();
        if (j.fn) j.fn(j.arg); else run_queues(at);
        if (j.fn) g_job_us += psp_sched_now_us() - t0;
        LOCK();
        g_jobs_done++;
        WAKE(g_idle_cv);
    }
}
#ifdef _WIN32
static DWORD WINAPI worker_main(LPVOID p) { (void)p; worker_loop(); return 0; }
#else
static void *worker_main(void *p) { (void)p; worker_loop(); return NULL; }
#endif

int psp_ge_thread_start(void (*init)(void)) {
    if (g_threaded) return 0;
    g_worker_init = init;
#ifdef _WIN32
    HANDLE h = CreateThread(NULL, 0, worker_main, NULL, 0, &g_worker_id);
    if (!h) return -1;
    SetThreadPriority(h, THREAD_PRIORITY_ABOVE_NORMAL);
    CloseHandle(h);
#else
    if (pthread_create(&g_worker, NULL, worker_main, NULL) != 0) return -1;
#endif
    g_threaded = 1;
    LOCK();
    while (!g_worker_ready) WAIT(g_idle_cv);
    UNLOCK();
    fprintf(stderr, "psprecomp: display lists run on the GE thread\n");
    return 0;
}

static void enqueue(int head) {
    const uint32_t start = psp_arg(0) & 0x0FFFFFFCu, stall = psp_arg(1) & 0x0FFFFFFCu;
    const int32_t cbid = (int32_t)psp_arg(2);
    if (g_threaded) LOCK();
    ge_queue *q = NULL;
    for (int i = 0; i < MAX_QUEUES && !q; i++) if (!g_queue[i].used) q = &g_queue[i];
    for (int i = 0; i < MAX_QUEUES && !q; i++) if (g_queue[i].done) q = &g_queue[i];
    if (!q) { if (g_threaded) UNLOCK(); psp_ret(SCE_KERNEL_ERROR_NO_MEMORY); return; }
    const int slot = (int)(q - g_queue);
    uint32_t snap = 0;
    if (g_threaded) {
        q->used = 0;
        g_snap_len[slot] = 0;
        const uint32_t want = stall ? 0 : snap_want(start);
        /* with nothing in flight the registers say where the last list left off */
        if (g_job_head == g_job_tail && !g_worker_busy) { g_walk_base = psp_gpu_reg(GE_BASE); g_walk_offset = g_offset; }
        UNLOCK();
        if (want) snap = snap_take(slot, start, want);
        if (snap && !snap_walk(slot, start, snap)) snap = 0;
        LOCK();
    }

    memset(q, 0, sizeof *q);
    q->id    = g_next_id++;
    q->start = q->list = start;
    q->stall = stall;
    q->cbid  = cbid;
    q->job   = g_job_tail + JOBS;
    q->used  = 1;
    g_snap_len[slot] = snap;
    (void)head;
    const uint32_t id = q->id;
    if (g_threaded) { push_job(NULL, NULL); q->job = g_job_tail - 1; UNLOCK(); }
    else run_list(q);
    psp_ge_poll();
    psp_ret(id);
}

static void hle_ListEnQueue(void)     { enqueue(0); }
static void hle_ListEnQueueHead(void) { enqueue(1); }

static void hle_ListDeQueue(void) {
    ge_queue *q = find_queue(psp_arg(0));
    if (!q) { psp_ret(0x80000100); return; }
    q->used = 0;
    psp_ret(0);
}

static void hle_ListUpdateStallAddr(void) {
    ge_queue *q = find_queue(psp_arg(0));
    if (!q) { psp_ret(0x80000100); return; }
    q->stall = psp_arg(1) & 0x0FFFFFFCu;
    if (g_threaded) { LOCK(); g_snap_len[q - g_queue] = 0; push_job(NULL, NULL); UNLOCK(); }
    else if (!q->done) run_list(q);
    psp_ge_poll();
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void cpu_sync_job(void *p) { (void)p; psp_gpu_cpu_sync(); }
static void sync_all(void) {
    psp_ge_wait_idle();
    psp_ge_poll();
    psp_ge_call(cpu_sync_job, NULL, 1);
}

static void hle_ListSync(void) {
    ge_queue *q = find_queue(psp_arg(0));
    if (psp_arg(1) == 1) { psp_ge_poll(); psp_ret(q && !q->done ? 3 : 0); return; }
    sync_all();
    psp_ret(SCE_KERNEL_ERROR_OK);
}
static void hle_DrawSync(void) {
    if (psp_arg(0) == 1) {
        psp_ge_poll();
        if (g_threaded) {
            LOCK();
            const int busy = g_job_head != g_job_tail || g_worker_busy;
            UNLOCK();
            if (busy) { psp_ret(2); return; }
        }
        for (int i = 0; i < MAX_QUEUES; i++)
            if (g_queue[i].used && !g_queue[i].done) { psp_ret(2); return; }
        psp_ret(0);
        return;
    }
    if (g_threaded) {
        LOCK();
        int copied = 1;
        for (int i = 0; i < MAX_QUEUES; i++)
            if (g_queue[i].used && !g_queue[i].done && !g_snap_len[i]) copied = 0;
        if (!copied) { UNLOCK(); sync_all(); psp_ret(SCE_KERNEL_ERROR_OK); return; }
        const unsigned mark = g_pipe_mark;
        if ((int)(g_jobs_done - mark) < 0) {
            const uint64_t t0 = psp_sched_now_us();
            while ((int)(g_jobs_done - mark) < 0) WAIT(g_idle_cv);
            g_waits++;
            g_wait_us += psp_sched_now_us() - t0;
        }
        g_pipe_mark = g_job_tail;
        UNLOCK();
        psp_ge_poll();
        psp_ge_call(cpu_sync_job, NULL, 0);
        psp_ret(SCE_KERNEL_ERROR_OK);
        return;
    }
    sync_all();
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_Break(void)    { psp_ret(SCE_KERNEL_ERROR_OK); }
static void hle_Continue(void) { psp_ret(SCE_KERNEL_ERROR_OK); }

static void hle_SetCallback(void) {
    uint32_t d = psp_arg(0);
    for (int i = 0; i < MAX_CB; i++) {
        if (g_cb[i].used) continue;
        g_cb[i].signal_func = psp_read32(d);
        g_cb[i].signal_arg  = psp_read32(d + 4);
        g_cb[i].finish_func = psp_read32(d + 8);
        g_cb[i].finish_arg  = psp_read32(d + 12);
        g_cb[i].used = 1;
        psp_ret((uint32_t)i);
        return;
    }
    psp_ret(0x80000022);
}

static void hle_UnsetCallback(void) {
    uint32_t i = psp_arg(0);
    if (i >= MAX_CB || !g_cb[i].used) { psp_ret(0x80000100); return; }
    g_cb[i].used = 0;
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_EdramGetAddr(void) { psp_ret(PSP_VRAM_BASE); }
static void hle_EdramGetSize(void) { psp_ret(PSP_VRAM_SIZE); }

void psp_ge_register(void) {
    psp_hle_register(0xAB49E76A, "sceGe_user", "sceGeListEnQueue",         hle_ListEnQueue);
    psp_hle_register(0x1C0D95A6, "sceGe_user", "sceGeListEnQueueHead",     hle_ListEnQueueHead);
    psp_hle_register(0x5FB86AB0, "sceGe_user", "sceGeListDeQueue",         hle_ListDeQueue);
    psp_hle_register(0xE0D68148, "sceGe_user", "sceGeListUpdateStallAddr", hle_ListUpdateStallAddr);
    psp_hle_register(0x03444EB4, "sceGe_user", "sceGeListSync",            hle_ListSync);
    psp_hle_register(0xB287BD61, "sceGe_user", "sceGeDrawSync",            hle_DrawSync);
    psp_hle_register(0xB448EC0D, "sceGe_user", "sceGeBreak",               hle_Break);
    psp_hle_register(0x4C06E472, "sceGe_user", "sceGeContinue",            hle_Continue);
    psp_hle_register(0xA4FC06A4, "sceGe_user", "sceGeSetCallback",         hle_SetCallback);
    psp_hle_register(0x05DB22CE, "sceGe_user", "sceGeUnsetCallback",       hle_UnsetCallback);
    psp_hle_register(0xE47E40E4, "sceGe_user", "sceGeEdramGetAddr",        hle_EdramGetAddr);
    psp_hle_register(0x1F6752AD, "sceGe_user", "sceGeEdramGetSize",        hle_EdramGetSize);
}
