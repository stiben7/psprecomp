/* The game goes on with the next frame while the GE thread still draws the last one: a list and
   every sub-list it calls must be drawn as they were when the list was queued. */
#include "../src/hle/ge.c"
#include <unistd.h>

psp_cpu_state psp_cpu;
static uint8_t g_ram[64u << 20];
static uint32_t g_r[256], g_seen[64], g_nseen, g_vsum;
static volatile int g_gate;
void *psp_mem_ptr(uint32_t a, uint32_t n) { a &= PSP_ADDR_MASK; a -= 0x08000000u; return a < sizeof g_ram && n <= sizeof g_ram - a ? g_ram + a : NULL; }
uint32_t psp_gpu_reg(uint32_t c) { return g_r[c]; }
void psp_gpu_reset(void) { memset(g_r, 0, sizeof g_r); }
void psp_gpu_cmd(uint32_t c, uint32_t a) { while (g_gate) usleep(200); g_r[c] = a; if (c == 0x2B && g_nseen < 64) g_seen[g_nseen++] = a; }
void psp_gpu_prim(uint32_t t, uint32_t n, uint32_t v, uint32_t i) { (void)t; (void)n; (void)v; (void)i; g_vsum++; }
uint64_t psp_gpu_pixels(void) { return 0; }
void psp_gpu_dump_stats(FILE *o) { (void)o; }
uint32_t psp_gpu_vertex_bytes(uint32_t n) { return n * 16; }
uint32_t psp_gpu_vertex_stride(uint32_t vt) { (void)vt; return 16; }
uint32_t psp_gpu_index_bytes(uint32_t n) { return n * 2; }
void psp_gpu_set_overlay(uint32_t b, uint32_t l, const uint8_t *p) { (void)b; (void)l; (void)p; }
void psp_gpu_cpu_sync(void) {}
void psp_render_reset_pixels(void) {}
uint64_t psp_sched_now_us(void) { return 0; }
uint64_t psp_display_flips(void) { return 0; }
uint32_t psp_sched_call_interrupt(uint32_t a, uint32_t b, uint32_t c) { (void)a; (void)b; (void)c; return 0; }
void psp_hle_register(uint32_t n, const char *l, const char *f, psp_hle_fn h) { (void)n; (void)l; (void)f; (void)h; }
uint32_t psp_read32(uint32_t a) { uint32_t v = 0; void *p = psp_mem_ptr(a, 4); if (p) memcpy(&v, p, 4); return v; }

static void w(uint32_t a, uint32_t v) { memcpy(psp_mem_ptr(a, 4), &v, 4); }
#define C(c, a) (((uint32_t)(c) << 24) | ((a) & 0xFFFFFFu))
static int g_bad;
#define CHECK(x) do { if (!(x)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #x); g_bad++; } } while (0)

static void sub(uint32_t at, uint32_t v) { w(at, C(0x2B, v)); w(at + 4, C(GE_RET, 0)); }
static uint32_t call(uint32_t p, uint32_t to) { w(p, C(GE_BASE, (to >> 8) & 0x0F0000)); w(p + 4, C(GE_CALL, to)); return p + 8; }
static void queue(uint32_t l) { psp_cpu.r[4] = l; psp_cpu.r[5] = 0; psp_cpu.r[6] = (uint32_t)-1; enqueue(0); }
static void drawsync(void) { psp_cpu.r[4] = 0; hle_DrawSync(); }

int main(void) {
    const uint32_t L = 0x08100000u, FAR = 0x09000000u, BEFORE = 0x08080000u, NEST = 0x0A000000u;
    psp_ge_reset();
    CHECK(psp_ge_thread_start(NULL) == 0);
    for (int f = 0; f < 6; f++) {
        psp_ge_wait_idle();
        g_nseen = 0;
        uint32_t p = L;
        w(p, C(0x2B, 1)); p += 4;
        sub(FAR, 2); sub(BEFORE, 3); sub(NEST, 4);
        w(FAR + 0x100, C(GE_BASE, (NEST >> 8) & 0x0F0000)); w(FAR + 0x104, C(GE_CALL, NEST)); w(FAR + 0x108, C(GE_RET, 0));
        p = call(p, FAR); p = call(p, BEFORE); p = call(p, FAR + 0x100); p = call(p, FAR);
        if (f & 1) {   /* relative to the list by ORIGIN, as sceGu does */
            w(p, C(GE_ORIGIN_ADDR, 0)); w(p + 4, C(GE_BASE, 0)); w(p + 8, C(GE_CALL, FAR - p)); p += 12;
            w(p, C(GE_OFFSET_ADDR, 0)); p += 4;
        }
        w(p, C(GE_FINISH, 0)); w(p + 4, C(GE_END, 0));
        g_gate = 1;                       /* the GE thread is behind */
        queue(L); drawsync();
        w(L, C(0x2B, 91)); sub(FAR, 92); sub(BEFORE, 93); sub(NEST, 94);   /* the next frame's poses */
        g_gate = 0;
        psp_ge_wait_idle();
        const uint32_t want[6] = { 1, 2, 3, 4, 2, 2 };
        CHECK(g_nseen == 5u + (f & 1));
        for (uint32_t i = 0; i < g_nseen && i < 6; i++)
            if (g_seen[i] != want[i]) { printf("FAIL frame %d: value %u is %u, queued as %u\n", f, i, g_seen[i], want[i]); g_bad++; }
    }
    /* a list that never ends is drawn before DrawSync returns, not copied */
    {
        psp_ge_wait_idle();
        g_nseen = 0;
        uint32_t p = L;
        for (int i = 0; i < 400000; i++, p += 4) w(p, C(GE_NOP, 0));
        w(p, C(0x2B, 7)); w(p + 4, C(GE_FINISH, 0)); w(p + 8, C(GE_END, 0));
        queue(L); drawsync(); w(p, C(0x2B, 99));
        psp_ge_wait_idle();
        CHECK(g_nseen == 1 && g_seen[0] == 7);
    }
    printf(g_bad ? "test_ge_overlap: %d failed\n" : "test_ge_overlap: all passed\n", g_bad);
    return g_bad != 0;
}
