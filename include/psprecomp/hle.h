
#ifndef PSPRECOMP_HLE_H
#define PSPRECOMP_HLE_H

#include "cpu.h"
#include "mem.h"

#include <stdint.h>
#include <stdio.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*psp_hle_fn)(void);

void psp_hle_register(uint32_t nid, const char *lib, const char *name, psp_hle_fn fn);
void psp_hle_trace_for(uint32_t ms);

void psp_hle_trace_lib_for(const char *lib_prefix, uint32_t ms);
void psp_hle_register_unnamed(uint32_t nid, const char *lib, psp_hle_fn fn);

psp_hle_fn psp_hle_replace(uint32_t nid, psp_hle_fn fn);
int psp_hle_is_named(int index);

void psp_hle_call(uint32_t nid);
extern uint32_t psp_hle_nid;

const char *psp_hle_name(uint32_t nid);
int         psp_hle_count(void);

typedef struct {
    uint32_t    nid;
    const char *lib;
    const char *name;
} psp_hle_entry;

const psp_hle_entry *psp_hle_entries(int *count);

void psp_hle_dump_recent(FILE *out);

void psp_hle_dump_unimplemented(FILE *out);
void psp_hle_dump_calls(FILE *out, int top);

void psp_hle_init(void);

static inline uint32_t psp_arg(int n) {
    if (n < 4) return psp_cpu.r[PSP_REG_A0 + n];
    if (n < 8) return psp_cpu.r[PSP_REG_T0 + (n - 4)];
    return psp_read32(psp_cpu.r[PSP_REG_SP] + (uint32_t)(n - 8) * 4);
}

static inline void psp_ret(uint32_t v) { psp_cpu.r[PSP_REG_V0] = v; }

static inline uint64_t psp_wall_us(void) {
    struct timespec ts;
#ifdef _WIN32
    timespec_get(&ts, TIME_UTC);
#else
    clock_gettime(CLOCK_REALTIME, &ts);
#endif
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

const char *psp_str(uint32_t addr, char *dst, size_t cap);

#define SCE_KERNEL_ERROR_OK              0
#define SCE_KERNEL_ERROR_ERROR           0x80020001
#define SCE_KERNEL_ERROR_NOTIMPLEMENTED  0x80020002
#define SCE_KERNEL_ERROR_ILLEGAL_ADDR    0x80020005
#define SCE_KERNEL_ERROR_NO_MEMORY       0x80020190
#define SCE_KERNEL_ERROR_ILLEGAL_ATTR    0x80020191
#define SCE_KERNEL_ERROR_UNKNOWN_UID     0x800201A2
#define SCE_KERNEL_ERROR_ILLEGAL_MEMBLOCK 0x800201A9
#define SCE_KERNEL_ERROR_ILLEGAL_THID    0x80020197
#define SCE_KERNEL_ERROR_WAIT_TIMEOUT    0x800201A8

void psp_sysmem_init(void);
void psp_sysmem_register(void);
void psp_sysmem_reset(void);

void psp_display_init(void);
void psp_display_register(void);
void psp_display_reset(void);
int      psp_display_capture(const char *path);
uint64_t psp_display_vblanks(void);
uint32_t psp_display_framebuffer(void);
void     psp_display_get(uint32_t *addr, uint32_t *stride, uint32_t *fmt);

void psp_ge_init(void);
void psp_ge_register(void);
void psp_ge_reset(void);
void psp_ge_dump_stats(FILE *out);
uint64_t psp_ge_command_count(void);
uint64_t psp_ge_vertex_count(void);
uint64_t psp_ge_pixels(void);

int  psp_ge_thread_start(void (*init)(void));
int  psp_ge_threaded(void);
int  psp_ge_on_thread(void);
void psp_ge_wait_idle(void);

void psp_ge_call(void (*fn)(void *), void *arg, int wait);
void psp_ge_poll(void);
void psp_ge_thread_report(FILE *out);
void psp_ge_thread_stats(uint64_t *waits, uint64_t *wait_us, uint64_t *job_us);

void psp_sas_init(void);
void psp_sas_register(void);
void psp_sas_reset(void);
uint64_t psp_sas_frames(void);
uint64_t psp_sas_nonzero(void);
void psp_sas_set_gain(float gain);

enum { PSP_SAS_EFFECT, PSP_SAS_VOICE, PSP_SAS_KINDS };
void psp_sas_set_duck(int kind, float gain);
/* Music that the game plays from notes: `begin` says before each block where that song's instruments are in memory
   (0: no such song); their voices are then mixed apart and handed to `mix`, which adds what it wants to l and r. */
void psp_sas_set_song(int (*begin)(uint32_t *addr, uint32_t *size), void (*mix)(int32_t *l, int32_t *r, const int32_t *notes_l, const int32_t *notes_r, uint32_t samples));
/* Another recording of the same sound for a voice: `find` is asked when a voice starts (NULL: play the game's).
   Sample i of the game's sound is at lag + i * ratio; `guest` is the length of the game's sound. */
typedef struct { const int16_t *pcm; uint32_t samples, guest; float lag, ratio, gain; } psp_sas_alt;
void psp_sas_set_alt(const psp_sas_alt *(*find)(uint32_t vag_addr, uint32_t vag_size));
/* How much faster (above 1) or slower a voice plays: `stray` is asked when a voice starts (NULL: as the game says). */
void psp_sas_set_stray(float (*stray)(uint32_t vag_addr, uint32_t vag_size));
void psp_sas_set_classifier(int (*kind_of)(uint32_t vag_addr, uint32_t vag_size));

void psp_io_init(void);
void psp_io_register(void);
void psp_io_reset(void);
void psp_io_set_root(const char *root);
void psp_io_host_path(const char *guest, char *out, size_t cap);
void psp_io_set_redirect(int (*fn)(const char *guest, char *host, size_t cap));

int  psp_io_set_disc_image(FILE *f);
int  psp_io_open_disc_image(const char *path);
int  psp_io_has_disc_image(void);
uint8_t *psp_io_disc_file(const char *rel, uint32_t *len);
uint64_t psp_io_bytes_read(void);

void psp_misc_init(void);
void psp_misc_register(void);
void psp_misc_reset(void);
int  psp_exit_requested(void);
void psp_request_exit(void);

void psp_set_loadexec_hook(void (*fn)(const char *path, uint32_t argsize, uint32_t argp));
void psp_ctrl_set(uint32_t buttons, uint8_t ax, uint8_t ay);
uint32_t psp_ctrl_buttons(void);
int psp_utility_savedata_busy(void);

typedef void (*psp_audio_sink_fn)(int channel, const int16_t *stereo, uint32_t frames);
void psp_audio_set_sink(psp_audio_sink_fn fn);

typedef struct {
    const char *name;

    void *(*open)(int at3plus, int channels, int block_align, int sample_rate);

    int   (*decode)(void *dec, const uint8_t *frame, int size, int16_t *stereo, int max_samples);
    void  (*reset)(void *dec);
    void  (*close)(void *dec);
} psp_atrac_codec;
void psp_atrac_set_codec(const psp_atrac_codec *codec);
const psp_atrac_codec *psp_atrac_get_codec(void);

void psp_atrac_set_log(void (*fn)(const char *line));
uint64_t psp_audio_blocks(void);

typedef struct {
    int width, height;
    const uint8_t *y, *u, *v;
    int ystride, uvstride;
    int64_t pts;
} psp_video_frame;
typedef struct {
    const char *name;
    void *(*open)(void);

    int   (*decode)(void *dec, const uint8_t *au, int size, int64_t pts, psp_video_frame *out);
    void  (*close)(void *dec);
} psp_video_codec;
void psp_mpeg_set_video_codec(const psp_video_codec *codec);
/* called after each sceMpegAvcCsc with where the picture's pixels went */
void psp_mpeg_set_csc_hook(void (*fn)(uint32_t dest, uint32_t stride, int bytes_per_pixel, int w, int h));

void psp_font_init(void);
void psp_font_register(void);
void psp_font_reset(void);

void psp_utility_init(void);
void psp_utility_register(void);
void psp_utility_reset(void);
void psp_offline_register(void);
void psp_adhoc_register(void);
void psp_adhoc_reset(void);
void psp_io_set_ms_log(void (*fn)(const char *line));
/* Sees (and may change) what a read from the memory stick returns, before the game gets it. */
void psp_io_set_read_hook(void (*fn)(const char *name, uint8_t *data, size_t len));
void psp_io_set_disc_observer(void (*fn)(int64_t at, size_t len));
/* Reads a folder of small files (downloaded content) into memory on a thread; opens and listings of it then never wait
   for storage. Call once, after the roots are set. */
void psp_io_preload_dir(const char *guest);
void psp_io_read_totals(uint64_t *reads, uint64_t *bytes, uint64_t *us);
/* Read overlays: data that replaces the disc image at [at, at + len) (not copied: keep it). It applies to one read
   at a time, once armed: the next read that starts in at's sector, and the reads that carry straight on from it. */
void psp_io_set_read_overlay(int64_t at, const void *data, int64_t len);   /* also for a mod's replacement of that file */
void psp_io_arm_read_overlay(int64_t at);
void psp_io_arm_read_overlay_near(int64_t at);   /* only for a read that starts in the same sector: for entries packed close together */
/* Copies n bytes of the disc image at off; returns how many. */
size_t psp_io_iso_peek(int64_t off, void *dst, size_t n);
void psp_io_set_ms_root(const char *dir);

typedef struct {
    int (*decrypt)(int mode, const uint8_t *file, uint32_t file_len, const uint8_t *key,
                   const uint8_t *expected_hash, uint8_t **out, uint32_t *out_len);
    int (*encrypt)(int mode, const uint8_t *plain, uint32_t len, const uint8_t *key,
                   uint8_t **out, uint32_t *out_len, uint8_t hash[16]);
    int (*sfo_hash)(uint8_t *sfo, uint32_t sfo_size, uint32_t params_off, int mode);
} psp_savedata_crypto;
void psp_savedata_set_crypto(const psp_savedata_crypto *c);
void psp_savedata_set_write_plain(int on);   /* 1: encrypted saves are read, but every save is written unencrypted */
int psp_savedata_unreadable(void);   /* 1: the last save looked at is there but could not be decrypted */

const psp_savedata_crypto *psp_savedata_chnnlsv(void);

/* sceUtilityMsgDialog: the system message box games use for notices such as "no save data".
   The host shows the text and returns the button: 1 = OK/Yes, 2 = No, 3 = Back. Without a
   handler the text is logged and the default button is taken. Called on the game's thread. */
enum { PSP_MSGDIALOG_YES = 1, PSP_MSGDIALOG_NO = 2, PSP_MSGDIALOG_BACK = 3 };
typedef int (*psp_msgdialog_fn)(const char *text_utf8, int yes_no, int default_no);
void psp_msgdialog_set_handler(psp_msgdialog_fn fn);

void psp_atrac_init(void);
void psp_atrac_register(void);
void psp_atrac_reset(void);

void psp_mpeg_init(void);
void psp_mpeg_register(void);
void psp_mpeg_set_end_hook(void (*fn)(void));
void psp_mpeg_reset(void);

void psp_modules_init(void);
void psp_modules_register(void);
void psp_modules_reset(void);

void psp_system_init(void);
void psp_system_register(void);
void psp_system_reset(void);

void psp_threadman_init(void);
void psp_threadman_register(void);
void psp_threadman_reset(void);

int      psp_sched_run(uint32_t entry, uint32_t arglen, uint32_t argp,
                       uint32_t prio, uint32_t stack_size, uint32_t gp);
int      psp_sched_active(void);

uint32_t psp_sched_current_thread(void);
uint64_t psp_sched_now_us(void);
int psp_thread_delay(uint32_t us);
uint64_t psp_sched_idle_us(void);
uint64_t psp_display_flips(void);

void psp_display_set_vblank_use_hook(void (*fn)(int kind, uint32_t ra));

void psp_display_skip_next_wait(int on);
void psp_display_flip_spacing(uint64_t out[4]);
void psp_display_frame_busy(uint64_t out[6]);
uint64_t psp_ge_host_us(void);
uint64_t psp_gpu_host_us(void);
uint64_t psp_sched_vblank_count(void);

void psp_sched_set_vblank_rate(int mult);
/* The screen's real refresh, from any thread: its period in ns (0: unknown) and the time of one refresh (monotonic clock, ns).
   When a whole number of refreshes comes within 5% of the game's tick, the tick follows the screen. */
void psp_sched_set_refresh(uint64_t period_ns, uint64_t at_ns);
void psp_sched_refresh_phase(int us);   /* the tick comes this long after a refresh */
uint32_t psp_sched_vblank_us(void);     /* the tick's length now */

void psp_sched_hold_vblank(int hold, uint32_t gap_us);
int  psp_sched_vblank_rate(void);
void     psp_sched_set_vblank_hook(void (*fn)(void));

void     psp_sched_set_half_vblank_hook(void (*fn)(void));
uint32_t psp_sched_wait_vblank(int allow_callbacks);
uint32_t psp_sched_sleep_until(uint64_t when_us);
int      psp_sched_notify_callback(uint32_t cbid, uint32_t arg);
void     psp_sched_after_hle(void);
void     psp_sched_dump(FILE *out);
uint32_t psp_call_guest(uint32_t func, uint32_t a0, uint32_t a1, uint32_t a2);
uint32_t psp_sched_call_interrupt(uint32_t func, uint32_t a0, uint32_t a1);
uint32_t psp_sched_call_interrupt5(uint32_t func, const uint32_t a[5]);

void     psp_sched_set_hle_vblank(void (*fn)(void));

int  psp_intr_enabled(void);

uint32_t psp_sysmem_free(void);

uint32_t psp_sysmem_alloc(uint32_t size, int from_high);
void     psp_sysmem_set_heap(uint32_t lo, uint32_t hi);
void     psp_sysmem_release(uint32_t addr);

#ifdef __cplusplus
}
#endif

#endif
