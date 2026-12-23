

#include "psprecomp/hle.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

static uint32_t g_intr_enabled = 1;

int psp_intr_enabled(void) { return g_intr_enabled != 0; }

static void hle_CpuSuspendIntr(void) {
    uint32_t prev = g_intr_enabled;
    g_intr_enabled = 0;
    psp_ret(prev);
}

static void hle_CpuResumeIntr(void) {
    g_intr_enabled = psp_arg(0);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_CacheOp(void) { psp_ret(SCE_KERNEL_ERROR_OK); }

static void hle_LibcTime(void) {
    time_t t = time(NULL);
    uint32_t out = psp_arg(0);
    if (out) psp_write32(out, (uint32_t)t);
    psp_ret((uint32_t)t);
}

static void hle_LibcClock(void) {

    psp_ret((uint32_t)((uint64_t)clock() * 1000000ull / CLOCKS_PER_SEC));
}

static void hle_LibcGettimeofday(void) {
    uint32_t tv = psp_arg(0);
    if (tv) {
        time_t t = time(NULL);
        psp_write32(tv, (uint32_t)t);
        psp_write32(tv + 4, 0);
    }
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_GetGPI(void) { psp_ret(0); }

static void hle_Stdin(void)  { psp_ret(0); }
static void hle_Stdout(void) { psp_ret(1); }
static void hle_Stderr(void) { psp_ret(2); }

static void hle_ok(void) { psp_ret(SCE_KERNEL_ERROR_OK); }

static int g_exit_requested;
int psp_exit_requested(void) { return g_exit_requested; }
void psp_request_exit(void) { g_exit_requested = 1; }

static void hle_ExitGame(void) {

    g_exit_requested = 1;
    fprintf(stderr, "psprecomp: the game called sceKernelExitGame\n");
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_RegisterExitCallback(void) { psp_ret(SCE_KERNEL_ERROR_OK); }

static void (*g_loadexec_hook)(const char *path, uint32_t argsize, uint32_t argp);
void psp_set_loadexec_hook(void (*fn)(const char *path, uint32_t argsize, uint32_t argp)) { g_loadexec_hook = fn; }

static void hle_LoadExec(void) {
    char path[256];
    psp_str(psp_arg(0), path, sizeof path);
    const uint32_t prm = psp_arg(1);
    const uint32_t argsize = prm ? psp_read32(prm + 4) : 0, argp = prm ? psp_read32(prm + 8) : 0;
    fprintf(stderr, "psprecomp: sceKernelLoadExec(%s, %u argument bytes)\n", path, argsize);
    if (g_loadexec_hook) g_loadexec_hook(path, argsize, argp);
    g_exit_requested = 1;
    psp_ret(SCE_KERNEL_ERROR_OK);
    for (;;) psp_sched_sleep_until(psp_sched_now_us() + 1000000000ull);
}

#define SCE_KERNEL_ERROR_UNKNOWN_MODULE 0x80020139u
#define PSP_MAIN_MODULE_ID 1u

static void hle_GetModuleId(void)          { psp_ret(PSP_MAIN_MODULE_ID); }
static void hle_GetModuleIdByAddress(void) { psp_ret(PSP_MAIN_MODULE_ID); }

static uint32_t g_buttons;
static uint8_t  g_analog_x = 128, g_analog_y = 128;
static uint32_t g_ctrl_frame;

void psp_ctrl_set(uint32_t buttons, uint8_t ax, uint8_t ay) {
    g_buttons = buttons;
    g_analog_x = ax;
    g_analog_y = ay;
}

uint32_t psp_ctrl_buttons(void) { return g_buttons; }

static void hle_CtrlSet(void) { psp_ret(SCE_KERNEL_ERROR_OK); }

static void hle_ReadBufferPositive(void) {
    uint32_t buf = psp_arg(0), count = psp_arg(1);
    if (!count) count = 1;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t at = buf + i * 16;
        psp_write32(at, g_ctrl_frame++);
        psp_write32(at + 4, g_buttons);
        psp_write8(at + 8, g_analog_x);
        psp_write8(at + 9, g_analog_y);
        for (int k = 10; k < 16; k++) psp_write8(at + (uint32_t)k, 0);
    }
    psp_ret(count);
}

#define AUDIO_CHANNELS 8

typedef struct { int reserved; uint32_t samples; uint32_t format; uint64_t busy_until; } audio_ch;
static audio_ch g_audio[AUDIO_CHANNELS];
static uint64_t g_audio_blocks;

uint64_t psp_audio_blocks(void) { return g_audio_blocks; }

static void hle_ChReserve(void) {
    int32_t ch = (int32_t)psp_arg(0);
    if (ch < 0) {
        for (int i = 0; i < AUDIO_CHANNELS; i++)
            if (!g_audio[i].reserved) { ch = i; break; }
    }
    if (ch < 0 || ch >= AUDIO_CHANNELS) { psp_ret(0x80000001); return; }
    g_audio[ch].reserved = 1;
    g_audio[ch].samples = psp_arg(1);
    g_audio[ch].format  = psp_arg(2);
    psp_ret((uint32_t)ch);
}

static void hle_ChRelease(void) {
    int32_t ch = (int32_t)psp_arg(0);
    if (ch < 0 || ch >= AUDIO_CHANNELS) { psp_ret(0x80000001); return; }
    g_audio[ch].reserved = 0;
    psp_ret(SCE_KERNEL_ERROR_OK);
}

#define AUDIO_RATE 44100u

static uint64_t buffer_us(const audio_ch *c) {
    return (uint64_t)c->samples * 1000000u / AUDIO_RATE;
}

static psp_audio_sink_fn g_sink;
void psp_audio_set_sink(psp_audio_sink_fn fn) { g_sink = fn; }

#define AUDIO_FORMAT_MONO 0x10u
#define AUDIO_VOLUME_MAX  0x8000

static void to_sink(uint32_t ch, const audio_ch *c, uint32_t buf, int lvol, int rvol) {
    if (!g_sink || !buf || !c->samples || c->samples > 65536) return;
    static int16_t pcm[65536 * 2];
    const int mono = (c->format & AUDIO_FORMAT_MONO) != 0;
    for (uint32_t i = 0; i < c->samples; i++) {
        int32_t l, r;
        if (mono) l = r = (int16_t)psp_read16(buf + i * 2);
        else {
            l = (int16_t)psp_read16(buf + i * 4);
            r = (int16_t)psp_read16(buf + i * 4 + 2);
        }
        pcm[i * 2]     = (int16_t)(l * lvol / AUDIO_VOLUME_MAX);
        pcm[i * 2 + 1] = (int16_t)(r * rvol / AUDIO_VOLUME_MAX);
    }
    g_sink((int)ch, pcm, c->samples);
}

static void output(int blocking, int panned) {
    uint32_t ch = psp_arg(0);
    if (ch >= AUDIO_CHANNELS) { psp_ret(0x80260003); return; }
    if (!g_audio[ch].reserved) { psp_ret(0x80260008); return; }
    audio_ch *c = &g_audio[ch];
    const int lvol = (int)(psp_arg(1) & 0xFFFF), rvol = (int)(psp_arg(panned ? 2 : 1) & 0xFFFF);
    const uint32_t buf = psp_arg(panned ? 3 : 2);
    g_audio_blocks++;
    if (psp_sched_active()) {
        uint64_t now = psp_sched_now_us();
        if (c->busy_until > now) {
            if (!blocking) { psp_ret(0x80260002); return; }
            psp_sched_sleep_until(c->busy_until);
            now = psp_sched_now_us();
        }
        /* the hardware plays blocks end to end: count from the end of the last one, not from when this
           thread happened to wake, or every block starts a little later and sound falls behind */
        c->busy_until = (c->busy_until + 40000u > now ? c->busy_until : now) + buffer_us(c);
    }
    to_sink(ch, c, buf, lvol, rvol);
    psp_ret(c->samples);
}
static void hle_Output(void)               { output(1, 0); }
static void hle_OutputPanned(void)         { output(1, 1); }
static void hle_OutputPannedNonBlock(void) { output(0, 1); }

static void hle_GetChannelRestLength(void) {
    uint32_t ch = psp_arg(0);
    if (ch >= AUDIO_CHANNELS) { psp_ret(0x80260003); return; }
    if (!g_audio[ch].reserved) { psp_ret(0x80260008); return; }
    uint64_t now = psp_sched_now_us();
    audio_ch *c = &g_audio[ch];
    uint64_t left = c->busy_until > now ? (c->busy_until - now) * AUDIO_RATE / 1000000u : 0;
    psp_ret((uint32_t)(left > c->samples ? c->samples : left));
}

static void hle_SetChannelDataLen(void) {
    uint32_t ch = psp_arg(0);
    if (ch >= AUDIO_CHANNELS) { psp_ret(0x80260003); return; }
    if (!g_audio[ch].reserved) { psp_ret(0x80260008); return; }
    g_audio[ch].samples = psp_arg(1);
    psp_ret(0);
}

void psp_misc_reset(void) {
    g_intr_enabled = 1;
    g_exit_requested = 0;
    g_buttons = 0;
    g_analog_x = g_analog_y = 128;
    g_ctrl_frame = 0;
    memset(g_audio, 0, sizeof g_audio);
    g_audio_blocks = 0;
}

void psp_misc_init(void) { psp_misc_reset(); }

void psp_misc_register(void) {
    psp_hle_register(0x092968F4, "Kernel_Library", "sceKernelCpuSuspendIntr", hle_CpuSuspendIntr);
    psp_hle_register(0x5F10D406, "Kernel_Library", "sceKernelCpuResumeIntr",  hle_CpuResumeIntr);

    psp_hle_register(0x79D1C3FA, "UtilsForUser", "sceKernelDcacheWritebackAll",           hle_CacheOp);
    psp_hle_register(0xB435DEC5, "UtilsForUser", "sceKernelDcacheWritebackInvalidateAll", hle_CacheOp);
    psp_hle_register(0x27CC57F0, "UtilsForUser", "sceKernelLibcTime",         hle_LibcTime);
    psp_hle_register(0x91E4F6A7, "UtilsForUser", "sceKernelLibcClock",        hle_LibcClock);
    psp_hle_register(0x71EC4271, "UtilsForUser", "sceKernelLibcGettimeofday", hle_LibcGettimeofday);
    psp_hle_register(0x37FB5C42, "UtilsForUser", "sceKernelGetGPI",           hle_GetGPI);

    psp_hle_register(0x172D316E, "StdioForUser", "sceKernelStdin",  hle_Stdin);
    psp_hle_register(0xA6BAB2E9, "StdioForUser", "sceKernelStdout", hle_Stdout);
    psp_hle_register(0xF78BA90A, "StdioForUser", "sceKernelStderr", hle_Stderr);

    psp_hle_register(0xEADB1BD7, "sceSuspendForUser", "sceKernelPowerLock",   hle_ok);
    psp_hle_register(0x3AEE7261, "sceSuspendForUser", "sceKernelPowerUnlock", hle_ok);
    psp_hle_register(0x090CCB3F, "sceSuspendForUser", "sceKernelPowerTick",   hle_ok);

    psp_hle_register(0x05572A5F, "LoadExecForUser", "sceKernelExitGame",             hle_ExitGame);
    psp_hle_register(0x4AC57943, "LoadExecForUser", "sceKernelRegisterExitCallback", hle_RegisterExitCallback);
    psp_hle_register(0xBD2F1094, "LoadExecForUser", "sceKernelLoadExec",             hle_LoadExec);

    psp_hle_register_unnamed(0xF9275D98, "ModuleMgrForUser", hle_GetModuleId);
    psp_hle_register(0xF0A26395, "ModuleMgrForUser", "sceKernelGetModuleId",          hle_GetModuleId);
    psp_hle_register(0xD8B73127, "ModuleMgrForUser", "sceKernelGetModuleIdByAddress", hle_GetModuleIdByAddress);

    psp_hle_register(0x1F4011E6, "sceCtrl", "sceCtrlSetSamplingMode",     hle_CtrlSet);
    psp_hle_register(0x6A2774F3, "sceCtrl", "sceCtrlSetSamplingCycle",    hle_CtrlSet);
    psp_hle_register(0x1F803938, "sceCtrl", "sceCtrlReadBufferPositive",  hle_ReadBufferPositive);

    psp_hle_register(0x5EC81C55, "sceAudio", "sceAudioChReserve",            hle_ChReserve);
    psp_hle_register(0x6FC46853, "sceAudio", "sceAudioChRelease",            hle_ChRelease);
    psp_hle_register(0x136CAF51, "sceAudio", "sceAudioOutputBlocking",       hle_Output);
    psp_hle_register(0x13F592BC, "sceAudio", "sceAudioOutputPannedBlocking", hle_OutputPanned);
    psp_hle_register(0xE2D56B2D, "sceAudio", "sceAudioOutputPanned",         hle_OutputPannedNonBlock);
    psp_hle_register(0xB011922F, "sceAudio", "sceAudioGetChannelRestLength", hle_GetChannelRestLength);
    psp_hle_register(0xCB2E439E, "sceAudio", "sceAudioSetChannelDataLen",    hle_SetChannelDataLen);
    psp_hle_register(0x95FD0C2D, "sceAudio", "sceAudioChangeChannelConfig",  hle_ok);
    psp_hle_register(0xB7E1D8E7, "sceAudio", "sceAudioChangeChannelVolume",  hle_ok);
}
