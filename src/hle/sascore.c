

#include "psprecomp/hle.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int sas_trace(void) {
    static int on = -1, n;
    if (on < 0) on = getenv("PSP2I_SAS_TRACE") != NULL;
    return on && n++ < 4000;
}

#define SAS_VOICES     32
#define SAS_MAX_GRAIN  1024

static const int VAG_F0[5] = { 0, 60, 115,  98, 122 };
static const int VAG_F1[5] = { 0,  0, -52, -55, -60 };

enum { ENV_OFF = 0, ENV_ATTACK, ENV_DECAY, ENV_SUSTAIN, ENV_RELEASE };

enum { CURVE_LINEAR_INC = 0, CURVE_LINEAR_DEC = 1, CURVE_LINEAR_BENT = 2,
       CURVE_EXP_DEC = 3, CURVE_EXP_INC = 4, CURVE_DIRECT = 5 };

typedef struct {
    uint32_t vag_addr;
    uint32_t vag_size;
    int      loop;
    uint32_t loop_start;
    int      loop_next;
    uint32_t pos;
    int      sample_idx;
    int      hist1, hist2;
    int16_t  decoded[28];
    int      decoded_valid;

    uint32_t pitch, rate;    /* what the game set; that times stray, which is what plays */
    float    stray;
    uint32_t frac;

    int32_t  vol_l, vol_r;
    int      env_state;
    int32_t  env;
    int32_t  attack_rate, decay_rate, sustain_rate, release_rate;
    int32_t  sustain_level;
    int      attack_type, decay_type, sustain_type, release_type;

    int      playing;
    int      ended;
    int      paused;
    int      kind;

    const psp_sas_alt *alt;
    double   alt_last, alt_old;   /* place in alt; the one before a loop jump, faded out */
    int      alt_fade, looped;
} sas_voice;

static sas_voice g_voice[SAS_VOICES];
static uint32_t  g_grain = 256;
static uint32_t  g_max_voices = SAS_VOICES;
static uint32_t  g_output_mode;
static uint32_t  g_sample_rate = 44100;
static uint64_t  g_frames_rendered;
static uint64_t  g_samples_nonzero;

void psp_sas_reset(void) {
    memset(g_voice, 0, sizeof g_voice);
    for (int i = 0; i < SAS_VOICES; i++) {
        g_voice[i].pitch = g_voice[i].rate = 0x1000;
        g_voice[i].stray = 1.0f;
        g_voice[i].vol_l = 0x1000;
        g_voice[i].vol_r = 0x1000;
        g_voice[i].attack_type  = CURVE_LINEAR_INC;
        g_voice[i].decay_type   = CURVE_LINEAR_DEC;
        g_voice[i].sustain_type = CURVE_LINEAR_DEC;
        g_voice[i].release_type = CURVE_LINEAR_DEC;
    }
    g_grain = 256;
    g_max_voices = SAS_VOICES;
    g_output_mode = 0;
    g_sample_rate = 44100;
    g_frames_rendered = 0;
    g_samples_nonzero = 0;
}

void psp_sas_init(void) { psp_sas_reset(); }

uint64_t psp_sas_frames(void)   { return g_frames_rendered; }
uint64_t psp_sas_nonzero(void)  { return g_samples_nonzero; }

static int clamp16(int v) {
    if (v >  32767) return  32767;
    if (v < -32768) return -32768;
    return v;
}

static int decode_block(sas_voice *v) {
    if (v->loop_next) {
        v->loop_next = 0;
        v->pos = v->loop_start;
    }
    if (v->pos + 16 > v->vag_size) return 0;

    uint32_t at = v->vag_addr + v->pos;
    uint8_t hdr   = psp_read8(at);
    uint8_t flags = psp_read8(at + 1);

    int shift  = hdr & 0x0F;
    int filter = (hdr >> 4) & 0x0F;
    if (filter > 4) filter = 0;

    if (flags == 7) return 0;
    if (flags & 2) v->looped = 1;
    if (flags == 6) v->loop_start = v->pos;
    else if (flags == 3 && v->loop) v->loop_next = 1;

    for (int i = 0; i < 28; i++) {
        uint8_t byte = psp_read8(at + 2 + (uint32_t)(i / 2));
        int nib = (i & 1) ? (byte >> 4) : (byte & 0x0F);

        int s = (int)((int16_t)(nib << 12)) >> shift;
        s += (VAG_F0[filter] * v->hist1 + VAG_F1[filter] * v->hist2) >> 6;
        s = clamp16(s);

        v->decoded[i] = (int16_t)s;
        v->hist2 = v->hist1;
        v->hist1 = s;
    }

    v->pos += 16;
    v->decoded_valid = 1;
    return 1;
}

#define ENV_MAX 0x40000000

static int64_t walk(int64_t h, int type, int32_t rate) {
    switch (type) {
    case CURVE_LINEAR_INC:  return h + rate;
    case CURVE_LINEAR_DEC:  return h - rate;
    case CURVE_LINEAR_BENT: return h + (h < (int64_t)ENV_MAX * 3 / 4 ? rate : rate / 4);
    case CURVE_EXP_DEC:     return h - ((h * (int64_t)(uint32_t)rate) >> 31) - 1;
    case CURVE_EXP_INC:     return h + (((ENV_MAX - h) * (int64_t)(uint32_t)rate) >> 31) + 1;
    case CURVE_DIRECT:      return rate;
    default:                return h;
    }
}

static int32_t step_envelope(sas_voice *v) {
    int64_t h = v->env;
    switch (v->env_state) {
    case ENV_ATTACK:
        h = walk(h, v->attack_type, v->attack_rate);
        if (h >= ENV_MAX || h < 0) { h = ENV_MAX; v->env_state = ENV_DECAY; }
        break;
    case ENV_DECAY:
        h = walk(h, v->decay_type, v->decay_rate);
        if (h < v->sustain_level) { h = v->sustain_level; v->env_state = ENV_SUSTAIN; }
        break;
    case ENV_SUSTAIN:
        h = walk(h, v->sustain_type, v->sustain_rate);
        if (h > ENV_MAX) h = ENV_MAX;
        if (h <= 0) { h = 0; v->env_state = ENV_RELEASE; }
        break;
    case ENV_RELEASE:
        h = walk(h, v->release_type, v->release_rate);
        if (h <= 0) { h = 0; v->env_state = ENV_OFF; v->playing = 0; v->ended = 1; }
        break;
    default:
        break;
    }
    v->env = (int32_t)(h < 0 ? 0 : h > ENV_MAX ? ENV_MAX : h);
    return v->env;
}

static volatile float g_duck_target[PSP_SAS_KINDS] = { 1.0f, 1.0f };
static float g_duck_now[PSP_SAS_KINDS] = { 1.0f, 1.0f };
static int (*g_kind_of)(uint32_t vag_addr, uint32_t vag_size);

void psp_sas_set_duck(int kind, float g) {
    if (kind < 0 || kind >= PSP_SAS_KINDS) return;
    g_duck_target[kind] = g < 0.0f ? 0.0f : g > 1.0f ? 1.0f : g;
}

void psp_sas_set_classifier(int (*kind_of)(uint32_t, uint32_t)) { g_kind_of = kind_of; }

static int duck_gains(int32_t gain[PSP_SAS_KINDS][SAS_MAX_GRAIN], uint32_t samples) {
    const float down = 1.0f / (0.15f * 44100.0f), up = 1.0f / (0.5f * 44100.0f);
    int any = 0;
    for (int k = 0; k < PSP_SAS_KINDS; k++) {
        const float target = g_duck_target[k];
        float g = g_duck_now[k];
        if (g == 1.0f && target == 1.0f) {
            for (uint32_t i = 0; i < samples; i++) gain[k][i] = 32768;
            continue;
        }
        any = 1;
        for (uint32_t i = 0; i < samples; i++) {
            if (g > target) { g -= down; if (g < target) g = target; }
            else if (g < target) { g += up; if (g > target) g = target; }
            gain[k][i] = (int32_t)(g * 32768.0f);
        }
        g_duck_now[k] = g;
    }
    return any;
}

static int (*g_song_begin)(uint32_t *, uint32_t *);
static void (*g_song_mix)(int32_t *, int32_t *, const int32_t *, const int32_t *, uint32_t);
void psp_sas_set_song(int (*begin)(uint32_t *, uint32_t *), void (*mix)(int32_t *, int32_t *, const int32_t *, const int32_t *, uint32_t)) {
    g_song_mix = mix; g_song_begin = mix ? begin : NULL;
}
static int32_t g_notes_l[SAS_MAX_GRAIN], g_notes_r[SAS_MAX_GRAIN];

/* ---- another recording for a voice */
#define ALT_TAPS   16
#define ALT_PHASES 256
#define ALT_KINDS  5          /* one filter per speed: 1, 1.25, 1.6, 2, 2.5 and up, against folding */
#define ALT_FADE   64
#define ALT_END    40         /* guest samples at the end that fade out, PSU's sound can go on longer */
static const psp_sas_alt *(*g_alt_find)(uint32_t, uint32_t);
static float g_alt_fir[ALT_KINDS][ALT_PHASES + 1][ALT_TAPS];

void psp_sas_set_alt(const psp_sas_alt *(*find)(uint32_t, uint32_t)) {
    static const double SPEED[ALT_KINDS] = { 1.0, 1.25, 1.6, 2.0, 2.5 };
    for (int k = 0; k < ALT_KINDS; k++)
        for (int p = 0; p <= ALT_PHASES; p++) {
            double sum = 0.0, h[ALT_TAPS];
            for (int t = 0; t < ALT_TAPS; t++) {
                const double x = t - (ALT_TAPS / 2 - 1) - (double)p / ALT_PHASES, c = (k ? 0.92 : 0.97) / SPEED[k];
                const double w = 0.42 + 0.5 * cos(3.14159265358979 * x / (ALT_TAPS / 2)) + 0.08 * cos(2 * 3.14159265358979 * x / (ALT_TAPS / 2));
                h[t] = (fabs(x) < 1e-9 ? c : sin(3.14159265358979 * c * x) / (3.14159265358979 * x)) * (fabs(x) >= ALT_TAPS / 2 ? 0.0 : w);
                sum += h[t];
            }
            for (int t = 0; t < ALT_TAPS; t++) g_alt_fir[k][p][t] = (float)(h[t] / sum);
        }
    g_alt_find = find;
}

static float alt_at(const psp_sas_alt *a, double at, int kind) {
    const double fl = floor(at);
    const int64_t i0 = (int64_t)fl - (ALT_TAPS / 2 - 1);
    if (i0 + ALT_TAPS <= 0 || i0 >= (int64_t)a->samples) return 0.0f;
    const float *h = g_alt_fir[kind][(int)((at - fl) * ALT_PHASES + 0.5)];
    float s = 0.0f;
    if (i0 >= 0 && i0 + ALT_TAPS <= (int64_t)a->samples) { const int16_t *x = a->pcm + i0; for (int t = 0; t < ALT_TAPS; t++) s += h[t] * x[t]; }
    else for (int t = 0; t < ALT_TAPS; t++) if (i0 + t >= 0 && i0 + t < (int64_t)a->samples) s += h[t] * a->pcm[i0 + t];
    return s;
}

static int32_t alt_sample(sas_voice *v) {
    const psp_sas_alt *a = v->alt;
    const double guest = (double)((int64_t)(v->pos / 16) * 28 - 28 + v->sample_idx) + v->frac * (1.0 / 4096.0);
    const double at = a->lag + guest * a->ratio, step = v->rate * a->ratio * (1.0 / 4096.0);
    const int kind = step < 1.1 ? 0 : step < 1.4 ? 1 : step < 1.8 ? 2 : step < 2.25 ? 3 : 4;
    if (at < v->alt_last - 0.5) { v->alt_old = v->alt_last; v->alt_fade = ALT_FADE; }
    v->alt_last = at;
    float s = alt_at(a, at, kind);
    if (v->alt_fade > 0) {
        const float o = (float)v->alt_fade-- / (float)(ALT_FADE + 1);
        v->alt_old += step;
        s += (alt_at(a, v->alt_old, kind) - s) * o;
    }
    const double left = (double)a->guest - guest;
    if (left < ALT_END && !(v->loop && v->looped)) s *= left > 0.0 ? (float)(left / ALT_END) : 0.0f;
    s *= a->gain;
    return (int32_t)(s < -98304.0f ? -98304.0f : s > 98304.0f ? 98304.0f : s);
}

static void render(int32_t *all_l, int32_t *all_r, uint32_t samples, uint32_t song, uint32_t song_size) {
    memset(all_l, 0, samples * sizeof *all_l);
    memset(all_r, 0, samples * sizeof *all_r);
    if (song_size) { memset(g_notes_l, 0, samples * sizeof *g_notes_l); memset(g_notes_r, 0, samples * sizeof *g_notes_r); }
    static int32_t gain[PSP_SAS_KINDS][SAS_MAX_GRAIN];
    const int ducking = duck_gains(gain, samples);

    for (uint32_t vi = 0; vi < g_max_voices; vi++) {
        sas_voice *v = &g_voice[vi];
        if (!v->playing || v->paused || !v->vag_addr) continue;
        const int note = v->vag_addr - song < song_size;
        int32_t *mix_l = note ? g_notes_l : all_l, *mix_r = note ? g_notes_r : all_r;
        const int32_t *dg = gain[v->kind >= 0 && v->kind < PSP_SAS_KINDS ? v->kind : PSP_SAS_EFFECT];

        for (uint32_t i = 0; i < samples; i++) {
            if (!v->decoded_valid || v->sample_idx >= 28) {
                v->sample_idx = 0;
                if (!decode_block(v)) { if (sas_trace()) fprintf(stderr, "sas: voice %u ended at data offset %u/%u\n", vi, v->pos, v->vag_size); v->playing = 0; v->ended = 1; break; }
            }

            int32_t s = v->alt ? alt_sample(v) : v->decoded[v->sample_idx];
            int32_t env = step_envelope(v);

            s = (s * (env >> 18)) >> 12;

            if (ducking) {
                mix_l[i] += (((s * v->vol_l) >> 12) * dg[i]) >> 15;
                mix_r[i] += (((s * v->vol_r) >> 12) * dg[i]) >> 15;
            } else {
                mix_l[i] += (s * v->vol_l) >> 12;
                mix_r[i] += (s * v->vol_r) >> 12;
            }

            v->frac += v->rate;
            while (v->frac >= 0x1000) {
                v->frac -= 0x1000;
                v->sample_idx++;
                if (v->sample_idx >= 28) {
                    v->sample_idx = 0;
                    if (!decode_block(v)) { if (sas_trace()) fprintf(stderr, "sas: voice %u ended at data offset %u/%u\n", vi, v->pos, v->vag_size); v->playing = 0; v->ended = 1; break; }
                }
            }
            if (!v->playing) break;
        }
    }
}

static sas_voice *voice_arg(void) {
    uint32_t i = psp_arg(1);
    return (i < SAS_VOICES) ? &g_voice[i] : NULL;
}

static void hle_Init(void) {
    g_grain       = psp_arg(1);
    g_max_voices  = psp_arg(2);
    g_output_mode = psp_arg(3);
    g_sample_rate = psp_arg(4);
    if (!g_grain || g_grain > SAS_MAX_GRAIN) g_grain = 256;
    if (!g_max_voices || g_max_voices > SAS_VOICES) g_max_voices = SAS_VOICES;
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_SetVoice(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    v->vag_addr = psp_arg(2);
    v->vag_size = psp_arg(3);
    v->loop     = (int)psp_arg(4);
    v->kind     = g_kind_of ? g_kind_of(v->vag_addr, v->vag_size) : PSP_SAS_EFFECT;
    if (sas_trace()) fprintf(stderr, "sas: voice %u set vag 0x%08X size %u loop %d%s\n",
                             psp_arg(1), v->vag_addr, v->vag_size, v->loop, v->kind == PSP_SAS_VOICE ? " (spoken)" : "");
    v->loop_start = 0;
    v->loop_next = 0;
    v->pos = 0;
    v->sample_idx = 0;
    v->hist1 = v->hist2 = 0;
    v->decoded_valid = 0;
    v->alt = NULL;
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static float (*g_stray)(uint32_t, uint32_t);
void psp_sas_set_stray(float (*stray)(uint32_t, uint32_t)) { g_stray = stray; }
static void set_rate(sas_voice *v) { v->rate = v->stray == 1.0f ? v->pitch : (uint32_t)((float)v->pitch * v->stray + 0.5f); }

static void hle_SetPitch(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    v->pitch = psp_arg(2);
    set_rate(v);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_SetVolume(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    v->vol_l = (int32_t)psp_arg(2);
    v->vol_r = (int32_t)psp_arg(3);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_SetADSR(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    uint32_t flags = psp_arg(2);
    if (sas_trace()) fprintf(stderr, "sas: voice %u ADSR flags %X a 0x%X d 0x%X s 0x%X r 0x%X\n",
                             psp_arg(1), flags, psp_arg(3), psp_arg(4), psp_arg(5), psp_arg(6));
    if (flags & 1) v->attack_rate  = (int32_t)psp_arg(3);
    if (flags & 2) v->decay_rate   = (int32_t)psp_arg(4);
    if (flags & 4) v->sustain_rate = (int32_t)psp_arg(5);
    if (flags & 8) v->release_rate = (int32_t)psp_arg(6);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static const uint8_t RATE_MANTISSA[4] = { 7, 6, 5, 4 };

static int32_t rate_from_code(uint32_t code, unsigned scale_bit) {
    code &= 0x7F;
    if (code == 0x7F) return 0;
    const unsigned halvings = code >> 2;
    const uint32_t top = (uint32_t)RATE_MANTISSA[code & 3] << scale_bit;
    const uint32_t r = halvings < 32 ? top >> halvings : 0;
    return r ? (int32_t)r : 1;
}

static int32_t exp_units(uint32_t stored) {
    return stored == 0x7FFFFFFFu ? 0x7FFFFFFF : (int32_t)(stored >> 2);
}

static uint32_t release_rate(uint32_t r, int exponential) {
    if (r >= 31) return 0;
    if (exponential) return r == 0 ? 0x7FFFFFFFu : 1u << (31 - r);
    if (r == 30) return 0x40000000u;
    return r >= 28 ? 1u : 1u << (28 - r);
}

static void hle_SetSimpleADSR(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    const uint32_t e1 = psp_arg(2) & 0xFFFF, e2 = psp_arg(3) & 0xFFFF;
    if (sas_trace()) fprintf(stderr, "sas: voice %u simple ADSR 0x%04X 0x%04X\n", psp_arg(1), e1, e2);
    if (e2 & 0x2000) { psp_ret(0x80420013u); return; }

    v->attack_type   = (e1 & 0x8000) ? CURVE_LINEAR_BENT : CURVE_LINEAR_INC;
    v->attack_rate   = rate_from_code(e1 >> 8, 26);
    const uint32_t d = (e1 >> 4) & 0xF;
    v->decay_type    = CURVE_EXP_DEC;
    v->decay_rate    = exp_units(d ? 0x80000000u >> d : 0x7FFFFFFFu);
    v->sustain_level = (int32_t)(((e1 & 0xF) + 1) << 26);

    v->sustain_type  = (int)(e2 >> 14);
    v->sustain_rate  = rate_from_code(e2 >> 6, v->sustain_type == CURVE_EXP_DEC ? 24 : 26);
    const int exp_release = (e2 & 0x20) != 0;
    v->release_type  = exp_release ? CURVE_EXP_DEC : CURVE_LINEAR_DEC;
    const uint32_t rr = release_rate(e2 & 0x1F, exp_release);
    v->release_rate  = exp_release ? exp_units(rr) : (int32_t)rr;
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_SetADSRmode(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    const uint32_t flags = psp_arg(2);
    if (flags & 1) v->attack_type  = (int)psp_arg(3);
    if (flags & 2) v->decay_type   = (int)psp_arg(4);
    if (flags & 4) v->sustain_type = (int)psp_arg(5);
    if (flags & 8) v->release_type = (int)psp_arg(6);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_SetSL(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    v->sustain_level = (int32_t)psp_arg(2);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_SetKeyOn(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    v->playing = 1;
    v->ended = 0;
    v->paused = 0;
    v->pos = 0;
    v->loop_start = 0;
    v->loop_next = 0;
    v->sample_idx = 0;
    v->frac = 0;
    v->hist1 = v->hist2 = 0;
    v->decoded_valid = 0;
    v->env = 0;
    v->env_state = ENV_ATTACK;
    v->alt = g_alt_find ? g_alt_find(v->vag_addr, v->vag_size) : NULL;
    v->alt_last = -1e9; v->alt_fade = 0; v->looped = 0;
    v->stray = g_stray ? g_stray(v->vag_addr, v->vag_size) : 1.0f;
    set_rate(v);
    if (!v->attack_rate) v->attack_rate = 0x40000000 / 64;
    if (sas_trace()) fprintf(stderr, "sas: voice %u key on (pitch 0x%X vol %d/%d)\n",
                             psp_arg(1), v->pitch, v->vol_l, v->vol_r);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_SetKeyOff(void) {
    sas_voice *v = voice_arg();
    if (!v) { psp_ret(SCE_KERNEL_ERROR_ERROR); return; }
    if (sas_trace()) fprintf(stderr, "sas: voice %u key off (envelope 0x%X)\n", psp_arg(1), v->env);
    v->env_state = ENV_RELEASE;
    if (!v->release_rate) v->release_rate = 0x40000000 / 256;
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_SetPause(void) {
    uint32_t mask = psp_arg(1);
    int pause = (int)psp_arg(2);
    for (int i = 0; i < SAS_VOICES; i++)
        if (mask & (1u << i)) g_voice[i].paused = pause;
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_GetPauseFlag(void) {
    uint32_t f = 0;
    for (int i = 0; i < SAS_VOICES; i++) if (g_voice[i].paused) f |= 1u << i;
    psp_ret(f);
}

static void hle_GetEndFlag(void) {

    uint32_t f = 0;
    for (int i = 0; i < SAS_VOICES; i++) if (!g_voice[i].playing) f |= 1u << i;
    psp_ret(f);
}

static void hle_GetEnvelopeHeight(void) {
    sas_voice *v = voice_arg();
    psp_ret(v ? (uint32_t)v->env : 0);
}

static void hle_GetAllEnvelopeHeights(void) {
    uint32_t out = psp_arg(1);
    if (out) for (int i = 0; i < SAS_VOICES; i++) psp_write32(out + (uint32_t)i * 4, (uint32_t)g_voice[i].env);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_GetOutputmode(void) { psp_ret(g_output_mode); }

static int32_t g_gain_q16 = 65536;
void psp_sas_set_gain(float g) {
    if (g < 0.0f) g = 0.0f;
    if (g > 1.0f) g = 1.0f;
    g_gain_q16 = (int32_t)(g * 65536.0f + 0.5f);
}

static void mix_to_guest(uint32_t out_addr, int add) {
    int32_t l[SAS_MAX_GRAIN], r[SAS_MAX_GRAIN];
    uint32_t n = g_grain;
    uint32_t song = 0, song_size = 0;
    const int has_song = g_song_begin && g_song_begin(&song, &song_size) && song_size;
    render(l, r, n, song, has_song ? song_size : 0);
    if (g_gain_q16 != 65536)
        for (uint32_t i = 0; i < n; i++) {
            l[i] = (int32_t)(((int64_t)l[i] * g_gain_q16) >> 16);
            r[i] = (int32_t)(((int64_t)r[i] * g_gain_q16) >> 16);
        }
    if (has_song) g_song_mix(l, r, g_notes_l, g_notes_r, n);

    for (uint32_t i = 0; i < n; i++) {
        int32_t sl = clamp16(l[i]), sr = clamp16(r[i]);
        if (add) {
            sl = clamp16(sl + (int16_t)psp_read16(out_addr + i * 4));
            sr = clamp16(sr + (int16_t)psp_read16(out_addr + i * 4 + 2));
        }
        psp_write16(out_addr + i * 4,     (uint16_t)(int16_t)sl);
        psp_write16(out_addr + i * 4 + 2, (uint16_t)(int16_t)sr);
        if (sl || sr) g_samples_nonzero++;
    }
    g_frames_rendered++;
}

static void hle_Core(void) {
    uint32_t out = psp_arg(1);
    if (out) mix_to_guest(out, 0);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_CoreWithMix(void) {
    uint32_t out = psp_arg(1);
    if (out) mix_to_guest(out, 1);
    psp_ret(SCE_KERNEL_ERROR_OK);
}

static void hle_accept(void) { psp_ret(SCE_KERNEL_ERROR_OK); }

void psp_sas_register(void) {
    psp_hle_register(0x42778A9F, "sceSasCore", "__sceSasInit",              hle_Init);
    psp_hle_register(0x99944089, "sceSasCore", "__sceSasSetVoice",          hle_SetVoice);
    psp_hle_register(0xAD84D37F, "sceSasCore", "__sceSasSetPitch",          hle_SetPitch);
    psp_hle_register(0x440CA7D8, "sceSasCore", "__sceSasSetVolume",         hle_SetVolume);
    psp_hle_register(0x019B25EB, "sceSasCore", "__sceSasSetADSR",           hle_SetADSR);
    psp_hle_register(0x9EC3676A, "sceSasCore", "__sceSasSetADSRmode",       hle_SetADSRmode);
    psp_hle_register(0xCBCD4F79, "sceSasCore", "__sceSasSetSimpleADSR",     hle_SetSimpleADSR);
    psp_hle_register(0x5F9529F6, "sceSasCore", "__sceSasSetSL",             hle_SetSL);
    psp_hle_register(0x76F01ACA, "sceSasCore", "__sceSasSetKeyOn",          hle_SetKeyOn);
    psp_hle_register(0xA0CF2FA4, "sceSasCore", "__sceSasSetKeyOff",         hle_SetKeyOff);
    psp_hle_register(0xA3589D81, "sceSasCore", "__sceSasCore",              hle_Core);
    psp_hle_register(0x50A14DFC, "sceSasCore", "__sceSasCoreWithMix",       hle_CoreWithMix);
    psp_hle_register(0x68A46B95, "sceSasCore", "__sceSasGetEndFlag",        hle_GetEndFlag);
    psp_hle_register(0x787D04D5, "sceSasCore", "__sceSasSetPause",          hle_SetPause);
    psp_hle_register(0x2C8E6AB3, "sceSasCore", "__sceSasGetPauseFlag",      hle_GetPauseFlag);
    psp_hle_register(0x74AE582A, "sceSasCore", "__sceSasGetEnvelopeHeight", hle_GetEnvelopeHeight);
    psp_hle_register(0x07F58C24, "sceSasCore", "__sceSasGetAllEnvelopeHeights", hle_GetAllEnvelopeHeights);
    psp_hle_register(0xE175EF66, "sceSasCore", "__sceSasGetOutputmode",     hle_GetOutputmode);
    psp_hle_register(0xB7660A23, "sceSasCore", "__sceSasSetNoise",          hle_accept);
    psp_hle_register(0x33D4AB37, "sceSasCore", "__sceSasRevType",           hle_accept);
    psp_hle_register(0x267A6DD2, "sceSasCore", "__sceSasRevParam",          hle_accept);
    psp_hle_register(0xD5A229C9, "sceSasCore", "__sceSasRevEVOL",           hle_accept);
    psp_hle_register(0xF983B186, "sceSasCore", "__sceSasRevVON",            hle_accept);
}
