
#include "analyze.h"
#include "decode.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint32_t *v; int n, cap; } u32list;

static int u32_push(u32list *l, uint32_t x) {
    if (l->n == l->cap) {
        int cap = l->cap ? l->cap * 2 : 256;
        uint32_t *v = (uint32_t *)realloc(l->v, (size_t)cap * sizeof *v);
        if (!v) return -1;
        l->v = v;
        l->cap = cap;
    }
    l->v[l->n++] = x;
    return 0;
}

static int u32_contains(const u32list *l, uint32_t x) {
    for (int i = 0; i < l->n; i++) if (l->v[i] == x) return 1;
    return 0;
}

#define SEEN_CODE  0x01
#define SEEN_ENTRY 0x02

static uint32_t word_index(const a_analysis *an, uint32_t addr) {
    return (addr - an->base) >> 2;
}

int a_in_range(const a_analysis *an, uint32_t addr) {
    return addr >= an->base && addr < an->base + an->size && (addr & 3) == 0;
}

static int is_import_stub(const a_analysis *an, uint32_t addr) {
    return an->stub_size && addr >= an->stub_addr &&
           addr < an->stub_addr + an->stub_size;
}

static uint32_t fetch(const a_analysis *an, uint32_t addr) {
    const uint8_t *p = an->code + (addr - an->base);
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

typedef struct {
    a_analysis *an;
    uint8_t    *seen;

    uint8_t    *entry_map;

    uint32_t   *owner;
    uint32_t    cur_owner;
    u32list    *func_queue;
    u32list    *imports;
    u32list    *indirects;

    u32list    *cross;
} walk_ctx;

static int is_known_entry(const walk_ctx *c, uint32_t addr) {
    if (!a_in_range(c->an, addr)) return 0;
    return c->entry_map[word_index(c->an, addr)] != 0;
}

static void note_call(walk_ctx *c, uint32_t target) {
    if (is_import_stub(c->an, target)) {
        if (!u32_contains(c->imports, target)) u32_push(c->imports, target);
        return;
    }
    if (!a_in_range(c->an, target)) return;
    u32_push(c->func_queue, target);
}

static int trace_function(walk_ctx *c, uint32_t entry, a_func *out) {
    a_analysis *an = c->an;
    if (!a_in_range(an, entry)) return -1;

    u32list blocks = { 0 };
    if (u32_push(&blocks, entry) != 0) return -1;

    uint32_t end = entry;
    uint32_t lo  = entry;
    uint32_t insns = 0;
    unsigned has_return = 0, has_indirect = 0, has_vfpu = 0;

    while (blocks.n) {
        uint32_t a = blocks.v[--blocks.n];

        while (a_in_range(an, a)) {
            uint32_t idx = word_index(an, a);
            if (c->seen[idx] & SEEN_CODE) break;

            if (a != entry && is_known_entry(c, a)) break;

            a_insn in;
            a_decode(fetch(an, a), a, &in);
            c->seen[idx] |= SEEN_CODE;
            c->owner[idx] = c->cur_owner;
            insns++;
            an->insns++;
            if (a + 4 > end) end = a + 4;
            if (a < lo) lo = a;

            if (in.op == A_INVALID) {

                an->invalid++;
                break;
            }
            if (in.op == A_VFPU_UNKNOWN) { an->vfpu++; has_vfpu = 1; }

            if (in.has_delay_slot) {
                uint32_t d = a + 4;
                if (a_in_range(an, d)) {
                    uint32_t didx = word_index(an, d);
                    if (!(c->seen[didx] & SEEN_CODE)) {
                        a_insn din;
                        a_decode(fetch(an, d), d, &din);
                        c->seen[didx] |= SEEN_CODE;
                        c->owner[didx] = c->cur_owner;
                        insns++;
                        an->insns++;
                        if (din.op == A_VFPU_UNKNOWN) { an->vfpu++; has_vfpu = 1; }
                        if (din.op == A_INVALID) an->invalid++;
                    }
                    if (d + 4 > end) end = d + 4;
                    if (d < lo) lo = d;
                }
            }

            if (in.has_target && !in.is_indirect && is_import_stub(an, in.target)) {
                if (!u32_contains(c->imports, in.target))
                    u32_push(c->imports, in.target);
            }

            if (in.is_call) {

                if (in.has_target && !in.is_indirect) note_call(c, in.target);
                else if (in.is_indirect) has_indirect = 1;
                a += 8;
                continue;
            }

            if (in.is_return) { has_return = 1; break; }

            if (in.is_indirect) {

                has_indirect = 1;
                if (!u32_contains(c->indirects, a)) u32_push(c->indirects, a);
                break;
            }

            if (in.is_branch) {

                if (in.has_target && a_in_range(an, in.target)) {
                    uint32_t ti = word_index(an, in.target);
                    if ((c->seen[ti] & SEEN_CODE) && !c->entry_map[ti]) {

                        u32_push(c->cross, in.target);
                    } else {
                        u32_push(&blocks, in.target);
                    }
                }
                a += 8;
                continue;
            }

            if (in.is_jump) {

                if (in.has_target && a_in_range(an, in.target)) {
                    uint32_t bi = word_index(an, in.target);
                    if (in.target <= a && a != entry && !is_known_entry(c, in.target)) {

                        if ((c->seen[bi] & SEEN_CODE) && !c->entry_map[bi])
                            u32_push(c->cross, in.target);
                        else
                            u32_push(&blocks, in.target);
                    } else {
                        uint32_t ti = word_index(an, in.target);
                        if (!c->entry_map[ti]) {
                            c->entry_map[ti] = 1;
                            u32_push(c->func_queue, in.target);
                        }
                    }
                }
                break;
            }

            a += 4;
        }
    }

    free(blocks.v);

    if (!insns) return -1;

    memset(out, 0, sizeof *out);
    out->addr = entry;
    out->start = lo;
    out->end = end;
    out->insns = insns;
    out->has_return = has_return;
    out->has_indirect = has_indirect;
    out->has_vfpu = has_vfpu;
    return 0;
}

static uint32_t image_read32(const a_analysis *an, uint32_t addr) {
    if (!an->image) return 0;
    if (addr < an->image_base || addr + 4 > an->image_base + an->image_size) return 0;
    const uint8_t *p = an->image + (addr - an->image_base);
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

#define JT_WINDOW 24
#define JT_MAX_ENTRIES 512

static int resolve_jump_table(a_analysis *an, uint32_t site, u32list *out) {
    if (!an->image) return 0;

    a_insn jr;
    a_decode(fetch(an, site), site, &jr);
    const uint8_t target_reg = jr.rs;

    uint32_t lw_addr = 0;
    a_insn lw;
    memset(&lw, 0, sizeof lw);
    for (int i = 1; i <= JT_WINDOW; i++) {
        uint32_t a = site - (uint32_t)i * 4;
        if (!a_in_range(an, a)) break;
        a_insn in;
        a_decode(fetch(an, a), a, &in);
        if (in.op == A_LW && in.rt == target_reg) { lw = in; lw_addr = a; break; }
        if (in.op == A_ADDIU && in.rt == target_reg) return 0;
    }
    if (!lw_addr) return 0;

    uint8_t cand[2];
    int ncand = 0;
    for (int i = 1; i <= JT_WINDOW && ncand == 0; i++) {
        uint32_t a = lw_addr - (uint32_t)i * 4;
        if (!a_in_range(an, a)) break;
        a_insn in;
        a_decode(fetch(an, a), a, &in);
        if (in.op == A_ADDU && in.rd == lw.rs) {
            cand[0] = in.rs;
            cand[1] = in.rt;
            ncand = 2;
        }
    }
    if (!ncand) return 0;

    uint32_t table = 0;
    int found = 0;
    for (int k = 0; k < 2 && !found; k++) {
        uint8_t reg = cand[k];
        for (int i = 1; i <= JT_WINDOW && !found; i++) {
            uint32_t a = lw_addr - (uint32_t)i * 4;
            if (!a_in_range(an, a)) break;
            a_insn ai;
            a_decode(fetch(an, a), a, &ai);
            if (ai.op != A_ADDIU || ai.rt != reg) continue;

            for (int j = 1; j <= JT_WINDOW; j++) {
                uint32_t b = a - (uint32_t)j * 4;
                if (!a_in_range(an, b)) break;
                a_insn li;
                a_decode(fetch(an, b), b, &li);
                if (li.op == A_LUI && li.rt == ai.rs) {
                    table = ((uint32_t)li.imm << 16) + (uint32_t)ai.imm
                          + (uint32_t)lw.imm;
                    found = 1;
                    break;
                }
            }
        }
    }
    if (!found) return 0;

    uint32_t limit = JT_MAX_ENTRIES;
    for (int i = 1; i <= JT_WINDOW * 2; i++) {
        uint32_t a = site - (uint32_t)i * 4;
        if (!a_in_range(an, a)) break;
        a_insn in;
        a_decode(fetch(an, a), a, &in);
        if (in.op == A_SLTIU && in.imm > 0 && (uint32_t)in.imm <= JT_MAX_ENTRIES) {
            limit = (uint32_t)in.imm;
            break;
        }
    }

    int taken = 0;
    for (uint32_t i = 0; i < limit; i++) {
        uint32_t entry = image_read32(an, table + i * 4);
        if (!a_in_range(an, entry)) break;

        a_insn probe;
        if (!a_decode(fetch(an, entry), entry, &probe) || probe.op == A_INVALID) break;

        u32_push(out, entry);
        taken++;
    }

    if (taken < 2) {
        out->n -= taken;
        return 0;
    }
    return taken;
}

static int cmp_func(const void *a, const void *b) {
    uint32_t x = ((const a_func *)a)->addr, y = ((const a_func *)b)->addr;
    return (x > y) - (x < y);
}

int a_discover(a_analysis *an, const uint32_t *seeds, int nseeds) {
    an->funcs = NULL; an->nfuncs = 0;
    an->imports = NULL; an->nimports = 0;
    an->indirects = NULL; an->nindirects = 0;
    an->insns = an->vfpu = an->invalid = 0;
    an->ntables = an->ntable_targets = 0;
    an->bytes_reached = 0;

    if (!an->text_size && an->stub_addr && an->stub_size)
        an->text_size = an->stub_addr + an->stub_size - an->base;

    const uint32_t nwords = an->size >> 2;
    uint8_t *seen = (uint8_t *)calloc(nwords ? nwords : 1, 1);
    if (!seen) return -1;

    uint8_t *entry_map = (uint8_t *)calloc(nwords ? nwords : 1, 1);
    if (!entry_map) { free(seen); return -1; }

    uint32_t *owner = (uint32_t *)malloc((nwords ? nwords : 1) * sizeof *owner);
    if (!owner) { free(seen); free(entry_map); return -1; }
    for (uint32_t i = 0; i < nwords; i++) owner[i] = A_NO_OWNER;

    u32list queue = { 0 }, imports = { 0 }, indirects = { 0 }, cross = { 0 };
    walk_ctx ctx = { an, seen, entry_map, owner, A_NO_OWNER,
                     &queue, &imports, &indirects, &cross };

    for (int i = 0; i < nseeds; i++) {
        if (!a_in_range(an, seeds[i])) continue;
        entry_map[word_index(an, seeds[i])] = 1;
        u32_push(&queue, seeds[i]);
    }

    if (an->scan_calls) {

        uint32_t sbase = an->scan_size ? an->scan_base : an->base;
        uint32_t ssize = an->scan_size ? an->scan_size : an->size;
        for (uint32_t off = 0; off + 4 <= ssize; off += 4) {
            uint32_t a = sbase + off;
            if (!a_in_range(an, a)) continue;
            a_insn in;
            a_decode(fetch(an, a), a, &in);
            if (in.op != A_JAL || !in.has_target) continue;
            if (!a_in_range(an, in.target) || is_import_stub(an, in.target)) continue;

            uint32_t ti = word_index(an, in.target);
            if (entry_map[ti]) continue;
            entry_map[ti] = 1;
            u32_push(&queue, in.target);
        }
    }

    a_func *funcs = NULL;
    int nfuncs = 0, cap = 0;

    for (int round = 0; round < 8; round++) {
    if (round > 0) {
        if (!an->image && !cross.n && !indirects.n) break;
        u32list targets = { 0 };
        for (int i = 0; i < indirects.n; i++) {
            int n = resolve_jump_table(an, indirects.v[i], &targets);
            if (n > 0) { an->ntables++; an->ntable_targets += n; }
        }
        for (int i = 0; i < cross.n; i++) u32_push(&targets, cross.v[i]);
        cross.n = 0;
        indirects.n = 0;
        int added = 0;
        for (int i = 0; i < targets.n; i++) {
            uint32_t t = targets.v[i];
            if (!a_in_range(an, t)) continue;
            uint32_t ti = word_index(an, t);
            if (entry_map[ti]) continue;
            entry_map[ti] = 1;
            added++;
        }
        free(targets.v);
        if (!added) break;

        memset(seen, 0, nwords);
        for (uint32_t i = 0; i < nwords; i++) owner[i] = A_NO_OWNER;
        an->insns = an->vfpu = an->invalid = 0;
        nfuncs = 0;

        for (uint32_t i = 0; i < nwords; i++)
            if (entry_map[i]) u32_push(&queue, an->base + i * 4);
        if (!queue.n) break;
    }

    while (queue.n) {
        uint32_t entry = queue.v[--queue.n];
        if (!a_in_range(an, entry)) continue;

        uint32_t idx = word_index(an, entry);
        if (seen[idx] & SEEN_ENTRY) continue;
        seen[idx] |= SEEN_ENTRY;

        a_func f;
        ctx.cur_owner = entry;
        if (trace_function(&ctx, entry, &f) != 0) continue;

        if (nfuncs == cap) {
            int ncap = cap ? cap * 2 : 512;
            a_func *nf = (a_func *)realloc(funcs, (size_t)ncap * sizeof *nf);
            if (!nf) break;
            funcs = nf;
            cap = ncap;
        }
        funcs[nfuncs++] = f;
    }
    }

    for (uint32_t i = 0; i < nwords; i++)
        if (seen[i] & SEEN_CODE) an->bytes_reached += 4;

    qsort(funcs, (size_t)nfuncs, sizeof *funcs, cmp_func);

    an->funcs = funcs;
    an->nfuncs = nfuncs;
    an->imports = imports.v;
    an->nimports = imports.n;
    an->indirects = indirects.v;
    an->nindirects = indirects.n;

    an->owner = owner;
    an->nwords = nwords;

    free(cross.v);
    free(queue.v);
    free(seen);
    free(entry_map);
    return 0;
}

int a_scan_data_pointers(const a_analysis *an,
                         const uint8_t *region, uint32_t region_len,
                         uint32_t *out, int max) {
    int found = 0;

    for (uint32_t off = 0; off + 4 <= region_len; off += 4) {
        uint32_t v = (uint32_t)region[off] | ((uint32_t)region[off + 1] << 8) |
                     ((uint32_t)region[off + 2] << 16) | ((uint32_t)region[off + 3] << 24);

        if (!a_in_range(an, v)) continue;

        a_insn in;
        if (!a_decode(fetch(an, v), v, &in) || in.op == A_INVALID) continue;

        if (found < max) out[found] = v;
        found++;
    }
    return found;
}

#define CP_WINDOW 32

static int writes_reg(const a_insn *in, uint8_t r) {
    switch (in->op) {
    case A_ADDI: case A_ADDIU: case A_SLTI: case A_SLTIU: case A_ANDI:
    case A_ORI: case A_XORI: case A_LUI:
    case A_LB: case A_LH: case A_LWL: case A_LW: case A_LBU: case A_LHU:
    case A_LWR: case A_LL: case A_SC: case A_MFC1: case A_CFC1: case A_MFV:
    case A_MFVC: case A_EXT: case A_INS:
        return in->rt == r;
    case A_JAL: case A_BLTZAL: case A_BGEZAL: case A_BLTZALL: case A_BGEZALL:
        return r == PSP_RA_INDEX;
    default:
        return in->fmt == F_RD_RS_RT || in->fmt == F_RD_RT_SA ||
               in->fmt == F_RD_RT_RS || in->fmt == F_RD_RS ||
               in->fmt == F_RD_RT || in->fmt == F_RD ||
               in->fmt == F_RD_RS_RT_SA
               ? in->rd == r : 0;
    }
}

int a_scan_code_pointers(const a_analysis *an, uint32_t *out, int max) {
    uint32_t sbase = an->scan_size ? an->scan_base : an->base;
    uint32_t ssize = an->scan_size ? an->scan_size : an->size;
    int found = 0;

    for (uint32_t off = 0; off + 4 <= ssize; off += 4) {
        uint32_t a = sbase + off;
        if (!a_in_range(an, a)) continue;
        a_insn lui;
        a_decode(fetch(an, a), a, &lui);
        if (lui.op != A_LUI || lui.rt == 0) continue;
        const uint8_t r = lui.rt;
        const uint32_t hi = (uint32_t)lui.imm << 16;

        int stop_after = -1;
        int past = 0;
        uint32_t base = 0;
        int likely_slot = -1;
        for (int i = 1; i <= CP_WINDOW; i++) {
            uint32_t b = a + (uint32_t)i * 4;
            if (!a_in_range(an, b)) break;
            a_insn in;
            a_decode(fetch(an, b), b, &in);
            if (in.op == A_INVALID) break;

            if (past) {
                if (in.op == A_ADDIU && in.rs == r && in.rt == r) {
                    uint32_t t = hi + (uint32_t)in.imm;
                    if (t >= sbase && t < sbase + ssize && (t & 3) == 0 && !is_import_stub(an, t)) {
                        const uint32_t w = fetch(an, t);
                        if ((w >> 16) == 0x27BDu && (w & 0x8000u)) {
                            if (found < max) out[found] = t;
                            found++;
                        }
                    }
                    continue;
                }
                if (writes_reg(&in, r)) break;
                continue;
            }

            if (base && likely_slot == i && in.op == A_ADDIU && in.rs == r && in.rt == r) {
                uint32_t t = base + (uint32_t)in.imm;
                if (t >= sbase && t < sbase + ssize && (t & 3) == 0 && !is_import_stub(an, t)) {
                    a_insn probe;
                    if (a_decode(fetch(an, t), t, &probe) && probe.op != A_INVALID) {
                        if (found < max) out[found] = t;
                        found++;
                    }
                }
                continue;
            }
            if (in.is_branch && in.is_likely) likely_slot = i + 1;

            if ((in.op == A_ADDIU || in.op == A_ORI) && in.rs == r) {
                uint32_t t = in.op == A_ADDIU ? hi + (uint32_t)in.imm
                                              : hi | ((uint32_t)in.imm & 0xFFFFu);
                if (t >= sbase && t < sbase + ssize && (t & 3) == 0 &&
                    !is_import_stub(an, t)) {
                    a_insn probe;
                    if (a_decode(fetch(an, t), t, &probe) && probe.op != A_INVALID) {
                        if (found < max) out[found] = t;
                        found++;
                        if (in.rt == r && in.op == A_ADDIU && !base) { base = t; continue; }
                    }
                }
            }
            if (writes_reg(&in, r)) break;
            if (stop_after == i) { past = 1; continue; }
            if (in.is_jump || in.is_return || (in.is_indirect && !in.is_call))
                stop_after = i + 1;
        }
    }
    return found;
}

void a_analysis_free(a_analysis *an) {
    free(an->funcs);
    free(an->imports);
    free(an->indirects);
    free(an->owner);
    an->funcs = NULL;
    an->imports = NULL;
    an->indirects = NULL;
    an->owner = NULL;
    an->nfuncs = an->nimports = an->nindirects = 0;
}
