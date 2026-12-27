// re_analyze.c - runs every pass over one file and records what each one did.
// Module: feature (C11).
// Owns: the pass order, the per pass timing, and the shared context's contents.
// Depends: re_analyze, re_pe, re_code, re_func, re_seeds, re_xref, re_jtable,
//           re_strings, re_regions, re_stack, re_flirt, re_clock.
#include "features/analysis/re_analyze.h"

#include "features/analysis/re_alt.h"
#include "features/analysis/re_deep.h"
#include "features/code/re_func.h"
#include "features/code/re_seeds.h"
#include "features/data/re_vtable.h"
#include "features/golang/re_go_wire.h"
#include "features/pdb/re_symname.h"
#include "features/pe/re_format.h"
#include "features/stub/re_stub.h"
#include "utils/sys/re_err.h"
#include "utils/sys/re_time.h"

static const char *const kPassNames[RE_PASS_COUNT] = {
    "format",  "functions", "symbols", "xrefs", "jtables", "strings",
    "regions", "stack",     "flirt",   "names", "score",
};

// The record for one pass, created before it runs so that a pass which cannot run
// still has somewhere to say so. Recorded first and filled in after, because a pass
// that returns early has not run and its slot must say that rather than be absent.
static re_pass_stat_t *begin_pass(re_analysis_t *an, re_arena_t *a, re_pass_t pass) {
    re_pass_stat_t st;
    st.pass = pass;
    st.ms = 0;
    st.count = 0;
    st.ran = false;
    st.skip = RE_PASS_RAISED_NONE;
    st.partial = false;
    RE_VEC_PUSH(&an->passes, a, st);
    return RE_VEC_PTR(&an->passes, re_pass_stat_t, RE_VEC_LEN(&an->passes) - 1);
}

// Time one pass. The start is taken before the body and the end after, so a pass
// that is skipped costs only the call, which is what makes a zero mean "did no
// work" rather than "was not measured".
static uint64_t elapsed_since(uint64_t t0) {
    uint64_t t1 = re_clock_ms();
    return t1 >= t0 ? t1 - t0 : 0;
}

// Ran and found nothing is not the same as could not run. A clean driver with no jump
// tables in it is a real result, and reporting that as a skip would put a "nothing to
// analyse" next to a pass that did its job and correctly came back empty. So a pass
// that ran leaves count at whatever it found, including zero, and only a pass that
// bailed before it started records a skip.
static void finished(re_pass_stat_t *st) {
    st->ran = true;
}

static void run_format(re_analysis_t *an, re_pass_stat_t *st) {
    bool elf = an->image.kind == RE_IMAGE_ELF64;
    st->count = elf ? re_image_n_sec(&an->image) : an->pe.n_sec;
    st->ran = true;
    if (!an->pe.valid && !elf)
        st->skip = RE_PASS_SKIP_UNSUPPORTED;
}

static void run_funcs(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    if (!an->has_pe && an->image.kind != RE_IMAGE_ELF64) {
        st->skip = RE_PASS_SKIP_UNSUPPORTED;
        return;
    }
    if (!an->has_code) {
        st->skip = RE_PASS_SKIP_NO_DECODER;
        return;
    }
    re_func_scan(&an->code, a, &an->scan);
    st->count = RE_VEC_LEN(&an->scan.funcs);
    st->partial = an->scan.truncated || (an->code.lim.deep && an->scan.partial);
    finished(st);
}

size_t re_symbols_apply(re_fscan_t *scan, const re_vec_t *syms) {
    size_t named = 0;
    for (size_t i = 0; i < RE_VEC_LEN(syms); i++) {
        const re_gosym_t *g = RE_VEC_PTR(syms, re_gosym_t, i);
        re_func_t *f;
        long idx;
        if (g->name.n == 0)
            continue;
        idx = re_func_index_of(scan, g->va);
        if (idx < 0)
            continue;
        f = RE_VEC_PTR(&scan->funcs, re_func_t, (size_t)idx);
        // The name belongs to a function that starts exactly here, and a function the
        // image already names keeps that name: a table is evidence, and evidence does not
        // overrule a statement the file makes about itself. The one exception is a name
        // the walker inferred from a structure - a dispatch slot, an import thunk - which
        // a table the image states is allowed to replace, because a statement beats an
        // inference about a pointer.
        if (f->va != g->va)
            continue;
        if (f->name.n && !re_name_is_seed(f->module))
            continue;
        f->name = g->name;
        f->module = re_str("go");
        named++;
    }
    return named;
}

static bool open_go(re_analysis_t *an, re_arena_t *a, uint64_t *hi) {
    re_go_t opened;
    uint64_t lo = 0;
    uint64_t entry = an->image.entry_va;
    re_code_window(&an->code, &lo, hi);
    if (!entry && an->has_pe)
        entry = an->pe.image_base + an->pe.entry_rva;
    if (an->image.kind != RE_IMAGE_NONE &&
        re_go_wire_open(&an->image, lo, *hi, entry, a, &opened)) {
        an->gosyms = opened.syms;
        an->go = opened.info;
        return true;
    }
    return re_gopath_scan(an->file.whole, lo, *hi, entry, a, &an->gosyms, &an->go);
}

// The image's own function table, when it has one. A Go binary states the name of every
// function it contains, which is a stronger claim than any pattern and can disagree with
// neither the image nor the walk, so it is applied before the signature pass and the
// signature pass then leaves those functions alone. The table states its addresses
// relative to the start of the code and must contain the entry point, so the window and
// the entry come from the format layer and the walk rather than from a guess.
static void run_symbols(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    uint64_t hi = 0;
    size_t go_named;
    re_vec_init(&an->gosyms, sizeof(re_gosym_t));
    an->sym_named = 0;
    memset(&an->go, 0, sizeof(an->go));
    if (!an->has_pe && an->image.kind != RE_IMAGE_ELF64) {
        st->skip = RE_PASS_SKIP_UNSUPPORTED;
        return;
    }
    if (!an->has_code) {
        st->skip = RE_PASS_SKIP_NO_DECODER;
        return;
    }
    an->sym_named = re_symname_apply(&an->image, an->path.p, &an->scan, a);
    st->count = an->sym_named;
    if (!open_go(an, a, &hi)) {
        st->skip = RE_PASS_SKIP_EMPTY;
        if (an->sym_named) {
            st->skip = RE_PASS_RAISED_NONE;
            finished(st);
        }
        return;
    }
    re_go_seed(&an->scan, &an->gosyms, hi, a);
    go_named = re_symbols_apply(&an->scan, &an->gosyms);
    an->sym_named += go_named;
    st->count = an->sym_named;
    finished(st);
    // The table usually lists more functions than the walk recovered, because a Go
    // binary reaches far more of its own code than a call graph from the entry point
    // shows. Saying so is the honest report: the names that were applied are real, and
    // the pass did not cover the whole table.
    st->partial = an->go.n_named > go_named;
}

static void run_xrefs(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    if (!RE_VEC_LEN(&an->scan.funcs)) {
        st->skip = st->ran ? RE_PASS_SKIP_EMPTY : RE_PASS_SKIP_UNSUPPORTED;
        if (st->ran)
            return;
        st->skip = RE_PASS_SKIP_UNSUPPORTED;
        return;
    }
    // Through the image, so an ELF gets its import and symbol names too.
    re_xref_build_image(&an->code, &an->scan, &an->image, a, &an->xs);
    st->count = RE_VEC_LEN(&an->xs.fwd);
    st->ran = true;
    if (an->xs.n_indirect)
        st->partial = true; // some transfers had no resolvable target
}

static void run_jtables(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    if (!an->has_code) {
        st->skip = RE_PASS_SKIP_NO_DECODER;
        return;
    }
    re_vec_init(&an->jtables, sizeof(re_jtable_t));
    re_jtable_scan(&an->code, &an->scan, a, &an->jtables);
    st->count = RE_VEC_LEN(&an->jtables);
    finished(st);
}

static void run_strings(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    re_strings_init(&an->strs);
    re_strings_scan(an->file.whole, 4, re_lim_size(an->code.lim.str_hits), a, &an->strs);
    re_strings_devices(an->file.whole, 1024, a, &an->strs);
    re_strings_pdb(an->file.whole, a, &an->strs);
    st->count = RE_VEC_LEN(&an->strs.hits);
    finished(st);
}

static void run_regions(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    // Classification reads bytes, it does not decode. It does translate virtual
    // addresses through the code context, so an unbound context (pe == NULL) is a
    // skip. That is the NULL re_pe_rva2off hit when analyze opened an x86 image.
    if (!an->has_pe || !re_code_pe(&an->code)) {
        st->skip = RE_PASS_SKIP_UNSUPPORTED;
        return;
    }
    bool truncated = false;
    re_vec_init(&an->regions, sizeof(re_region_t));
    re_region_scan(&an->code, &an->scan, &an->xs, &an->pe, 4096, &an->regions, &truncated, a);
    st->count = RE_VEC_LEN(&an->regions);
    st->partial = truncated;
    finished(st);
}

// The naming pass runs after the signatures, so a class name never overwrites
// one the image or a signature stated first, and before the scoreboard, so the
// devirtualised calls it recovered are part of what the scoreboard measures.
static void run_names(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    re_vset_t vs;
    if (!an->has_code || !RE_VEC_LEN(&an->scan.funcs)) {
        st->skip = RE_PASS_SKIP_NO_DECODER;
        return;
    }
    {
        const re_pe_t *pe = re_image_pe(&an->image);
        if (!pe)
            pe = an->has_pe ? &an->pe : NULL;
        if (!pe) {
            st->skip = RE_PASS_SKIP_UNSUPPORTED;
            return;
        }
        re_vtable_scan(pe, &an->code, a, &vs);
        re_names_apply(pe, &an->code, &an->scan, &vs, a, &an->names);
    }
    st->count = an->names.n_slots + an->names.n_vcalls + an->names.n_scopes;
    st->ran = true;
    // A recovery pass that found no tables and no EH metadata did nothing wrong:
    // a plain C binary has none. Partial is reserved for work the pass saw and
    // did not finish, which the caps can cause, so they are checked here.
    st->partial = an->names.n_slots >= RE_NAMES_MAX_SLOTS;
}

// The scoreboard runs last because it measures what the other passes produced.
// Its count is the composite as a whole percent, because a pass stat carries one
// number and the fractional part of a quality figure is not worth a second field.
static void run_score(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    if (!an->has_code) {
        st->skip = RE_PASS_SKIP_NO_DECODER;
        return;
    }
    re_score_run(&an->pe, &an->code, &an->scan, &an->xs, &an->jtables, &an->names, a, &an->score);
    st->count = (uint64_t)(an->score.score + 0.5);
    finished(st);
}

// The stack pass is the one that cannot be summarised by a single count, because its
// result is per function. The entry tier measures a bounded sample so the cost of a
// 150,000 function image is reported rather than incurred; the deep tier does them all.

static void run_stack(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    size_t n = RE_VEC_LEN(&an->scan.funcs);
    if (!n) {
        st->skip = RE_PASS_SKIP_EMPTY;
        return;
    }
    size_t cap = re_lim_size(an->code.lim.stack_sample);
    size_t take = n < cap ? n : cap;
    for (size_t i = 0; i < take; i++) {
        re_stack_t s;
        re_stack_analyze(&an->code, RE_VEC_PTR(&an->scan.funcs, re_func_t, i), a, &s);
    }
    st->count = take;
    st->ran = true;
    if (take < n)
        st->partial = true; // sampled, so the total image was not covered
}

// The pass loads the built in set, indexes it, and names functions. Its count is how
// many functions it named rather than how many patterns it holds, because a database
// that holds two hundred patterns and names nothing has not done anything, and the
// old count reported that as success.
static void run_flirt(re_analysis_t *an, re_arena_t *a, re_pass_stat_t *st) {
    re_vec_init(&an->sigs, sizeof(re_sig_t));
    an->sigstat.before = 0;
    an->sigstat.loaded = 0;
    an->sigstat.rejected = 0;
    an->sigstat.skipped = 0;
    // The pass loads the built in set only, so what the set holds is what it counts
    // as the database the later passes had available.
    an->sigstat.before = re_flirt_builtin(a, an->image.machine, &an->sigs);
    re_sigdb_build(a, &an->sigs, &an->sigdb);
    if (!an->has_code) {
        st->skip = RE_PASS_SKIP_NO_DECODER;
        st->count = RE_VEC_LEN(&an->sigs);
        return;
    }
    an->named = re_flirt_name_all(&an->sigdb, &an->code, &an->scan);
    an->named += re_stub_name_all(&an->code, &an->scan, a);
    st->count = an->named;
    finished(st);
}

void re_analysis_init(re_analysis_t *an, re_arena_t *a) {
    memset(an, 0, sizeof(*an));
    an->arena = a;
    re_vec_init(&an->passes, sizeof(re_pass_stat_t));
    re_vec_init(&an->jtables, sizeof(re_jtable_t));
    re_vec_init(&an->regions, sizeof(re_region_t));
    re_vec_init(&an->sigs, sizeof(re_sig_t));
    re_vec_init(&an->gosyms, sizeof(re_gosym_t));
    re_vec_init(&an->notes, sizeof(re_note_t));
    re_vec_init(&an->tables, sizeof(re_algo_hit_t));
    re_strings_init(&an->strs);
}

// The pass table. Each entry says what it needs and what it produces, so the order is
// data rather than a chain of calls: a pass that cannot run records why and the next
// one still gets its turn.
static void run_pass(re_analysis_t *an, re_arena_t *a, re_pass_t pass) {
    re_pass_stat_t *st = begin_pass(an, a, pass);
    uint64_t t0 = re_clock_ms();
    switch (pass) {
        case RE_PASS_FORMAT:
            run_format(an, st);
            break;
        case RE_PASS_FUNCS:
            run_funcs(an, a, st);
            break;
        case RE_PASS_SYMBOLS:
            run_symbols(an, a, st);
            break;
        case RE_PASS_XREFS:
            run_xrefs(an, a, st);
            break;
        case RE_PASS_JTABLES:
            run_jtables(an, a, st);
            break;
        case RE_PASS_STRINGS:
            run_strings(an, a, st);
            break;
        case RE_PASS_REGIONS:
            run_regions(an, a, st);
            break;
        case RE_PASS_STACK:
            run_stack(an, a, st);
            break;
        case RE_PASS_FLIRT:
            run_flirt(an, a, st);
            break;
        case RE_PASS_NAMES:
            run_names(an, a, st);
            break;
        case RE_PASS_SCORE:
            run_score(an, a, st);
            break;
        default:
            st->skip = RE_PASS_SKIP_UNSUPPORTED;
            break;
    }
    st->ms = elapsed_since(t0);
}

// Everything after the bytes are in reach. Closes the file itself when it fails.
static bool open_bound(re_analysis_t *an, re_arena_t *a) {
    {
        re_err_code_t ie = re_image_open(an->file.whole, a, &an->image);
        const re_pe_t *p = re_image_pe(&an->image);
        if (ie == RE_E_NOMEM) {
            re_file_close(&an->file);
            return false;
        }
        if (p) {
            an->pe = *p;
            an->has_pe = p->valid;
        }
        if (an->image.kind != RE_IMAGE_NONE) {
            re_algo_tables(&an->image, a, &an->tables);
            const char *arch = re_disasm_for_machine(an->image.machine);
            const re_disasm_t *dis = arch ? re_disasm_find(arch) : NULL;
            an->has_code = re_code_from_image(&an->code, an->file.whole, &an->image, dis, a);
            if (!an->has_code && dis && an->code.n_code) {
                re_file_close(&an->file);
                return false;
            }
            if (!p) {
                uint64_t lo = 0, hi = an->image.base;
                re_code_window(&an->code, &lo, &hi);
                re_image_fill_pe(&an->image, hi, &an->pe);
            }
        }
    }
    run_pass(an, a, RE_PASS_FORMAT);
    an->ok = true;
    // A finished deep analysis of this exact file replaces the entry tier outright, so
    // every later command reads the database instead of scanning again. A missing,
    // stale or partial database leaves the entry tier in place, unchanged.
    if (an->has_code)
        re_deep_attach(an);
    return true;
}

bool re_analysis_open(re_analysis_t *an, re_arena_t *a, const char *path) {
    re_analysis_init(an, a);
    an->path = re_str(re_arena_strdup(a, path));
    return re_file_open(path, a, &an->file) == RE_OK && open_bound(an, a);
}

bool re_analysis_open_copy(re_analysis_t *an, re_arena_t *a, const char *path) {
    re_analysis_init(an, a);
    an->path = re_str(re_arena_strdup(a, path));
    if (re_file_open(path, a, &an->file) != RE_OK)
        return false;
    re_file_detach(&an->file, a); // no room for a copy leaves it mapped, which still works
    return open_bound(an, a);
}

bool re_analysis_ensure(re_analysis_t *an, re_pass_t last) {
    re_arena_t *a;
    bool ran_funcs = false;
    if (!an || !an->ok || !an->arena || last >= RE_PASS_COUNT)
        return false;
    a = an->arena;
    for (int i = 0; i <= (int)last; i++) {
        if (re_analysis_pass(an, (re_pass_t)i))
            continue;
        run_pass(an, a, (re_pass_t)i);
        if ((re_pass_t)i == RE_PASS_FUNCS)
            ran_funcs = true;
    }
    // Sidecar renames once the function table is first built so GUI / decompiler /
    // live MCP all see the same display names without re-scoring.
    if (ran_funcs && an->has_code && RE_VEC_LEN(&an->scan.funcs) && an->path.n) {
        re_alt_t alt;
        re_alt_init(&alt, a);
        if (re_alt_load(&alt, an->path.p))
            re_alt_apply(&an->scan, &alt);
    }
    return true;
}

void re_analysis_close(re_analysis_t *an) {
    if (an->db) {
        re_db_close(an->db);
        an->db = NULL;
    }
    re_file_close(&an->file);
    an->ok = false;
}

const re_pass_stat_t *re_analysis_pass(const re_analysis_t *an, re_pass_t pass) {
    for (size_t i = 0; i < RE_VEC_LEN(&an->passes); i++) {
        const re_pass_stat_t *st = RE_VEC_PTR(&an->passes, re_pass_stat_t, i);
        if (st->pass == pass)
            return st;
    }
    return NULL;
}

const char *re_analysis_pass_name(re_pass_t pass) {
    return pass < RE_PASS_COUNT ? kPassNames[pass] : "unknown";
}

const char *re_analysis_skip_name(uint8_t skip) {
    switch (skip) {
        case RE_PASS_SKIP_UNSUPPORTED:
            return "not supported for this format";
        case RE_PASS_SKIP_EMPTY:
            return "nothing to analyse";
        case RE_PASS_SKIP_NO_DECODER:
            return "no instruction decoder in this build";
        case RE_PASS_SKIP_LIMIT:
            return "hit the result cap";
        default:
            return "";
    }
}

bool re_analysis_stack_of(re_analysis_t *an, size_t index, re_stack_t *out) {
    if (index >= RE_VEC_LEN(&an->scan.funcs) || !out)
        return false;
    re_stack_analyze(&an->code, RE_VEC_PTR(&an->scan.funcs, re_func_t, index), an->arena, out);
    return true;
}
