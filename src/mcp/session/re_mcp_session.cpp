// re_mcp_session.cpp - a small pool of open analyses shared by every MCP call.
// Module: mcp (C++17).
// Owns: the pool, its locks, the staleness checks, and the one deep pass worker.
// Depends: re_analyze, re_deep, re_db, re_alt, re_stamp. No file stays mapped by a session.
#include "mcp/session/re_mcp_session.h"

#include "features/analysis/re_alt.h"
#include "features/analysis/re_deep.h"
#include "features/db/re_db.h"
#include "utils/mem/re_arena.h"
#include "utils/sys/re_fsave.h"
#include "utils/sys/re_stamp.h"
#include "utils/sys/re_thread.h"
#include "utils/text/re_str.h"
#include "mcp/re_mcp_live.h"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>

namespace {

// Enough for a program and the libraries around it. Memory is the real limit; see trim.
constexpr size_t kSlots = 4;
constexpr size_t kPathMax = RE_FSAVE_PATH;
constexpr size_t kBlock = 1u << 20;

// Two locks, always taken in this order: use, for as long as a command reads the
// analysis, then g_table, briefly, for who has which slot. A slot with no users is
// touched by nobody, so holding g_table alone is enough to close one.
struct Slot {
    char path[kPathMax]; // g_table; empty when the slot was never used
    size_t users;        // g_table; commands holding or waiting for this slot
    uint64_t last;       // g_table; when it was last asked for
    std::mutex use;
    re_arena_t arena; // the rest belongs to whoever holds use
    re_analysis_t an;
    re_stamp_t bin; // the three files as they were when an was brought up to date
    re_stamp_t db;
    re_stamp_t alt;
    bool open;
    bool deep_asked; // this content already had its deep pass started
};

// One worker for the whole server: a deep pass may use a quarter of the machine's memory.
struct Deep {
    std::mutex lock; // guards everything but the two atomics
    re_thread_t thread;
    re_deep_ctrl_t ctrl;
    re_atomic_t running;
    char path[kPathMax];
    bool stopped;
};

std::mutex g_table;
uint64_t g_clock;
Slot g_slots[kSlots];
Deep g_deep;

bool same(const char *a, const char *b) {
    return re_str_eq_cstr(re_str(a), b);
}

bool copy_path(char *dst, const char *src) {
    size_t n = src ? re_str(src).n : 0;
    if (!n || n >= kPathMax)
        return false;
    std::memcpy(dst, src, n + 1);
    return true;
}

// ---- the deep pass ----

// The database goes beside the binary, which for a system file is often not allowed.
// Finding that out first saves minutes of work with nowhere to put it.
bool can_write_db(const char *path, re_arena_t *a) {
    re_fsave_t fs;
    char *db = re_db_path(a, path);
    if (!db || !re_fsave_open(&fs, db))
        return false;
    re_fsave_abort(&fs);
    return true;
}

void deep_main(void *) {
    re_arena_t a;
    re_analysis_t an;
    re_arena_init(&a, kBlock);
    if (re_analysis_open_copy(&an, &a, g_deep.path)) {
        if (an.has_code && !an.db && can_write_db(g_deep.path, &a))
            re_deep_run(&an, &g_deep.ctrl);
        re_analysis_close(&an);
    }
    re_arena_free(&a);
    re_atomic_set(&g_deep.running, 0); // last: path and thread may be reused from here
}

bool deep_wanted(const char *path) {
    const char *env = std::getenv("RE_MCP_DEEP");
    const char *live = re_mcp_live_path();
    // The view runs its own deep pass over the file it has open.
    return !(env && same(env, "0")) && !(live && same(live, path));
}

// True when path needs nothing more: it is being done, or will not be. False when the
// worker is busy with another file, so the caller should ask again later.
bool start_deep(const char *path) {
    std::lock_guard<std::mutex> hold(g_deep.lock);
    if (g_deep.stopped || !deep_wanted(path))
        return true;
    if (re_atomic_get(&g_deep.running))
        return same(g_deep.path, path);
    re_thread_join(&g_deep.thread); // the last worker is finished; this only reaps it
    if (!copy_path(g_deep.path, path))
        return true;
    re_atomic_set(&g_deep.ctrl.progress, 0);
    re_atomic_set(&g_deep.ctrl.cancel, 0);
    re_atomic_set(&g_deep.running, 1);
    if (!re_thread_start(&g_deep.thread, deep_main, nullptr))
        re_atomic_set(&g_deep.running, 0);
    return true;
}

// ---- one slot ----

void shut(Slot *s) {
    if (!s->open)
        return;
    re_analysis_close(&s->an);
    re_arena_free(&s->arena);
    s->open = false;
}

bool load(Slot *s) {
    re_arena_init(&s->arena, kBlock);
    s->open = true;
    s->deep_asked = false;
    if (re_analysis_open_copy(&s->an, &s->arena, s->path) && s->an.has_code &&
        re_analysis_run_all(&s->an))
        return true;
    shut(s);
    return false;
}

// A database keeps a renamed function's new name only, so taking the rename away leaves
// what the image says about it, or nothing.
void unname(const re_analysis_t *an, re_func_t *f) {
    f->name = re_str("");
    f->module = re_str("");
    for (size_t i = 0; an->has_pe && i < RE_VEC_LEN(&an->pe.exports); i++) {
        const re_pe_exp_t *e = RE_VEC_PTR(&an->pe.exports, re_pe_exp_t, i);
        if (e->rva == f->rva && e->name.n)
            f->name = e->name;
    }
}

// Bring the display names in line with "<path>.alt". False when a rename was taken away
// and only a new scan knows what the function was called before it.
bool sync_names(Slot *s, re_arena_t *scratch) {
    re_alt_t alt;
    re_alt_init(&alt, scratch);
    if (!re_alt_load(&alt, s->path))
        re_vec_clear(&alt.ents);
    for (size_t i = 0; i < RE_VEC_LEN(&s->an.scan.funcs); i++) {
        re_func_t *f = RE_VEC_PTR(&s->an.scan.funcs, re_func_t, i);
        const re_alt_ent_t *e = re_alt_find(&alt, f->rva);
        bool renamed = re_str_eq_cstr(f->module, "alt");
        if (!e && renamed) {
            if (!s->an.db)
                return false;
            unname(&s->an, f);
        } else if (e && !(renamed && re_str_eq(f->name, e->name))) {
            // The name moves into the session's arena; the map it came from is scratch.
            f->name = re_strn(re_arena_strndup(&s->arena, e->name.p, e->name.n), e->name.n);
            f->module = re_str("alt");
        }
    }
    return true;
}

// A database that is stale, torn or cut short would only cost the analysis already here.
bool db_usable(const Slot *s, const char *path, re_arena_t *scratch) {
    re_db_t db;
    re_err_t err;
    bool ok;
    if (!path || !re_db_open(&db, path, s->an.file.whole, scratch, &err))
        return false;
    ok = re_db_current(&db);
    re_db_close(&db);
    return ok;
}

// Make the slot answer for its files as they are on disk now. The stamps are taken before
// anything is read, so a change made meanwhile is seen by the next call.
bool refresh(Slot *s, re_arena_t *scratch) {
    const char *db_path = re_db_path(scratch, s->path);
    re_stamp_t bin = re_stamp_of(s->path);
    re_stamp_t db = re_stamp_of(db_path);
    re_stamp_t alt = re_stamp_of(re_alt_sidecar(scratch, s->path));
    bool fresh = false;
    if (s->open && (!re_str_eq_cstr(s->an.path, s->path) || !re_stamp_eq(bin, s->bin)))
        shut(s);
    if (s->open && !re_stamp_eq(db, s->db) && db_usable(s, db_path, scratch))
        shut(s);
    if (!s->open) {
        if (!load(s))
            return false;
        fresh = true;
    }
    if ((fresh || !re_stamp_eq(alt, s->alt)) && !sync_names(s, scratch)) {
        shut(s);
        if (!load(s))
            return false;
    }
    s->bin = bin;
    s->db = db;
    s->alt = alt;
    return true;
}

// ---- the pool ----

// The slot for path, or the one idle longest, already renamed to it. NULL when every slot
// is busy with something else.
Slot *claim(const char *path) {
    std::lock_guard<std::mutex> hold(g_table);
    Slot *pick = nullptr;
    for (Slot &s : g_slots) {
        if (same(s.path, path)) {
            pick = &s;
            break;
        }
        if (!s.users && (!pick || s.last < pick->last))
            pick = &s;
    }
    if (!pick || (!same(pick->path, path) && !copy_path(pick->path, path)))
        return nullptr;
    pick->users++;
    pick->last = ++g_clock;
    return pick;
}

void release(Slot *s) {
    s->use.unlock();
    std::lock_guard<std::mutex> hold(g_table);
    s->users--;
}

// Close idle analyses, oldest first, until what is kept fits the deep tier's own ceiling.
// The one in use is never closed, however large it is.
void trim(const Slot *keep) {
    std::lock_guard<std::mutex> hold(g_table);
    uint64_t room = re_deep_mem_ceiling();
    for (;;) {
        Slot *oldest = nullptr;
        uint64_t held = keep->arena.total;
        for (Slot &s : g_slots) {
            if (&s == keep || s.users || !s.open)
                continue;
            held += s.arena.total;
            if (!oldest || s.last < oldest->last)
                oldest = &s;
        }
        if (!oldest || held <= room)
            return;
        shut(oldest);
    }
}

} // namespace

re_analysis_t *re_mcp_lend(void *lease, const char *path) {
    re_mcp_lease_t *l = static_cast<re_mcp_lease_t *>(lease);
    re_arena_t scratch;
    Slot *s;
    bool ok;
    if (!l || l->slot || !path || !path[0])
        return nullptr;
    s = claim(path);
    if (!s)
        return nullptr;
    s->use.lock();
    re_arena_init(&scratch, 0);
    ok = refresh(s, &scratch);
    re_arena_free(&scratch);
    if (!ok) {
        release(s);
        return nullptr;
    }
    l->slot = s;
    trim(s);
    if (!s->an.db && !s->deep_asked)
        s->deep_asked = start_deep(s->path);
    return &s->an;
}

void re_mcp_return(re_mcp_lease_t *lease) {
    if (!lease || !lease->slot)
        return;
    release(static_cast<Slot *>(lease->slot));
    lease->slot = nullptr;
}

void re_mcp_session_warm(const char *path) {
    if (path && path[0])
        start_deep(path);
}

void re_mcp_session_drop(const char *path) {
    std::lock_guard<std::mutex> hold(g_table);
    if (!path || !path[0])
        return;
    for (Slot &s : g_slots) {
        if (s.users || !same(s.path, path))
            continue;
        shut(&s);
        s.path[0] = '\0';
        s.last = 0;
    }
}

bool re_mcp_session_busy(void) {
    return re_atomic_get(&g_deep.running) != 0;
}

void re_mcp_session_stop(void) {
    {
        std::lock_guard<std::mutex> hold(g_deep.lock);
        g_deep.stopped = true;
        re_atomic_set(&g_deep.ctrl.cancel, 1);
    }
    for (int i = 0; i < 200 && re_mcp_session_busy(); i++)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
}
