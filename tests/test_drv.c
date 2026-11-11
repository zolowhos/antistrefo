// test_drv.c - DriverEntry and dispatch names taken from the existing seeds.
// Module: test (C11).
// Owns: the native-entry name and two pinned IRP slot names.
// Depends: re_seeds, re_func. IOCTL, NTSTATUS, and KMDF are not in the tree,
//          so this test does not invent those names.
#include "re_test.h"

#include <string.h>

#include "features/code/re_func.h"
#include "features/code/re_seeds.h"
#include "features/meta/re_disasm.h"
#include "features/pe/re_pe.h"
#include "utils/mem/re_arena.h"

int re_test_count = 0;
int re_test_fail = 0;

#define DRV_BASE 0x180000000ull
#define DRV_RVA 0x1000u
#define DRV_HDR 0x200u
#define DRV_CODE 0x200u
#define DRV_BYTES (DRV_HDR + DRV_CODE)

static void put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put64(uint8_t *p, uint64_t v) {
    put32(p, (uint32_t)v);
    put32(p + 4, (uint32_t)(v >> 32));
}

// Ten lea/store/call triples, then ret, then one ret per slot. The displacement
// is slot * 8, which is the index re_seed_irp already uses.
static void fill_slots(uint8_t *c) {
    int i;
    memset(c, 0x90, DRV_CODE);
    for (i = 0; i < 10; i++) {
        int lea = i * 16;
        int call = lea + 11;
        int fn = 161 + i;
        int32_t lrel = (int32_t)(fn - (lea + 7));
        int32_t crel = (int32_t)(fn - (call + 5));
        c[lea] = 0x48;
        c[lea + 1] = 0x8D;
        c[lea + 2] = 0x15;
        put32(c + lea + 3, (uint32_t)lrel);
        c[lea + 7] = 0x48;
        c[lea + 8] = 0x89;
        c[lea + 9] = 0x51;
        c[lea + 10] = (uint8_t)(i * 8);
        c[call] = 0xE8;
        put32(c + call + 1, (uint32_t)crel);
        c[fn] = 0xC3;
    }
    c[160] = 0xC3;
}

static void build_drv(uint8_t *img, uint16_t subsystem) {
    uint8_t *coff;
    uint8_t *opt;
    uint8_t *sec;
    memset(img, 0, DRV_BYTES);
    put16(img, 0x5A4D);
    put32(img + 0x3C, 0x40);
    put32(img + 0x40, 0x00004550u);
    coff = img + 0x44;
    put16(coff, 0x8664);
    put16(coff + 2, 1);
    put16(coff + 16, 0xF0);
    put16(coff + 18, 0x0022);
    opt = coff + 20;
    put16(opt, 0x20B);
    put32(opt + 16, DRV_RVA);
    put64(opt + 24, DRV_BASE);
    put32(opt + 56, 0x2000);
    put16(opt + 68, subsystem);
    put32(opt + 108, 16);
    sec = img + 0x148;
    memcpy(sec, ".text", 5);
    put32(sec + 8, DRV_CODE);
    put32(sec + 12, DRV_RVA);
    put32(sec + 16, DRV_CODE);
    put32(sec + 20, DRV_HDR);
    put32(sec + 36, 0x60000020u);
    fill_slots(img + DRV_HDR);
}

static const re_func_t *at_va(const re_fscan_t *scan, uint64_t va) {
    long idx = re_func_index_of(scan, va);
    if (idx < 0)
        return NULL;
    return RE_VEC_PTR(&scan->funcs, re_func_t, (size_t)idx);
}

static bool scan_sub(re_arena_t *a, uint16_t subsystem, re_fscan_t *scan) {
    uint8_t img[DRV_BYTES];
    re_pe_t pe;
    re_code_t code;
    re_span_t span;
    build_drv(img, subsystem);
    span.p = img;
    span.n = sizeof(img);
    if (re_pe_parse(span, a, &pe) != RE_OK || !pe.valid)
        return false;
    if (!re_code_init(&code, span, &pe, re_disasm_find("x86-64"), a))
        return false;
    re_fscan_init(scan);
    re_func_scan(&code, a, scan);
    return true;
}

static void check_driver(re_arena_t *a) {
    re_fscan_t scan;
    const re_func_t *entry;
    const re_func_t *create;
    const re_func_t *read;
    RE_CHECK(scan_sub(a, 1, &scan));
    entry = at_va(&scan, DRV_BASE + DRV_RVA);
    create = at_va(&scan, DRV_BASE + DRV_RVA + 161u);
    read = at_va(&scan, DRV_BASE + DRV_RVA + 164u);
    RE_CHECK(entry && re_str_eq_cstr(entry->name, "DriverEntry"));
    RE_CHECK(entry && re_str_eq_cstr(entry->module, "driver"));
    RE_CHECK(create && re_str_eq_cstr(create->name, "IRP_MJ_CREATE"));
    RE_CHECK(create && re_str_eq_cstr(create->module, "irp"));
    RE_CHECK(read && re_str_eq_cstr(read->name, "IRP_MJ_READ"));
}

static void check_user(re_arena_t *a) {
    re_fscan_t scan;
    const re_func_t *entry;
    const re_func_t *create;
    RE_CHECK(scan_sub(a, 3, &scan));
    entry = at_va(&scan, DRV_BASE + DRV_RVA);
    create = at_va(&scan, DRV_BASE + DRV_RVA + 161u);
    RE_CHECK(entry && entry->name.n == 0);
    RE_CHECK(create && create->name.n == 0);
}

static void check_null(re_arena_t *a) {
    re_vec_t v;
    re_vec_init(&v, sizeof(re_seed_t));
    re_seed_irp(NULL, NULL, a, &v);
    RE_CHECK_EQ_U(RE_VEC_LEN(&v), 0u);
}

int main(void) {
    re_arena_t a;
    re_arena_init(&a, 1 << 20);
    check_null(&a);
    check_driver(&a);
    check_user(&a);
    re_arena_free(&a);
    return re_test_report("drv");
}
