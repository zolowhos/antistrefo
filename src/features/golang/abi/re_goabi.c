// re_goabi.c - register assignment for the Go internal ABI and ABI0.
// Module: feature (C11).
// Owns: the sequences and the rule that a value is not split onto the stack.
// Depends: re_goabi.h. Results start again at the first register.
#include "features/golang/abi/re_goabi.h"

static const char *k_go_int[] = {"rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11"};
static const char *k_sysv[] = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
static const char *k_win[] = {"rcx", "rdx", "r8", "r9"};

uint8_t re_go_abi_of(uint32_t ver, uint32_t func_id, uint32_t flag, bool in_pcln) {
    if (!in_pcln)
        return RE_GO_ABI_C;
    if (ver != 0 && ver < 17u)
        return RE_GO_ABI0;
    if (func_id == RE_GO_FUNCID_WRAPPER || (flag & RE_GO_FLAG_ASM) != 0)
        return RE_GO_ABI0;
    if (ver >= 17u)
        return RE_GO_ABI_INT;
    return RE_GO_ABI_UNKNOWN;
}

const char *re_go_reg_name(uint8_t abi, int c_kind, uint8_t cls, uint8_t reg) {
    if (cls == RE_GO_CLS_FLOAT)
        return reg < 15u ? "xmm" : "";
    if (abi == RE_GO_ABI_INT && reg < 9u)
        return k_go_int[reg];
    if (abi == RE_GO_ABI_C && c_kind == RE_GO_C_WIN && reg < 4u)
        return k_win[reg];
    if (abi == RE_GO_ABI_C && reg < 6u)
        return k_sysv[reg];
    return "";
}

static bool push_slot(re_vec_t *slots, re_arena_t *a, uint8_t cls, uint8_t reg, uint16_t size,
                      int32_t off, bool auth, bool result) {
    re_go_slot_t s;
    s.cls = cls;
    s.reg = reg;
    s.size = size;
    s.off = off;
    s.auth = auth;
    s.result = result;
    return RE_VEC_PUSH(slots, a, s);
}

static bool stack_list(const re_go_arg_t *xs, uint32_t n, int32_t *off, bool result, bool auth,
                       re_arena_t *a, re_vec_t *slots) {
    uint32_t i;
    for (i = 0; i < n; i++) {
        uint8_t al = xs[i].align ? xs[i].align : 1u;
        int32_t at = (*off + (int32_t)al - 1) & ~((int32_t)al - 1);
        if (!push_slot(slots, a, RE_GO_CLS_STACK, 0, xs[i].size, at, auth, result))
            return false;
        *off = at + (int32_t)xs[i].size;
    }
    return true;
}

static bool reg_list(const re_go_arg_t *xs, uint32_t n, uint32_t nint, uint32_t nfloat, bool result,
                     bool auth, re_arena_t *a, re_vec_t *slots, int32_t *stack) {
    uint32_t ii = 0;
    uint32_t fi = 0;
    uint32_t i;
    for (i = 0; i < n; i++) {
        uint32_t k;
        if (xs[i].n_float && fi + xs[i].n_float <= nfloat) {
            for (k = 0; k < xs[i].n_float; k++) {
                if (!push_slot(slots, a, RE_GO_CLS_FLOAT, (uint8_t)(fi + k), 8, 0, auth, result))
                    return false;
            }
            fi += xs[i].n_float;
            continue;
        }
        if (xs[i].n_int && ii + xs[i].n_int <= nint) {
            for (k = 0; k < xs[i].n_int; k++) {
                if (!push_slot(slots, a, RE_GO_CLS_INT, (uint8_t)(ii + k), 8, 0, auth, result))
                    return false;
            }
            ii += xs[i].n_int;
            continue;
        }
        if (!stack_list(&xs[i], 1, stack, result, auth, a, slots))
            return false;
    }
    return true;
}

bool re_go_abi_assign(uint8_t abi, int c_kind, const re_go_arg_t *args, uint32_t n_args,
                      const re_go_arg_t *rets, uint32_t n_rets, bool auth, re_arena_t *a,
                      re_vec_t *slots) {
    int32_t off = 0;
    uint32_t nint = 9;
    if (!a || !slots)
        return false;
    if (abi == RE_GO_ABI_UNKNOWN)
        return false;
    if (abi == RE_GO_ABI0)
        return stack_list(args, n_args, &off, false, auth, a, slots) &&
               stack_list(rets, n_rets, &off, true, auth, a, slots);
    if (abi == RE_GO_ABI_C)
        nint = c_kind == RE_GO_C_WIN ? 4u : 6u;
    else if (abi != RE_GO_ABI_INT)
        return false;
    if (!reg_list(args, n_args, nint, 15, false, auth, a, slots, &off))
        return false;
    return reg_list(rets, n_rets, abi == RE_GO_ABI_C ? nint : 9u, 15, true, auth, a, slots, &off);
}

bool re_go_abi_infer(uint32_t int_live, uint32_t float_live, re_arena_t *a, re_vec_t *slots) {
    uint32_t i;
    if (!a || !slots || (int_live == 0 && float_live == 0))
        return false;
    for (i = 0; i < 9u; i++) {
        if ((int_live & (1u << i)) == 0)
            continue;
        if (!push_slot(slots, a, RE_GO_CLS_INT, (uint8_t)i, 8, 0, false, false))
            return false;
    }
    for (i = 0; i < 15u; i++) {
        if ((float_live & (1u << i)) == 0)
            continue;
        if (!push_slot(slots, a, RE_GO_CLS_FLOAT, (uint8_t)i, 8, 0, false, false))
            return false;
    }
    return true;
}
