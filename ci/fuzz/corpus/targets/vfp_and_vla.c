#include "corpus.h"

static FUZZ_NOINLINE float vfp_callee_inner(float x, float y) {
    uint32_t mixed = fuzz_lto_dispatch((uint32_t)x, (uint32_t)y, 5u);
    fuzz_sink ^= mixed;
    return (x * 1.25f) + (y * 0.5f) + (float)(mixed & 0xFFu);
}

static FUZZ_NOINLINE uint32_t fuzz_vfp_callee_save(uint32_t a, uint32_t b, uint32_t c) {
    float f0 = (float)(a + 1u) * 1.5f;
    float f1 = (float)(b + 2u) * 2.25f;
    float f2 = (float)(c + 3u) * 3.125f;
    float f3 = f0 + f1;
    float f4 = f1 + f2;
    float f5 = f2 + f0;
    float f6 = f3 * 1.125f;
    float f7 = f4 * 1.375f;
    float r0 = vfp_callee_inner(f0, f1);
    float r1 = vfp_callee_inner(f2 + r0, f3);
    float sum = r0 + r1 + f0 + f1 + f2 + f3 + f4 + f5 + f6 + f7;
    return (uint32_t)sum;
}

static FUZZ_NOINLINE uint32_t vla_callee(const uint32_t *items, size_t count) {
    uint32_t acc = 0x13579BDFu;
    for (size_t i = 0; i < count; i++) {
        acc = (acc * 31u) ^ items[i];
    }
    fuzz_sink = acc;
    return acc;
}

static FUZZ_NOINLINE uint32_t fuzz_vla_align(uint32_t n, uint32_t seed) {
    __attribute__((aligned(32))) uint32_t aligned_buf[4];
    size_t count = (size_t)(n & 0x0Fu) + 1u;
    uint32_t *vla = (uint32_t *)__builtin_alloca(count * sizeof(uint32_t));
    for (size_t i = 0; i < 4u; i++) {
        aligned_buf[i] = seed + (uint32_t)(i * 17u);
    }
    for (size_t i = 0; i < count; i++) {
        vla[i] = aligned_buf[i & 3u] ^ (uint32_t)(i * 29u);
    }
    return vla_callee(vla, count) ^ aligned_buf[0];
}

static FUZZ_COLD uint32_t cold_rare_handler(uint32_t code, uint32_t arg) {
    uint32_t v = (code << 8) ^ (arg * 0x45D9F3Bu);
    fuzz_sink = v;
    return v ^ 0xCAFEBABEu;
}

static FUZZ_NOINLINE uint32_t fuzz_cold_switch(uint32_t tag, uint32_t arg) {
    if (tag == 0xEDu) {
        return cold_rare_handler(tag, arg);
    }
    switch (tag & 0x0Fu) {
        case 0: return arg + 1u;
        case 1: return arg * 3u;
        case 2: return arg ^ 0x12u;
        case 3: return (arg << 2) + 5u;
        case 4: return arg - 7u;
        case 5: return vla_callee(&arg, 1u);
        case 6: return (arg >> 1) ^ 0x34u;
        case 7: return arg * 5u + 11u;
        case 8: return (arg ^ 0x77u) + 3u;
        case 9: return fuzz_vfp_callee_save(tag, arg, tag ^ arg);
        default: return arg + tag;
    }
}

uint32_t fuzz_vfp_vla_entry(const uint8_t *buf, size_t len) {
    uint32_t b0 = len > 0 ? buf[0] : 0u;
    uint32_t b1 = len > 1 ? buf[1] : 5u;
    uint32_t b2 = len > 2 ? buf[2] : 9u;
    uint32_t out = fuzz_vfp_callee_save(b0, b1, b2);
    out ^= fuzz_vla_align(b0, b1 + b2);
    out ^= fuzz_cold_switch(b0, b1);
    return out;
}
