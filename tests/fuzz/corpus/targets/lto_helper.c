#include "corpus.h"

static FUZZ_NOINLINE uint32_t lto_static_stage_a(uint32_t x, uint32_t k) {
    fuzz_sink ^= x;
    return (x * k) ^ (k + 0x51u);
}

static FUZZ_NOINLINE uint32_t lto_static_stage_b(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t s = lto_static_stage_a(a ^ b, 19u);
    return s + lto_static_stage_a(b ^ c, 37u);
}

uint32_t fuzz_lto_dispatch(uint32_t tag, uint32_t x, uint32_t y) {
    if ((tag & 1u) == 0u) {
        return lto_static_stage_a(x + y, 7u);
    }
    return lto_static_stage_b(x, y, tag);
}
