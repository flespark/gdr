#include "corpus.h"

static FUZZ_NOINLINE uint32_t lto_local_leaf(uint32_t x, uint32_t y) {
    uint32_t v = fuzz_lto_dispatch(x, y, x ^ y);
    return v + (x << 1);
}

uint32_t fuzz_lto_entry(const uint8_t *buf, size_t len) {
    uint32_t b0 = len > 0 ? buf[0] : 1u;
    uint32_t b1 = len > 1 ? buf[1] : 2u;
    uint32_t a = fuzz_lto_dispatch(b0, b1, (uint32_t)len);
    uint32_t b = lto_local_leaf(b0 + 1u, a);
    return a ^ b;
}
