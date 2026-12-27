#include "corpus.h"

static FUZZ_NOINLINE uint32_t shrink_callee_leaf(uint32_t x, uint32_t y) {
    fuzz_sink ^= x + y;
    return (x * 33u) ^ (y + 0x9E3779B9u);
}

static FUZZ_NOINLINE uint32_t shrink_callee_mid(
    uint32_t a, uint32_t b, uint32_t c, uint32_t d
) {
    uint32_t r1 = shrink_callee_leaf(a ^ c, b ^ d);
    uint32_t r2 = shrink_callee_leaf(r1 + a, c + d);
    return r1 ^ (r2 << 3);
}

static FUZZ_NOINLINE uint32_t fuzz_shrink_wrap_branch(
    uint32_t tag, uint32_t a, uint32_t b, uint32_t c, uint32_t d
) {
    if ((tag & 0x0Fu) == 0u) {
        return a ^ b;
    }
    uint32_t s0 = a + 0x11u;
    uint32_t s1 = b + 0x22u;
    uint32_t s2 = c + 0x33u;
    uint32_t s3 = d + 0x44u;
    uint32_t s4 = (a ^ d) + 0x55u;
    uint32_t s5 = (b ^ c) + 0x66u;
    uint32_t mid = shrink_callee_mid(s0, s1, s2, s3);
    uint32_t tail = shrink_callee_leaf(mid ^ s4, s5);
    return mid + tail + s0 + s1 + s2 + s3 + s4 + s5;
}

static FUZZ_NOINLINE uint32_t tail_terminal(uint32_t x, uint32_t y) {
    fuzz_sink += x ^ y;
    return (x << 5) ^ (y + 17u);
}

static FUZZ_NOINLINE uint32_t tail_step2(uint32_t x, uint32_t y) {
    return tail_terminal(x + 3u, y ^ 0x5Au);
}

static FUZZ_NOINLINE uint32_t tail_step1(uint32_t x, uint32_t y) {
    return tail_step2(x ^ 0xA5u, y + 7u);
}

static FUZZ_NOINLINE uint32_t fuzz_tail_entry(uint32_t x, uint32_t y) {
    uint32_t pre = shrink_callee_leaf(x, y);
    return tail_step1(pre, x + y);
}

static FUZZ_NOINLINE uint32_t recurse_b(uint32_t depth, uint32_t acc);

static FUZZ_NOINLINE uint32_t recurse_a(uint32_t depth, uint32_t acc) {
    if (depth == 0u) {
        return shrink_callee_leaf(acc, 1u);
    }
    uint32_t next = recurse_b(depth - 1u, acc + depth);
    return next ^ (depth * 7u);
}

static FUZZ_NOINLINE uint32_t recurse_b(uint32_t depth, uint32_t acc) {
    if (depth == 0u) {
        return acc ^ 0x3Cu;
    }
    uint32_t next = recurse_a(depth - 1u, acc ^ (depth << 1));
    return next + depth;
}

static FUZZ_NOINLINE uint32_t save_restore_stress(
    uint32_t v0, uint32_t v1, uint32_t v2, uint32_t v3,
    uint32_t v4, uint32_t v5, uint32_t v6, uint32_t v7
) {
    uint32_t k0 = v0 ^ v4;
    uint32_t k1 = v1 + v5;
    uint32_t k2 = v2 ^ v6;
    uint32_t k3 = v3 + v7;
    uint32_t k4 = v0 + v7;
    uint32_t k5 = v1 ^ v6;
    uint32_t a = shrink_callee_mid(k0, k1, k2, k3);
    uint32_t b = shrink_callee_mid(k4, k5, a, v0 ^ v1);
    return a + b + k0 + k1 + k2 + k3 + k4 + k5 + v2 + v3 + v4 + v5 + v6 + v7;
}

uint32_t fuzz_shrink_wrap_entry(const uint8_t *buf, size_t len) {
    uint32_t b0 = len > 0 ? buf[0] : 0u;
    uint32_t b1 = len > 1 ? buf[1] : 1u;
    uint32_t b2 = len > 2 ? buf[2] : 2u;
    uint32_t b3 = len > 3 ? buf[3] : 3u;
    uint32_t acc = fuzz_shrink_wrap_branch(b0, b1, b2, b3, (uint32_t)len);

    if ((b0 & 0x03u) == 1u) {
        acc ^= fuzz_tail_entry(b1, b2);
    } else if ((b0 & 0x03u) == 2u) {
        uint32_t depth = b1 % 72u;
        acc ^= recurse_a(depth, b2);
    } else if ((b0 & 0x03u) == 3u) {
        acc ^= save_restore_stress(b0, b1, b2, b3, b0 + 1u, b1 + 2u, b2 + 3u, b3 + 4u);
    }
    return acc;
}
