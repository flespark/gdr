#include "corpus.h"

volatile uint32_t fuzz_sink = 0;

void abort(void) {
    for (;;) {
    }
}

void *memset(void *dst, int value, size_t count) {
    uint8_t *out = (uint8_t *)dst;
    for (size_t i = 0; i < count; i++) {
        out[i] = (uint8_t)value;
    }
    return dst;
}

void *memcpy(void *dst, const void *src, size_t count) {
    uint8_t *out = (uint8_t *)dst;
    const uint8_t *in = (const uint8_t *)src;
    for (size_t i = 0; i < count; i++) {
        out[i] = in[i];
    }
    return dst;
}

uint32_t fuzz_entry(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0) {
        return 0;
    }
    uint8_t selector = buf[0] % 5u;
    const uint8_t *payload = buf + 1;
    size_t payload_len = len - 1;
    uint32_t result = 0;

    switch (selector) {
        case 0:
            result = fuzz_shrink_wrap_entry(payload, payload_len);
            break;
        case 1:
            result = fuzz_vfp_vla_entry(payload, payload_len);
            break;
        case 2:
            result = fuzz_lto_entry(payload, payload_len);
            break;
        case 3:
            result = fuzz_rtos_slices_entry(payload, payload_len);
            break;
        default: {
            uint32_t seed = payload_len > 0 ? (uint32_t)payload[0] : 7u;
            result = fuzz_asm_scalar_leaf(seed);
            result ^= fuzz_asm_nonscalar_leaf(result);
            break;
        }
    }
    fuzz_sink = result;
    return result;
}
