#ifndef GDR_FUZZ_CORPUS_H
#define GDR_FUZZ_CORPUS_H

#include <stddef.h>
#include <stdint.h>

#define FUZZ_NOINLINE __attribute__((noinline))
#define FUZZ_COLD __attribute__((cold, noinline))

extern volatile uint32_t fuzz_sink;

void fuzz_root_sentinel(void);
uint32_t fuzz_entry(const uint8_t *buf, size_t len);

uint32_t fuzz_shrink_wrap_entry(const uint8_t *buf, size_t len);
uint32_t fuzz_vfp_vla_entry(const uint8_t *buf, size_t len);
uint32_t fuzz_lto_entry(const uint8_t *buf, size_t len);
uint32_t fuzz_rtos_slices_entry(const uint8_t *buf, size_t len);

uint32_t fuzz_lto_dispatch(uint32_t tag, uint32_t x, uint32_t y);
uint32_t fuzz_asm_scalar_leaf(uint32_t x);
uint32_t fuzz_asm_nonscalar_leaf(uint32_t x);

#endif
