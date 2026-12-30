# Instruction Decoders

Strictly RTOS-agnostic, zero-`gdb`, zero-dependency instruction decoders for Arm
A32, Arm Thumb/Thumb-2, and RISC-V RV32I/RV64I/RVC with scalar floating-point
transfers. Decoders read file-backed code bytes from `ElfImage` and expose
normalized mnemonics and operands for unwind proofs and compiled port-evidence
verification. Per-file module ownership lives in [`architecture.md`](architecture.md).

## Normalized Mnemonic and Operand Rule

Production logic outside the architecture decoders must make all
instruction-behavior decisions (leaf return proofs, Arm epilogue proofs,
compiled port-evidence checks, and control-flow partitioning) from decoded
mnemonics and structured operands. Matching raw instruction words, opcode
bitmasks, or instruction-width bit tests directly outside the decoders and
decoder unit tests is prohibited.

## Architecture Decoder Contracts

### Arm A32 Decoder

- **Output model**: `ArmInstruction(address, size, mnemonic, operands)` carries
  the instruction address, width (`4`), normalized mnemonic, and structured
  operand mapping (including condition metadata).
- **Entry points**:
  - `decode_arm(elf, address, end)` decodes one aligned 32-bit A32 instruction
    within `[address, end)` and returns an `ArmInstruction` or an explicit
    refusal string (`instruction-outside-function`, `instruction-unreadable`,
    `instruction-endian-unsupported`).
  - `decode_arm_word(address, word)` decodes a single 32-bit instruction word
    within the bounded A32 subset required by runtime proofs.
  - `decode_arm_stream` and `decode_arm_prefix` decode bounded A32 spans or
    fixed-length prefixes, failing closed on any unreadable or out-of-bounds
    instruction.
  - `expect_arm(instruction, mnemonic, expected)` checks a decoded instruction
    against a required mnemonic and semantic operand subset.

### Arm Thumb and Thumb-2 Decoder

- **Output model**: `ThumbInstruction(address, size, mnemonic, operands)`
  carries the instruction address, width (`2` for Thumb-1, `4` for Thumb-2),
  normalized mnemonic, and structured operand mapping.
- **Entry points**:
  - `decode_thumb(elf, address, end)` distinguishes 16-bit and 32-bit Thumb
    instructions strictly inside `[address, end)`, returning a
    `ThumbInstruction` or a refusal string (`instruction-outside-function`,
    `instruction-unreadable`).
  - `decode_thumb16`, `decode_thumb32`, and `decode_block_transfer` decode
    Thumb-1, Thumb-2, and block load/store encodings into normalized operands.
  - `decode_thumb_stream`, `expect_thumb`, and `decode_expected_thumb` decode
    and verify bounded Thumb function spans (including trailing literal pools).
- **Relocatable symbol normalization**: `read_thumb_u16`, `read_thumb_u32`,
  `resolved_literal`, `symbol_value_token`, `semantic_token`, and
  `literal_pool_start` resolve PC-relative literal loads and branch targets to
  ELF symbol tokens rather than absolute link addresses so compiled port
  evidence stays independent of linker placement.

### RISC-V RV32I/RV64I/RVC Decoder and Control-Flow Helpers

- **Core decoding**:
  - `riscv_instruction_size(raw)` determines the 16-bit compressed (RVC) or
    32-bit uncompressed instruction width from the first halfword.
  - `riscv_code_decoder(word, size, pc, xlen)` normalizes the scalar
    RV32I/RV64I/RVC instruction subset used by leaf proofs and compiled port
    checks into structured mnemonic-first tuples, raising `EvidenceError` on any
    unsupported or invalid encoding. The decoded scalar floating-point subset
    covers `flw`/`fld`/`fsw`/`fsd` plus compressed `c.flw`/`c.fld`/`c.fsw`/
    `c.fsd`/`c.flwsp`/`c.fldsp`/`c.fswsp`/`c.fsdsp`, preserving XLEN-specific
    compressed disambiguation (`c.flw`/`c.fsw` on RV32 vs. `c.ld`/`c.sd` on
    RV64, and `c.flwsp` on RV32 vs. `c.ldsp` on RV64) and admitting `f0` on
    compressed stack-pointer floating-point loads. Floating-point transfers
    never report an integer GPR write, and unsupported widths such as `flh`
    and `flq` fail closed with `EvidenceError`.
  - `RiscvCodeParser` provides a bounded, symbol-anchored view of file-backed
    RISC-V instructions from `ElfImage`.
- **Bounded static analysis helpers**:
  - Sequential stepping and frame-slot inspection: `riscv_next_pc`,
    `riscv_decode_until_return`, `riscv_frame_accesses`,
    `riscv_fp_frame_accesses`, `riscv_all_store_offsets`, `riscv_slot_map`,
    `riscv_stack_frame_size`, `riscv_store_completion_slots`,
    `riscv_route_epc_store`. `riscv_frame_accesses` covers integer GPR slots
    only, while `riscv_fp_frame_accesses` maps floating-point save and restore
    slots separately.
  - Address synthesis and linker-relaxation handling: `riscv_initial_const_addrs`
    (seeding global-pointer `gp` when present), `riscv_update_const_addr`,
    `riscv_target_loads`, `riscv_written_register`,
    `riscv_find_sp_loads_from_symbol`.
  - Local control-flow analysis: `riscv_cfg_successors`, `riscv_reachable_pcs`,
    and `riscv_partition_by_sp_loads` support static partitioning of compiled
    handler and switch routines without executing target code.

## Bounded Scans and Fail-Closed Unknown Encodings

- **Strict span bounds**: Every decoder reads file-backed bytes only within
  caller-supplied `[address, end)` bounds (Arm) or symbol/section-anchored
  executable ELF bounds (RISC-V) and enforces finite instruction budgets so
  malformed code or missing terminators never loop unboundedly.
- **Arm unknown encodings**: `decode_arm_word`, `decode_thumb16`, and
  `decode_thumb32` return `mnemonic="other"` with the architectural instruction
  width for encodings outside the supported subset. Bounded linear scans can
  advance safely, while proof consumers (leaf proofs, Arm epilogue proofs, and
  strict sequence matchers) reject `"other"` and fail closed.
- **RISC-V unknown encodings**: `riscv_code_decoder` and `RiscvCodeParser` raise
  `EvidenceError` immediately for unsupported or invalid encodings (including
  unsupported floating-point transfer widths), out-of-range, unavailable, or
  budget-exceeded instructions.

## Capstone Differential Oracle Verification

The unit test suite cross-checks the Arm A32, Arm Thumb/Thumb-2, and RISC-V
RV32/RV64+RVC decoders (together with leaf proofs) against Capstone as a
host-only test oracle (GDR retains zero runtime external dependencies):

- Covers deterministic instruction streams, seeded random bit patterns, and code
  intervals extracted from cached firmware ELF files.
- Verifies decoded instruction widths at Capstone-recognized positions and
  semantic operand equivalence for admitted encodings, including RISC-V 32-bit
  and compressed floating-point loads and stores across RV32 and RV64 (register
  indices, base registers, offsets, XLEN disambiguation, `f0` stack-pointer
  loads, and fail-closed rejection of `flh`/`flq` encodings).
- Any newly admitted instruction encoding in the built-in decoders must add
  corresponding Capstone differential parity coverage in the unit suite.

## Failure Modes and Invariants

- Decoders have zero `gdb` imports and never read target memory directly; all
  code bytes come from `ElfImage.read_at()`.
- Unaligned Arm A32 addresses, out-of-span Thumb-2 second halfwords, unreadable
  ELF intervals, and unsupported endianness fail closed with explicit refusal
  strings or `EvidenceError`.

## Related References

- [`architecture.md`](architecture.md) — per-file module inventory and core layering.
- [`elf-parser.md`](elf-parser.md) — `ElfImage` file-backed code reads and symbol spans.
- [`backtrace.md`](backtrace.md) — leaf proofs, Arm epilogue proofs, and compiled port verification.
- [`testing.md`](testing.md) — Capstone differential oracle and fuzzing verification tiers.
