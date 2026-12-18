# ELF Parser

Strictly RTOS-agnostic, zero-`gdb`, host-side ELF parsing contract for bounded
section and program-header inspection, code symbol resolution, `.debug_macro`
integer extraction, CPU ISA/ABI classification, and binary encoding primitives.
Per-file module ownership lives in [`architecture.md`](architecture.md).

## Bounded Parsing and Size Caps

All host-side ELF reads enforce hard upper bounds so malformed, truncated, or
oversized binaries fail closed instead of exhausting memory or reading past
section extents:

| Constant | Default | Scope |
| --- | --- | --- |
| `MAX_ELF_BYTES` | `64 MiB` | Maximum file size read by `ElfImage.from_path()`. |
| `MAX_SECTION_COUNT` | `8192` | Maximum section headers accepted by `iter_elf_section_headers()`. |
| `MAX_ATTRIBUTE_BYTES` | `64 KiB` | Maximum byte length accepted by `file_attributes()` for architecture attribute sections. |
| `MAX_ELF_READ` | `4096` | Maximum byte count per `ElfImage.read_at()` call. |

Truncated headers, invalid ELF magic/class/endianness bytes, out-of-range
section-header or `.shstrtab` offsets, or section counts above
`MAX_SECTION_COUNT` cause `iter_elf_section_headers()` to return `None`.
`ElfImage.from_bytes()` and `ElfImage.from_path()` additionally return `None`
on invalid ELF version bytes, out-of-range section payload offsets, or
corrupted section-name string tables rather than guessing offsets.

## Image Model, Sections, and `PT_GNU_EH_FRAME`

- **`ElfSectionHeader`** and **`ElfSectionTable`**: Unfiltered ELF header fields
  and section table returned by `iter_elf_section_headers(data)`.
- **`ElfSection(name, address, data, flags, section_type)`**: File-backed ELF
  section (`SHT_PROGBITS`, `SHT_ARM_EXIDX`, `SHT_ATTRIBUTES`) retaining virtual
  address and file bytes. `SHT_NOBITS` sections carry no file bytes and are
  tracked separately as `(name, address, size)` tuples for allocated sections
  with non-zero addresses.
- **`ElfImage`**: Immutable parsed image exposing:
  - `section(name)` and `section_data(name)` for file-backed sections.
  - `section_bounds(name)` returning `(low, high)` for either a file-backed
    section or an allocated `SHT_NOBITS` section (used for stack or arena
    bounds).
  - `read_at(address, size)` mapping a virtual address to file-backed section
    bytes within `1..MAX_ELF_READ`; it never accesses target memory.
  - `is_code(address)` and `code_end()` checking executable (`SHF_EXECINSTR`)
    file-backed sections.
- **`PT_GNU_EH_FRAME` lookup (`eh_frame_hdr_source()`)**: Returns validated
  `.eh_frame_hdr` `(address, bytes)` or a structured error reason. The
  `PT_GNU_EH_FRAME` ELF segment takes precedence over the `.eh_frame_hdr` ELF
  section name when present. Duplicate, truncated, or malformed program headers
  — or a `PT_GNU_EH_FRAME` segment whose address or bytes conflict with the
  `.eh_frame_hdr` section — fail closed (`eh-hdr-duplicate-phdr`,
  `eh-hdr-truncated-phdr`, `eh-hdr-malformed-phdr`,
  `eh-hdr-program-section-mismatch`) so CFI parsing refuses to trust an
  inconsistent index and degrades safely.

## Code Symbols and Compiler-Suffixed Static Resolution

- **`CodeSymbol(name, start, size, thumb)`**: Represents an executable
  `STT_FUNC` symbol with its half-open `[start, end)` range and optional Arm
  Thumb state.
- **Sized vs. zero-size code symbols**: `ElfImage` stores sized executable
  function symbols (`symbols`), zero-size executable function labels
  (`zero_size_functions`), and allocated-section symbol anchors (`anchors`)
  separately.
  - `function_containing(address)` searches only sized function symbols so
    EHABI and leaf proofs never inherit an entry across uncovered gaps or
    reordered sections.
  - `symbol_address(name)` returns a symbol's address from `anchors` only when
    the address is unique (ambiguous duplicate definitions return `None`).
- **Compiler-suffixed static symbol resolution (`resolve_static_symbol`)**:
  Resolves an exact unique `symbol_address(name)` first. When absent, it matches
  unique sized code symbols carrying GCC clone or static suffixes
  (`.lto_priv.`, `.constprop.`, `.isra.`, `.part.`), returning `None` if zero or
  multiple distinct addresses match.
- **`resolve_symbol_or_elf(name, symbol_lookup, elf)`**: Resolves a linker label
  through a live symbol lookup callback first (handling `RuntimeError` outside
  GDB) and falls back to `elf.symbol_address(name)`.

## `.debug_macro` Scanning

Host-side macro scanning supports version and configuration probing even when
DWARF source paths are unavailable in GDB:

- **`section_payloads(data, names)`**: Extracts raw payloads for
  `.debug_macro`, `.debug_str`, and `.debug_line_str` from an ELF byte buffer,
  returning `{}` on non-ELF inputs or absent sections.
- **`scan_definitions(blob)`**: Splits NUL-terminated debug string chunks and
  collects trailing `NAME VALUE` integer macro definitions while ignoring
  non-macro strings (file names, type names, producer strings).
- **`parse_integer_literal(text)`**: Parses decimal or hexadecimal C integer
  literals with optional unsigned/long suffixes (`u`, `U`, `l`, `L`), returning
  `None` on invalid input.
- **`macro_definitions_from_elf(path)`**: Reads the ELF file at `path` and scans
  `.debug_macro`, `.debug_str`, and `.debug_line_str` in fixed precedence order
  so inline and indirect definitions resolve deterministically (`{}` on I/O
  errors or absent macro sections). `.debug_macinfo` is not scanned.

## CPU ISA/ABI Attributes and Register Conventions

- **`file_attributes(blob, vendor, endian)`**: Parses file-scoped vendor
  attribute sections (`aeabi` in `.ARM.attributes`, `riscv` in
  `.riscv.attributes`) within `MAX_ATTRIBUTE_BYTES`, including nested file-scope
  lists. Rejects truncated payloads, non-ASCII strings, and conflicting values
  on non-monotonic tags by returning `None`.
- **`Cpu(isa, family, reason, abi, extensions)`** and **`cpu_of(elf)`**:
  Classifies canonical Arm (`EM_ARM`) and RISC-V (`EM_RISCV`) ISA and ABI
  attributes:
  - **Arm**: Classifies `armv6-m`, `armv7-m`, `armv7e-m`, `armv7-a`,
    `armv8-m.baseline`, `armv8-m.mainline`, and `armv8.1-m.mainline` with
    `aapcs32` or `aapcs32-vfp` ABI. Rejects missing attributes, unsupported
    architecture or profile values, non-32-bit pointer widths, unsupported VFP
    or extension attributes, and unsupported ABIs.
  - **RISC-V**: Parses the canonical architecture string into `riscv32` or
    `riscv64` with `ilp32`/`lp64` (+ float ABI) and normalized extension set.
    Cross-checks ELF pointer width, little-endian order, header flags (RVC,
    float ABI, RVE), stack alignment, and the allowed extension set.
  - **Structured refusal reasons**: `cpu-evidence-unavailable`,
    `cpu-evidence-conflict`, `unsupported-cpu`, `unsupported-abi`, and
    `unsupported-extension-context`.
  - **Contract boundary**: A recognized `Cpu` record establishes architecture
    and ABI attributes only; it never proves a target's saved-context frame
    layout.
- **`RegisterConvention`**: Immutable architecture mapping (`ARM_CONVENTION`,
  `RISCV_CONVENTION`, `convention_for_arch`) defining stack-pointer, return,
  frame-pointer, optional PC, and live GDB register mappings together with
  `normalize_pc(pc)` (clearing Arm Thumb bit 0 while leaving RISC-V PCs
  unchanged).

## Binary Encoding Primitives

The ELF layer provides shared host-side decoding primitives and DWARF pointer
encoding constants (`DW_EH_PE_*`) consumed by unwind table parsers:

- **`read_uleb128(data, index, end)`**: Bounded unsigned LEB128 decoder
  returning `(value, next_index)` or `None` on truncation or overflow.
- **`read_cstring_at(data, offset)`**: NUL-terminated UTF-8 decoder returning
  `(text, next_offset)` or `(None, len(data))` when out of bounds or
  unterminated.
- Internal signed LEB128, fixed-width sign extension, and `prel31` relative
  address helpers shared with instruction decoders and unwind table parsers.

## Failure Modes and Invariants

- All ELF parsing is pure host-side byte inspection with zero `gdb` dependency
  and zero target memory access.
- Ambiguous symbols (duplicate addresses across anchors or duplicate GCC static
  clones) return `None` rather than picking an arbitrary candidate.
- Conflicting `PT_GNU_EH_FRAME` and `.eh_frame_hdr` data, conflicting CPU
  attributes, or truncated binary tables fail closed with explicit `None` or
  structured error reasons.

## Related References

- [`architecture.md`](architecture.md) — per-file module inventory and core layering.
- [`gdb-bridge.md`](gdb-bridge.md) — session-cached `.debug_macro` lookup via the bridge.
- [`instruction-decoders.md`](instruction-decoders.md) — instruction decoders reading code bytes from `ElfImage`.
- [`backtrace.md`](backtrace.md) — unwind table lookup, CPU classification, and firmware build requirements.
