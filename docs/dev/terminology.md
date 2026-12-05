# GDR terminology

Use the term for the concept described in each row. Preserve identifiers,
paths, command aliases, and quoted GDB output verbatim in code spans or code blocks.

| English | 简体中文 | Use for |
| --- | --- | --- |
| API operation | API 操作 | A named request such as `tasks` passed to a GDB convenience function or dispatched by GDR. In `gdr api` usage, call it a subcommand. |
| ARM M-profile | ARM M-profile | The Arm microcontroller profile family (Armv6-M, Armv7-M, Armv7E-M, Armv8-M). Write `ARM M-profile` rather than standalone `M-profile` or `Arm M-profile`. |
| backtrace | 栈回溯 | The frame chain that GDR reports and the inspection that produces it. An unwind step recovers a caller frame. |
| call frame information (CFI) | 调用帧信息（CFI） | Per-PC rules for recovering the caller's registers. DWARF defines `.debug_frame`. The LSB defines `.eh_frame` and the optional index in `.eh_frame_hdr`. |
| call frame instruction | 调用帧指令 | An instruction such as `DW_CFA_def_cfa` that builds or updates the rules. GNU assembler `.cfi_*` directives control the CFI emitted by the assembler. |
| Canonical Frame Address (CFA) | 规范帧地址（CFA） | The frame reference address computed from a register plus a signed offset or from a DWARF expression. Its computation rule can change within a frame. |
| convenience function | 便利函数 | A GDB expression function such as `$gdr_task` or `$gdr_json`. |
| debug adapter | 调试适配器 | The VS Code debug adapter that communicates with GDB, such as `cortex-debug`. |
| DWARF debugging information | DWARF 调试信息 | Type descriptions, source lines, macro information, and other debugging data encoded in DWARF. Write versions as DWARF 4 or DWARF 5. |
| ELF file | ELF 文件 | An Executable and Linking Format file. Its symbol table and DWARF sections can supply different evidence. |
| ELF section | ELF 节 | A unit described by an ELF section header, such as `.debug_frame`. |
| ELF segment | ELF 段 | A unit described by an ELF program header, such as the segment of type `PT_GNU_EH_FRAME`. |
| heap occupancy map | 堆占用图 | The visualization of heap blocks produced by `heap dump` and shown in the extension's heap card. A bitmap is one rendering of the map. |
| JSON schema | JSON schema | The versioned field definitions for GDR API responses. Use JSON response for a returned document and the result name (such as snapshot or backtrace) for its `data`. |
| object reference resolution | 对象引用解析 | Matching a target argument by object name, C symbol, or explicit address. |
| pretty-printer | pretty-printer | The GDB formatter that renders a registered kernel struct as a one-line summary. |
| RT-Thread | RT-Thread | The RTOS name in prose. The CLI selectors are `rtthread` and `rtt`. |
| RTOS adapter | RTOS 适配器 | The GDR implementation that reads and presents one RTOS's state. |
| sized function symbol | 含大小信息的函数符号 | An ELF `STT_FUNC` symbol with a non-zero `st_size`. Avoid translating `sized` as `带尺寸`. |
| unwind tables | 栈展开表 | Tables for recovering caller frames, including EHABI tables and CFI used for unwinding. Name the exact data source (for example, unwind tables or DWARF debugging information) instead of unqualified metadata. |
| version verification | 版本验证 | Checking a requested RTOS version against target evidence. `gdr probe` reports candidate versions and confidence. |
| VS Code | VS Code | The editor that hosts the GDB RTOS Views extension. |

When adding a term, check usages in both languages and record its meaning here.
Add unambiguous substitutions to the Vale rules. Review context where an
expression can name several concepts. [General rule](../../.vale/styles/GDR/Terminology.yml)
· [Simplified Chinese rule](../../.vale/styles/GDR/TerminologyZH.yml)
· [Controlled prose](../../.vale/styles/GDR/ControlledProse.yml)
· [Simplified Chinese controlled prose](../../.vale/styles/GDR/ControlledProseZH.yml)
