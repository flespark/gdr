# GDR terminology

Use the term for the concept described in each row. Preserve identifiers,
command aliases, and quoted GDB output verbatim in code spans or code blocks.

| English | 简体中文 | Use for |
| --- | --- | --- |
| backtrace | 栈回溯 | The frame chain that GDR reports and the inspection that produces it. An unwind step recovers a caller frame. |
| convenience function | 便利函数 | A GDB expression function such as `$gdr_task` or `$gdr_json`. |
| debug adapter | 调试适配器 | The VS Code debug adapter that communicates with GDB, such as `cortex-debug`. |
| heap occupancy map | 堆占用图 | The visualization of heap blocks produced by `heap dump` and shown in the extension's heap card. A bitmap is one rendering of the map. |
| JSON envelope | JSON 信封 | The versioned response around a GDR API result. A chunk metadata frame describes the transport of a serialized JSON envelope. |
| object reference resolution | 对象引用解析 | Matching a target argument by object name, C symbol, or explicit address. |
| pretty-printer | pretty-printer | The GDB formatter that renders a registered kernel struct as a one-line summary. |
| RTOS adapter | RTOS 适配器 | The GDR implementation that reads and presents one RTOS's state. |
| version verification | 版本验证 | Checking a requested RTOS version against target evidence. `gdr probe` reports candidate versions and confidence. |
| VS Code | VS Code | The editor that hosts the GDB RTOS Views extension. |

When adding a term, check usages in both languages and record its meaning here.
Add unambiguous substitutions to the Vale rules. Review context where an
expression can name several concepts. [General rule](../../.vale/styles/GDR/Terminology.yml)
· [Simplified Chinese rule](../../.vale/styles/GDR/TerminologyZH.yml)
