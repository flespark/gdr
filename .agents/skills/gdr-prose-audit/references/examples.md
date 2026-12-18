# GDR Prose Audit Examples

Before/After rewrites grounded in GDR code, docs, Chinese user docs, and `CHANGELOG.md`, followed by overcorrection traps to check before finalizing edits.

## Code comments (Python and C)

### Change narration -> counterfactual `# NOTE:`

- **Before**:

  ```python
  # Previously rt_thread.entry alone was checked, which misclassified running
  # threads paused at their entry function as unstarted.
  ```

- **After**:

  ```python
  # NOTE: Unstarted classification requires both saved PC == rt_thread.entry and
  # 0xDEADBEEF in initial callee-saved slots; without the register sentinel check,
  # a running thread halted at entry is misclassified as unstarted.
  ```

### Reviewer-addressed justification -> precondition or delete

- **Before**:

  ```python
  # This is safe because core/gdb_bridge.py already guards target reads and
  # simply returns None when the symbol is absent.
  ```

- **After** (when non-obvious to callers):

  ```python
  # NOTE: Requires eval_identifier() to return None on missing symbols rather
  # than raising gdb.error.
  ```

- **After** (when the immediately preceding line already checks `if sym is None: return None`): delete the comment entirely.

### Control-flow walkthrough -> invariant only

- **Before**:

  ```python
  # First we check whether .eh_frame_hdr is present. If it is, we binary search
  # the FDE table; otherwise we fall back to scanning .eh_frame linearly and
  # return None if nothing matches.
  ```

- **After**: delete the comment; the function body expresses the branch directly.

### Hedge / planning residue -> explicit bound or `# TODO:`

- **Before**:

  ```c
  /* 4 KiB IRQ stack is probably fine for now on microbit. */
  ```

- **After**:

  ```c
  /* 4 KiB .irq_stack accommodates single and two-level nested TIMER0/TIMER1 IRQs;
   * linker assertions reject overlap with .bss or heap. */
  ```

## Python docstrings

### Session/PR vantage -> contract

- **Before**:

  ```python
  def resolve_object(kind: str, query: str) -> ObjectRef:
      """Updated unified resolver (replaces the old per-adapter lookup helpers).

      In this PR we consolidated name, symbol, and address resolution so all
      commands share the same behavior and tests don't duplicate edge cases.
      """
  ```

- **After**:

  ```python
  def resolve_object(kind: str, query: str) -> ObjectRef:
      """Resolve a kernel object by name, symbol, or hex/decimal address.

      Args:
          kind: Adapter object kind (for example, ``"mutex"`` or ``"timer"``).
          query: Object name, static/dynamic symbol, or integer address literal.

      Returns:
          Matched ``ObjectRef`` for the active ``RtosAdapter``.

      Raises:
          AmbiguousObjectError: Multiple objects match *query*.
          ObjectNotFoundError: No object of *kind* matches *query*.
      """
  ```

## Architecture, testing, and boundary docs (`docs/dev/*.md`)

### Vague architectural metaphors -> exact GDR nouns

- **Before**:

  ```markdown
  The adapter exposes a clean boundary and validation gate across the protocol
  surface, normalizing the shape of target data with consistent provenance and
  vocabulary.
  ```

- **After**:

  ```markdown
  `RtosAdapter` validates target ELF sections and DWARF CFI before
  emitting typed `ObjectTable` rows and `JSON response fields` for CLI and
  VSCode consumers.
  ```

### Over-emphasis and decorative adjectives -> controlled emphasis

- **Before**:

  ```markdown
  **Important:** GDR **always** performs **strictly non-intrusive** inspection
  and **never** executes **inferior calls** or **writes target memory** when
  collecting **runtime state**.
  ```

- **After**:

  ```markdown
  GDR inspects halted targets only: it **never executes inferior calls or writes
  target memory** while collecting kernel state.
  ```

### Cross-doc duplication -> one-line summary + relative link

- **Before** (inside `docs/dev/testing.md`):

  ```markdown
  On `microbit`, FreeRTOS builds with `-mcpu=cortex-m0 -mthumb -Og -g3`,
  expands RAM to 256 KiB at `0x20000000`, reserves 4 KiB `.irq_stack` at the
  top of RAM, and boots QEMU with `-global nrf51-soc.sram-size=262144`.
  ```

- **After** (inside `docs/dev/testing.md`):

  ```markdown
  Per-target compiler flags, memory maps, and QEMU boot lines live in
  [`ci/fixture/freertos/README.md`](../../ci/fixture/freertos/README.md).
  ```

### Dead plan-phase labels and roadmap narration -> HEAD contract

- **Before**:

  ```markdown
  Adapter docs follow the staged layout (milestone M2, decision 4 in design §2.1);
  extra targets will be split out in a later PR.
  ```

- **After**:

  ```markdown
  Repository design and reference documents live under `docs/`; keep user-facing
  guides separated from contributor architecture references by audience.
  ```

### Change narration in boundary docs -> present-tense contract

- **Before**:

  ```markdown
  FreeRTOS no longer falls back to frame pointers when DWARF CFI parsing fails,
  which used to produce bogus caller frames on corrupted sections.
  ```

- **After**:

  ```markdown
  GDR refuses frame-pointer fallback whenever DWARF CFI or `EXIDX` metadata
  fails to parse or evaluates with an error; without this restriction, corrupted
  unwind tables emit fabricated caller frames.
  ```

## Chinese user docs (`README.zh-CN.md`)

### Change narration -> present-tense contract

- **Before**:

  ```markdown
  重构后 `rtt backtrace` 不再猜测未验证的端口布局，而是直接返回错误。原来的旧版脚本在缺少栈边界时会继续扫描原始栈内存。
  ```

- **After**:

  ```markdown
  `rtt backtrace` 仅在端口保存布局与栈边界均通过验证时回溯调用栈；缺少栈边界时返回 `stack-bounds-unavailable`，不会扫描原始栈内存。
  ```

### Filler and reviewer justification -> explicit precondition

- **Before**:

  ```markdown
  简单来说，为了安全起见，请确保 GDB 已加载未 strip 的 ELF 文件，暂时够用。
  ```

- **After**:

  ```markdown
  GDB 必须加载包含 DWARF 调试信息的未 strip `.elf` 镜像；缺少符号或 `-g3` 宏信息时，受影响的配置探测会降级为默认值并输出警告。
  ```

## `CHANGELOG.md`

### Same-cycle CI, fixture, and test-fix noise -> delete

- **Before**:

  ```markdown
  ### Fixed

  - Fixed flaky QEMU timeout in `tests/integration/rtthread/test_backtrace.py`
    and adjusted `ci/fixture/rtthread/patches/microbit/4.0.5/` linker script.
  - Updated `.cnb.yml` validate job and added unit tests for `docs_gate.py`.
  ```

- **After**: omit both bullets from `CHANGELOG.md`; CI, fixture, and test-only adjustments stay in commit history or `openspec/changes/<change>/`.

### Implementation narration -> user-visible behavior

- **Before**:

  ```markdown
  ### Changed

  - Refactored `core/api.py` and `core/backtrace/unwind_gdb.py` to remove the
    old `port` and duplicate `isa` dict keys and bump `SCHEMA_VERSION` to 3.
  ```

- **After**:

  ```markdown
  ### Changed

  - Backtrace JSON uses canonical `architecture` and `abi` fields (replacing
    `port` and duplicate `isa`); the JSON schema version is `3`.
  ```

## Overcorrection traps

Check every rewritten passage against these six failure modes before finishing:

1. **Dropping a counterfactual hazard when cutting change narration**:
   - *Wrong*: Deleting `"Previously X was missing so Y broke"` without keeping `"Without X, Y happens."`
   - *Right*: Convert the regression reason into a present-tense counterfactual invariant so maintainers do not reintroduce the bug.
2. **Weakening a modality (`must` / `never` / `refuses`)**:
   - *Wrong*: Rewriting `"Frame-pointer fallback is prohibited whenever CFI fails to parse"` as `"Frame-pointer fallback is avoided on CFI errors."`
   - *Right*: Preserve the exact modality and stop reason (`refuses`, `must`, `never`, `fault-frame-imprecise`, `smp-no-context`).
3. **Destroying exact repository or technical terms to dodge a metaphor list**:
   - *Wrong*: Renaming `tests/unit/core/test_boundary.py` or `docs/dev/backtrace.md` references, or replacing `ELF section` / `DWARF CFI` with vaguer words to avoid a warning.
   - *Right*: Keep exact filenames, symbols, and technical terms; replace only abstract filler metaphors (`seam`, `shape`, `surface`, `vocabulary`, `provenance`).
4. **Deleting a legitimate `# NOTE:` contract comment**:
   - *Wrong*: Stripping `# NOTE: strip_typedefs().unqualified().tag is required for typedef-spelled struct values` because it looks explanatory.
   - *Right*: Keep `# NOTE:` comments that document GDB Python API traps, kernel ABI quirks (such as `0xDEADBEEF` initial slots or E310 `mepc` overwrite on nested traps), or ordering invariants not visible in the code.
5. **Over-pruning `CHANGELOG.md` by dropping user-visible breaking changes**:
   - *Wrong*: Deleting a `GDR_API_SCHEMA_VERSION` bump or CLI flag rename while cleaning `CHANGELOG.md`.
   - *Right*: Delete only internal refactors, CI/fixture mechanics, and same-cycle test fixes; keep every user- or client-visible contract change.
6. **Meeting a `docs/budgets.json` ceiling by deleting constraints instead of relocating**:
   - *Wrong*: Trimming exclusion clauses or error codes from `docs/dev/architecture.md` or `docs/dev/testing.md` to pass `docs_gate.py`.
   - *Right*: Relocate descendant detail (such as per-target build options or experiment logs) to its owning child doc first, condense filler second, and raise `docs/budgets.json` only with justification when every remaining clause belongs in that document.
