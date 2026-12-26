# Spec Delta

## Purpose

Defines the address width, alignment, and source-path shortening contract for
GDR's table cells, detail values, and backtrace `Source` cells across the
RT-Thread and FreeRTOS adapters, the CLI text renderer, and the JSON rows.

## ADDED Requirements

### Requirement: One shared width per address column and per detail block

When GDR builds a table, it MUST zero-pad every `addr`, `pc`, and `symbol`
column to one shared hex width of at least eight digits, widened to the highest
significant digit in that column. When GDR renders one object's detail block, it
MUST pad every address value of that block to one shared width, including an
address embedded in a longer value. A value that is not an address MUST keep
its own width.

#### Scenario: Backtrace frames share one PC width

- **WHEN** a backtrace contains frames whose program counters need fewer than eight hex digits and frames whose counters need more
- **THEN** GDR renders every `PC` cell zero-padded to one shared width and right-aligned in the frame table

#### Scenario: A 64-bit detail block widens every address value

- **WHEN** one object's detail block mixes a 10-digit address with 8-digit addresses
- **THEN** GDR renders every address value of that block at the 10-digit width, including an address printed next to a payload prefix

#### Scenario: Masks and length prefixes keep their own width

- **WHEN** a detail block or table column carries a bit mask or a message-length prefix
- **THEN** GDR renders that value without address padding

### Requirement: Column alignment follows one declared value

When GDR renders a table, it MUST right-align the data cells of every column
whose `ColumnSpec` alignment is `right`, and it MUST treat an `addr` column as
right-aligned without the adapter declaring it. Table headers MUST stay
left-aligned, and the JSON `columns` metadata MUST report the same alignment
the text renderer applies.

#### Scenario: An address column aligns without a declaration

- **WHEN** an adapter declares an `addr` column with no explicit alignment
- **THEN** GDR right-aligns that column's data cells in the terminal and reports `align: "right"` for it in the JSON columns metadata

#### Scenario: A declared numeric column aligns in the terminal and the panel

- **WHEN** an adapter declares an integer column with `align: "right"`
- **THEN** GDR right-aligns that column's data cells in the terminal and in the plugin grid

### Requirement: Detail blocks align through one adapter funnel

Each adapter MUST declare its detail address keys once and MUST apply the
address-width alignment to every detail block it produces, whether the block
serves one object's detail, a merged detail table, or a consistency check. A
pair appended after a builder returns MUST be aligned with the rest of its
block.

#### Scenario: A pair appended after the builder is aligned

- **WHEN** an adapter appends pairs to a builder's result and renders the block
- **THEN** every address value of the complete block shares one width

#### Scenario: Check-only detail blocks align like rendered ones

- **WHEN** a consistency check reads an object's detail pairs without payload reads
- **THEN** the address values carry the same width as the rendered detail block

### Requirement: Unresolved absolute source paths shorten under ELF-derived roots

When GDR renders a source location whose debug path is absolute and falls
under neither a GDB working directory nor an inferred SDK root, GDR MUST
shorten it under the common directory of the ELF's own compile units, or under
the ELF's directory when no such common directory exists. An ELF whose source
paths are unreadable MUST still yield its own directory.

#### Scenario: A build directory outside the working directory shortens

- **WHEN** a backtrace frame resolves to an absolute source path under the ELF's build tree and the GDB working directory does not contain it
- **THEN** GDR renders the path relative to the ELF-derived root, without the build directory and without left truncation

#### Scenario: A deeply nested build tree under the working directory shortens

- **WHEN** GDB runs in an ancestor directory at least two directory levels above the ELF-derived source root (such as a repository root containing a fixture build directory)
- **THEN** GDR renders the path relative to the deeper ELF-derived root instead of keeping the nested build prefix, while keeping a one-level project subdirectory relative to the working directory

#### Scenario: A redirected capture keeps the shortened path

- **WHEN** GDB writes a backtrace table into a file
- **THEN** every `Source` cell stays a shortened `path:line` value without the ELF build directory; at narrow widths where the elastic `Source` column still shrinks, only the shortened path is left-truncated (`..tail`)

### Requirement: Relocated source paths shorten to their shared tail

When a resolved source path remains absolute because GDB located `fullname`
under a different root than the absolute DWARF `name`, GDR MUST shorten it to
the trailing path segments shared below both roots. When either path is
relative or they share no proper trailing suffix below distinct roots, GDR MUST
keep the resolved path unchanged.

#### Scenario: A moved build tree keeps its shared path tail

- **WHEN** GDB resolves a frame's `fullname` under a relocated root that differs from the absolute DWARF `name` and neither matches a known root
- **THEN** GDR renders the trailing path segments shared below both roots without either machine-specific prefix

#### Scenario: Identical or disjoint absolute paths stay unchanged

- **WHEN** `fullname` and `name` are identical, share no trailing segment, or one is relative while `fullname` exists
- **THEN** GDR keeps the resolved path without stripping a prefix

### Requirement: Prefix-map detection counts compile units only

GDR MUST decide `-ffile-prefix-map` from compile-unit paths alone: one
prefix-mapped compile unit flags the build, while a relative header or a `.`
include directory never does. GDR MUST NOT disable the ELF-derived fallback
roots because a build records either of those.

#### Scenario: An `-I.` header does not disable the fallback roots

- **WHEN** an ELF records a relative header and a `.` include directory next to absolute compile units
- **THEN** GDR treats the build as unmapped and still shortens absolute paths under the ELF-derived roots

#### Scenario: Toolchain units do not mask a prefix-mapped build

- **WHEN** an ELF records one prefix-mapped compile unit and several absolute toolchain compile units
- **THEN** GDR treats the build as prefix mapped
