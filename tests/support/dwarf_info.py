"""Host-side DWARF facts for closed-loop fixture assertions (dev-only).

Reads only the built ELF's debug information; never spawns GDB or QEMU.
"""

from __future__ import annotations

from pathlib import Path


def producer_flags(elf_path: Path) -> frozenset[str]:
    """Return every ``DW_AT_producer`` flag token the ELF's units record.

    Compilation units without a producer (assembler stubs) contribute
    nothing. An unreadable or DWARF-free ELF raises the underlying
    :mod:`elftools` error to the caller's guard.
    """
    from elftools.elf.elffile import ELFFile

    flags: set[str] = set()
    with elf_path.open("rb") as stream:
        dwarf = ELFFile(stream).get_dwarf_info()
        for unit in dwarf.iter_CUs():
            producer = unit.get_top_DIE().attributes.get("DW_AT_producer")
            if producer is None:
                continue
            value = producer.value
            text = (
                value.decode("utf-8", "replace")
                if isinstance(value, bytes)
                else str(value)
            )
            flags.update(text.split())
    return frozenset(flags)
