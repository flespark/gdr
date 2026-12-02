"""Unit tests for RISC-V instruction control-flow evidence."""

from core.elf import ElfImage, ElfSection


def test_riscv_control_flow_and_epc_store():
    from core.insn_riscv import (
        riscv_cfg_successors,
        riscv_decode_until_return,
        riscv_find_sp_loads_from_symbol,
        riscv_partition_by_sp_loads,
        riscv_reachable_pcs,
        riscv_route_epc_store,
    )

    code = {
        0x1000: ("auipc", 5, 0x10000),
        0x1004: ("lw", 2, 5, 0x10),
        0x1008: ("beq", 10, 0, 0x1014),
        0x100C: ("jal", 1, 0x2000),
        0x1010: ("jal", 0, 0x1018),
        0x1014: ("jal", 0, 0x1014),
        0x1018: ("ret",),
        0x101C: ("nop",),
    }
    succs = riscv_cfg_successors(code)
    assert succs[0x1008] == (0x100C, 0x1014)
    assert succs[0x1010] == (0x1018,)
    assert succs[0x1018] == ()
    assert riscv_reachable_pcs(code, 0x1008) == {0x1008, 0x100C, 0x1010, 0x1014, 0x1018}

    sp_loads = riscv_find_sp_loads_from_symbol(
        code, symbol_addr=0x11010, word=4, mask=0xFFFFFFFF
    )
    assert sp_loads == {0x1004}
    pre, post = riscv_partition_by_sp_loads(code, 0x1000, sp_loads)
    assert pre == {0x1000, 0x1004}
    assert post == {0x1008, 0x100C, 0x1010, 0x1014, 0x1018}

    # Clobbering the mepc carrier register invalidates tracking; valid chain recovers store PC.
    assert (
        riscv_route_epc_store(
            {
                0x1000: ("addi", 6, 5, 4),
                0x1004: ("lui", 6, 0),
                0x1008: ("sw", 6, 2, 0),
            },
            mepc_register=5,
            addend=4,
        )
        is None
    )
    assert (
        riscv_route_epc_store(
            {
                0x1000: ("addi", 6, 5, 4),
                0x1004: ("sw", 6, 2, 0),
            },
            mepc_register=5,
            addend=4,
        )
        == 0x1004
    )

    blob = (0x0001).to_bytes(2, "little") + (0x00008067).to_bytes(4, "little")
    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, blob, 0x4, 1),),
    )
    decoded = riscv_decode_until_return(elf, 0x1000)
    assert list(decoded) == [0x1000, 0x1002]
    assert decoded[0x1002][0] == "ret"


def test_riscv_gp_relaxed_loads_and_static_symbol_resolution():
    from core.elf import CodeSymbol
    from core.insn_riscv import (
        riscv_find_sp_loads_from_symbol,
        riscv_target_loads,
        riscv_update_const_addr,
    )

    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, b"\x00" * 0x40, 0x4, 1),),
        symbols=(
            CodeSymbol("prvTaskExitError.lto_priv.0", 0x1010, 8),
            CodeSymbol("dup_fn.constprop.0", 0x1020, 8),
            CodeSymbol("dup_fn.constprop.1", 0x1030, 8),
        ),
        anchors=(("__global_pointer$", 0x20000), ("pxCurrentTCB", 0x1FC00)),
    )
    code = {
        0x1000: ("lw", 2, 3, -0x400),
        0x1004: ("addi", 5, 3, -0x400),
        0x1008: ("lw", 6, 5, 0),
    }
    assert riscv_target_loads(elf, code) == {2: "pxCurrentTCB", 6: "pxCurrentTCB"}
    assert riscv_find_sp_loads_from_symbol(
        code,
        symbol_addr=0x1FC00,
        word=4,
        mask=0xFFFFFFFF,
        gp_addr=0x20000,
    ) == {0x1000}
    const_addrs: dict[int, int] = {}
    riscv_update_const_addr(
        ("addi", 5, 3, -0x400), 0x1004, 0xFFFFFFFF, const_addrs, gp_addr=0x20000
    )
    assert const_addrs[5] == 0x1FC00

    assert elf.resolve_static_symbol("__global_pointer$") == 0x20000
    assert elf.resolve_static_symbol("prvTaskExitError") == 0x1010
    assert elf.resolve_static_symbol("dup_fn") is None
    assert elf.resolve_static_symbol("missing_fn") is None
