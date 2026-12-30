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


def test_riscv_decoder_and_parser_edge_cases():
    import pytest

    from core.elf import CodeSymbol
    from core.insn_riscv import (
        EvidenceError,
        RiscvCodeParser,
        riscv_code_decoder,
        riscv_decode_until_return,
        riscv_find_sp_loads_from_symbol,
        riscv_initial_const_addrs,
        riscv_route_epc_store,
        riscv_store_completion_slots,
        riscv_target_loads,
        riscv_update_const_addr,
    )

    # 32-bit sub and compressed edge cases
    assert riscv_code_decoder(0x407302B3, 4, 0x1000, 64) == ("sub", 5, 6, 7)
    assert riscv_code_decoder(0xC509, 2, 0x1000, 64) == ("beq", 10, 0, 0x100A)
    assert riscv_code_decoder(0xE509, 2, 0x1000, 64) == ("bne", 10, 0, 0x100A)
    assert riscv_code_decoder(0x0002, 2, 0x1000, 64) == ("nop",)
    assert riscv_code_decoder(0x0040, 2, 0x1000, 64) == ("addi", 8, 2, 4)

    for word in (0x6101, 0x6281, 0x9C01, 0x2001, 0x0000):
        with pytest.raises(EvidenceError, match="unsupported compressed"):
            riscv_code_decoder(word, 2, 0x1000, 64)

    # RiscvCodeParser: RV32 properties, next_address, expect mismatch, odd/truncated/budget
    rv32_blob = (0x0001).to_bytes(2, "little") + (0x00008067).to_bytes(4, "little")
    rv32 = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, rv32_blob, 0x4, 1),),
        symbols=(CodeSymbol("fn", 0x1000, 6),),
        anchors=(("fn", 0x1000),),
    )
    parser32 = RiscvCodeParser(rv32, "fn")
    assert parser32.load == "lw" and parser32.store == "sw"
    assert parser32.next_address(0x1000) == 0x1002
    assert parser32.next_address(0x1002) == 0x1006
    with pytest.raises(EvidenceError, match="instruction unavailable"):
        parser32.next_address(0x2000)
    with pytest.raises(EvidenceError, match="instruction mismatch"):
        parser32.expect("ret")

    # Odd section length triggers raw is None at the final byte
    odd_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, b"\x01\x00\x67", 0x4, 1),),
        anchors=(("fn", 0x1000),),
    )
    with pytest.raises(EvidenceError, match="instruction unavailable"):
        RiscvCodeParser(odd_elf, "fn").instructions()
    odd_take = RiscvCodeParser(odd_elf, "fn")
    assert odd_take.take() == ("nop",)
    with pytest.raises(EvidenceError, match="instruction unavailable"):
        odd_take.take()

    # 32-bit opcode starting at end - 2
    trunc32_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, b"\x67\x80", 0x4, 1),),
        anchors=(("fn", 0x1000),),
    )
    with pytest.raises(EvidenceError, match="instruction outside code range"):
        RiscvCodeParser(trunc32_elf, "fn").instructions()
    with pytest.raises(EvidenceError, match="instruction unavailable"):
        RiscvCodeParser(trunc32_elf, "fn").take()

    # Budget exceeded in instructions() (> 2048 instructions)
    long_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, b"\x01\x00" * 2049, 0x4, 1),),
        anchors=(("fn", 0x1000),),
    )
    with pytest.raises(EvidenceError, match="instruction budget exceeded"):
        RiscvCodeParser(long_elf, "fn").instructions()

    # load_symbol failure paths
    auipc_x10 = (0x00000517).to_bytes(4, "little")
    ld_x10 = (0x00853503).to_bytes(4, "little")
    nop32 = (0x00000013).to_bytes(4, "little")
    for seq, name in (
        (nop32 + ld_x10, "val"),
        (auipc_x10 + nop32, "val"),
        (auipc_x10 + (0x00853583).to_bytes(4, "little"), "val"),
        (auipc_x10 + ld_x10, "wrong_name"),
    ):
        ls_elf = ElfImage(
            pointer_size=8,
            endian="little",
            machine=243,
            sections=(ElfSection(".text", 0x1000, seq, 0x4, 1),),
            anchors=(("fn", 0x1000), ("val", 0x1008)),
        )
        with pytest.raises(EvidenceError, match="symbol load mismatch"):
            RiscvCodeParser(ls_elf, "fn").load_symbol(10, name)

    # riscv_initial_const_addrs, riscv_target_loads, riscv_update_const_addr
    assert riscv_initial_const_addrs(gp_addr=0x20000) == {3: 0x20000}
    assert riscv_initial_const_addrs(rv32) == {}
    dup_elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, b"\x00" * 16, 0x4, 1),),
        anchors=(("a", 0x2000), ("b", 0x2000)),
    )
    assert (
        riscv_target_loads(
            dup_elf,
            {
                0x1000: ("auipc", 10, 0x1000),
                0x1004: ("lw", 10, 10, 0),
            },
        )
        == {}
    )

    consts: dict[int, int] = {5: 0x1000}
    riscv_update_const_addr(("auipc", 0, 0x1000), 0x1000, 0xFFFFFFFF, consts)
    assert 0 not in consts
    riscv_update_const_addr(("lui", 6, 0x20000), 0x1004, 0xFFFFFFFF, consts)
    assert consts[6] == 0x20000
    riscv_update_const_addr(("lui", 0, 0x20000), 0x1008, 0xFFFFFFFF, consts)
    assert 0 not in consts
    riscv_update_const_addr(("addi", 7, 0, 0x123), 0x100C, 0xFFFFFFFF, consts)
    assert consts[7] == 0x123
    riscv_update_const_addr(("addi", 7, 9, 4), 0x1010, 0xFFFFFFFF, consts)
    assert 7 not in consts
    riscv_update_const_addr(("add", 8, 0, 6), 0x1014, 0xFFFFFFFF, consts)
    assert consts[8] == 0x20000
    riscv_update_const_addr(("add", 9, 6, 0), 0x1018, 0xFFFFFFFF, consts)
    assert consts[9] == 0x20000
    riscv_update_const_addr(("add", 8, 6, 5), 0x101C, 0xFFFFFFFF, consts)
    assert 8 not in consts
    riscv_update_const_addr(("add", 0, 0, 6), 0x1020, 0xFFFFFFFF, consts)
    assert 0 not in consts

    # riscv_store_completion_slots
    slots = riscv_store_completion_slots(
        {
            0x1000: ("sd", 1, 2, 8),
            0x1004: ("sd", 1, 2, 8),  # duplicate ignored
            0x1008: ("sd", 8, 3, 16),  # wrong base ignored
            0x100C: ("sd", 8, 2, 16),
        },
        "sd",
        expected_offsets={8: 16, 1: 8},
    )
    assert slots == ((1, 8, 0x1004), (8, 16, 0x1010))
    assert (
        riscv_store_completion_slots(
            {0x1000: ("addi", 1, 0, 0), 0x1004: ("sd", 1, 2, 8)},
            "sd",
            expected_offsets={1: 8},
        )
        is None
    )

    # riscv_find_sp_loads_from_symbol & riscv_route_epc_store remaining branches
    assert (
        riscv_find_sp_loads_from_symbol(
            {0x1000: ("lw", 2, 10, 0), 0x1004: ("lw", 2, 3, 4)},
            symbol_addr=0x2000,
            word=4,
            mask=0xFFFFFFFF,
            gp_addr=0x2000,
        )
        == set()
    )
    assert (
        riscv_route_epc_store(
            {
                0x1000: ("addi", 6, 5, 4),
                0x1004: ("addi", 6, 9, 0),  # unknown source clears reg 6
                0x1008: ("beq", 10, 0, 0x100C),  # non-writing op
                0x100C: ("sw", 6, 2, 0),
            },
            mepc_register=5,
            addend=4,
        )
        is None
    )

    # riscv_decode_until_return error branches
    with pytest.raises(EvidenceError, match="code anchor unavailable"):
        riscv_decode_until_return(rv32, 0x2000)
    with pytest.raises(EvidenceError, match="code anchor unavailable"):
        riscv_decode_until_return(rv32, 0x1001)
    with pytest.raises(EvidenceError, match="instruction unavailable"):
        riscv_decode_until_return(odd_elf, 0x1000)
    with pytest.raises(EvidenceError, match="instruction outside code range"):
        riscv_decode_until_return(trunc32_elf, 0x1000)
    with pytest.raises(EvidenceError, match="instruction budget exceeded"):
        riscv_decode_until_return(long_elf, 0x1000, limit=4)


def test_riscv_decoder_full_instruction_set_and_frame_helpers():
    import pytest

    from core.elf import CodeSymbol
    from core.insn_riscv import (
        EvidenceError,
        RiscvCodeParser,
        riscv_all_store_offsets,
        riscv_code_decoder,
        riscv_frame_accesses,
        riscv_slot_map,
        riscv_stack_frame_size,
    )

    def _i(op: int, rd: int, fn: int, rs: int, imm: int) -> int:
        return ((imm & 0xFFF) << 20) | (rs << 15) | (fn << 12) | (rd << 7) | op

    # 32-bit xori, addiw, csrw, csrs, branches, invalid size
    assert riscv_code_decoder(_i(0x13, 5, 4, 6, 7), 4, 0x1000, 64) == ("xori", 5, 6, 7)
    assert riscv_code_decoder(_i(0x1B, 5, 0, 6, -4), 4, 0x1000, 64) == (
        "addiw",
        5,
        6,
        -4,
    )
    assert riscv_code_decoder(_i(0x73, 0, 1, 5, 0x300), 4, 0x1000, 64) == (
        "csrw",
        0x300,
        5,
    )
    assert riscv_code_decoder(_i(0x73, 0, 2, 5, 0x300), 4, 0x1000, 64) == (
        "csrs",
        0x300,
        5,
    )
    assert riscv_code_decoder(0x00000063, 4, 0x1000, 64) == ("beq", 0, 0, 0x1000)
    assert riscv_code_decoder(0x00001063, 4, 0x1000, 64) == ("bne", 0, 0, 0x1000)
    assert riscv_code_decoder(0x00004063, 4, 0x1000, 64) == ("blt", 0, 0, 0x1000)
    assert riscv_code_decoder(0x00005063, 4, 0x1000, 64) == ("bge", 0, 0, 0x1000)
    assert riscv_code_decoder(0x00006063, 4, 0x1000, 64) == ("bltu", 0, 0, 0x1000)
    assert riscv_code_decoder(0x00007063, 4, 0x1000, 64) == ("bgeu", 0, 0, 0x1000)
    with pytest.raises(EvidenceError, match="invalid instruction size"):
        riscv_code_decoder(0, 3, 0x1000, 64)

    # Compressed instructions: q1/q2/q0
    assert riscv_code_decoder(0x4515, 2, 0x1000, 64) == ("addi", 10, 0, 5)
    assert riscv_code_decoder(0x2505, 2, 0x1000, 64) == ("addiw", 10, 10, 1)
    assert riscv_code_decoder(0x6141, 2, 0x1000, 64) == ("addi", 2, 2, 16)
    assert riscv_code_decoder(0x62A1, 2, 0x1000, 64) == ("lui", 5, 0x8000)
    assert riscv_code_decoder(0x8105, 2, 0x1000, 64) == ("srli", 10, 10, 1)
    assert riscv_code_decoder(0x8505, 2, 0x1000, 64) == ("srai", 10, 10, 1)
    assert riscv_code_decoder(0x8905, 2, 0x1000, 64) == ("andi", 10, 10, 1)
    assert riscv_code_decoder(0x8D0D, 2, 0x1000, 64) == ("sub", 10, 10, 11)
    assert riscv_code_decoder(0x8D2D, 2, 0x1000, 64) == ("xor", 10, 10, 11)
    assert riscv_code_decoder(0x8D4D, 2, 0x1000, 64) == ("or", 10, 10, 11)
    assert riscv_code_decoder(0x8D6D, 2, 0x1000, 64) == ("and", 10, 10, 11)
    assert riscv_code_decoder(0x0506, 2, 0x1000, 64) == ("slli", 10, 10, 1)
    assert riscv_code_decoder(0x4502, 2, 0x1000, 64) == ("lw", 10, 2, 0)
    assert riscv_code_decoder(0x6502, 2, 0x1000, 64) == ("ld", 10, 2, 0)
    assert riscv_code_decoder(0x8282, 2, 0x1000, 64) == ("jalr", 0, 5, 0)
    assert riscv_code_decoder(0x9282, 2, 0x1000, 64) == ("jalr", 1, 5, 0)
    assert riscv_code_decoder(0x8532, 2, 0x1000, 64) == ("add", 10, 0, 12)
    assert riscv_code_decoder(0x9532, 2, 0x1000, 64) == ("add", 10, 10, 12)
    assert riscv_code_decoder(0xC02A, 2, 0x1000, 64) == ("sw", 10, 2, 0)
    assert riscv_code_decoder(0xE02A, 2, 0x1000, 64) == ("sd", 10, 2, 0)
    assert riscv_code_decoder(0x4108, 2, 0x1000, 64) == ("lw", 10, 10, 0)
    assert riscv_code_decoder(0x6108, 2, 0x1000, 64) == ("ld", 10, 10, 0)
    assert riscv_code_decoder(0xC02E, 2, 0x1000, 64) == ("sw", 11, 2, 0)
    assert riscv_code_decoder(0xE02E, 2, 0x1000, 64) == ("sd", 11, 2, 0)
    assert riscv_code_decoder(0x6108, 2, 0x1000, 32) == ("flw", 10, 10, 0)
    assert riscv_code_decoder(0xE028, 2, 0x1000, 32) == ("fsw", 10, 8, 64)
    assert riscv_code_decoder(0xE02A, 2, 0x1000, 32) == ("fsw", 10, 2, 0)
    with pytest.raises(EvidenceError, match="non-integer compressed"):
        riscv_code_decoder(0x6108, 2, 0x1000, 16)
    with pytest.raises(EvidenceError, match="non-integer compressed"):
        riscv_code_decoder(0xE028, 2, 0x1000, 16)

    # RiscvCodeParser: invalid range, terminal hit, take cursor exhausted, expect & load_symbol success
    blob = (
        _i(0x13, 5, 0, 0, 1).to_bytes(4, "little")
        + (0x00000517).to_bytes(4, "little")  # auipc x10, 0 -> 0x1004
        + (0x00C53503).to_bytes(4, "little")  # ld x10, 12(x10) -> 0x1010
        + (0x00008067).to_bytes(4, "little")  # ret
    )
    elf = ElfImage(
        pointer_size=8,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, blob, 0x4, 1),),
        symbols=(
            CodeSymbol("fn", 0x1000, 0x10),
            CodeSymbol("bad_range", 0x1000, 0x100),
        ),
        anchors=(("fn", 0x1000), ("bad_range", 0x1000), ("val", 0x1010)),
    )
    with pytest.raises(EvidenceError, match="invalid code range"):
        RiscvCodeParser(elf, "bad_range")

    parser = RiscvCodeParser(elf, "fn")
    term_decoded = parser.instructions(terminal=("ret",))
    assert list(term_decoded.values()) == [
        ("addi", 5, 0, 1),
        ("auipc", 10, 0),
        ("ld", 10, 10, 12),
        ("ret",),
    ]
    parser.expect("addi", 5, 0, 1)
    parser.load_symbol(10, "val")
    assert parser.take() == ("ret",)
    with pytest.raises(EvidenceError, match="instruction unavailable"):
        parser.take()

    # Frame helper maps and stack frame size
    code = {
        0x1000: ("addi", 2, 2, -32),
        0x1004: ("sd", 1, 2, 8),
        0x1008: ("sd", 8, 2, 16),
        0x100C: ("sd", 9, 3, 24),
        0x1010: ("ld", 5, 2, 16),
    }
    stores = riscv_frame_accesses(code, "store", 2)
    assert stores == {8: {1}, 16: {8}}
    assert riscv_frame_accesses(code, "load", 2) == {16: {5}}
    assert riscv_all_store_offsets(code, 2) == {8, 16}
    assert riscv_slot_map(stores) == {1: {8}, 8: {16}}
    assert riscv_slot_map({}) == {}
    assert riscv_stack_frame_size(code) == 32
    assert (
        riscv_stack_frame_size(
            {0x1000: ("addi", 2, 2, -8), 0x1004: ("addi", 2, 2, -16)}
        )
        is None
    )


def test_riscv_decoder_nonzero_fields_and_all_helper_variants():
    import pytest

    from core.elf import CodeSymbol
    from core.insn_riscv import (
        EvidenceError,
        RiscvCodeParser,
        riscv_all_store_offsets,
        riscv_cfg_successors,
        riscv_code_decoder,
        riscv_decode_until_return,
        riscv_find_sp_loads_from_symbol,
        riscv_frame_accesses,
        riscv_initial_const_addrs,
        riscv_partition_by_sp_loads,
        riscv_reachable_pcs,
        riscv_route_epc_store,
        riscv_stack_frame_size,
        riscv_store_completion_slots,
        riscv_target_loads,
        riscv_update_const_addr,
        riscv_written_register,
    )

    def _i(op: int, rd: int, fn: int, rs: int, imm: int) -> int:
        return ((imm & 0xFFF) << 20) | (rs << 15) | (fn << 12) | (rd << 7) | op

    def _r(op: int, rd: int, fn3: int, rs1: int, rs2: int, fn7: int) -> int:
        return (fn7 << 25) | (rs2 << 20) | (rs1 << 15) | (fn3 << 12) | (rd << 7) | op

    def _s(op: int, rs1: int, rs2: int, imm: int, fn3: int) -> int:
        return (
            (((imm >> 5) & 0x7F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (fn3 << 12)
            | ((imm & 0x1F) << 7)
            | op
        )

    def _b(rs1: int, rs2: int, imm: int, fn3: int) -> int:
        return (
            (((imm >> 12) & 1) << 31)
            | (((imm >> 5) & 0x3F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (fn3 << 12)
            | (((imm >> 1) & 0xF) << 8)
            | (((imm >> 11) & 1) << 7)
            | 99
        )

    def _j(rd: int, imm: int) -> int:
        return (
            (((imm >> 20) & 1) << 31)
            | (((imm >> 1) & 0x3FF) << 21)
            | (((imm >> 11) & 1) << 20)
            | (((imm >> 12) & 0xFF) << 12)
            | (rd << 7)
            | 111
        )

    # 32-bit encodings with non-zero bits across every sub-field
    assert riscv_code_decoder(_i(19, 5, 6, 6, -321), 4, 0x1000, 64) == (
        "ori",
        5,
        6,
        -321,
    )
    assert riscv_code_decoder(_i(19, 5, 1, 6, 35), 4, 0x1000, 64) == ("slli", 5, 6, 35)
    assert riscv_code_decoder(_i(19, 5, 5, 6, 35), 4, 0x1000, 64) == ("srli", 5, 6, 35)
    with pytest.raises(EvidenceError):
        riscv_code_decoder(_i(19, 5, 1, 6, 35), 4, 0x1000, 32)
    with pytest.raises(EvidenceError):
        riscv_code_decoder(_i(19, 5, 5, 6, 35), 4, 0x1000, 32)
    with pytest.raises(EvidenceError):
        riscv_code_decoder(_i(19, 5, 5, 6, 0x401), 4, 0x1000, 64)
    with pytest.raises(EvidenceError):
        riscv_code_decoder(_i(3, 5, 3, 6, 8), 4, 0x1000, 32)
    with pytest.raises(EvidenceError):
        riscv_code_decoder(_s(35, 2, 5, 8, 3), 4, 0x1000, 32)
    with pytest.raises(EvidenceError):
        riscv_code_decoder(_i(27, 5, 0, 6, 1), 4, 0x1000, 32)

    assert riscv_code_decoder(_r(51, 5, 3, 6, 7, 0), 4, 0x1000, 64) == ("sltu", 5, 6, 7)
    assert riscv_code_decoder(_r(51, 5, 0, 6, 7, 1), 4, 0x1000, 64) == ("mul", 5, 6, 7)
    assert riscv_code_decoder(0x10200073, 4, 0x1000, 64) == ("sret",)
    assert riscv_code_decoder(_b(5, 6, -2060, 0), 4, 0x2000, 64) == (
        "beq",
        5,
        6,
        0x2000 - 2060,
    )
    assert riscv_code_decoder(_b(5, 6, 2062, 1), 4, 0x2000, 64) == (
        "bne",
        5,
        6,
        0x2000 + 2062,
    )
    assert riscv_code_decoder(_j(1, -4100), 4, 0x4000, 64) == ("jal", 1, 0x4000 - 4100)
    assert riscv_code_decoder(_j(5, 0x12346), 4, 0x4000, 64) == (
        "jal",
        5,
        0x4000 + 0x12346,
    )
    assert riscv_code_decoder(_i(103, 5, 0, 6, -12), 4, 0x1000, 64) == (
        "jalr",
        5,
        6,
        -12,
    )

    # Compressed encodings with ALL offset/imm bits active (positive & negative)
    assert riscv_code_decoder(0x157D, 2, 0x1000, 64) == ("addi", 10, 10, -1)
    assert riscv_code_decoder(0x557D, 2, 0x1000, 64) == ("addi", 10, 0, -1)
    assert riscv_code_decoder(0x357D, 2, 0x1000, 64) == ("addiw", 10, 10, -1)
    assert riscv_code_decoder(0x717D, 2, 0x1000, 64) == ("addi", 2, 2, -16)
    assert riscv_code_decoder(0x617D, 2, 0x1000, 64) == ("addi", 2, 2, 496)
    assert riscv_code_decoder(0x72FD, 2, 0x1000, 64) == ("lui", 5, -0x1000)
    assert riscv_code_decoder(0x917D, 2, 0x1000, 64) == ("srli", 10, 10, 63)
    assert riscv_code_decoder(0x957D, 2, 0x1000, 64) == ("srai", 10, 10, 63)
    assert riscv_code_decoder(0x997D, 2, 0x1000, 64) == ("andi", 10, 10, -1)
    assert riscv_code_decoder(0xCDFD, 2, 0x2000, 64) == ("beq", 11, 0, 0x2000 + 254)
    assert riscv_code_decoder(0xFD7D, 2, 0x2000, 64) == ("bne", 10, 0, 0x2000 - 2)
    assert riscv_code_decoder(0xBFF5, 2, 0x2000, 64) == ("jal", 0, 0x2000 - 4)
    assert riscv_code_decoder(0xAD7D, 2, 0x2000, 64) == ("jal", 0, 0x2000 + 1726)
    assert riscv_code_decoder(0x157E, 2, 0x1000, 64) == ("slli", 10, 10, 63)
    assert riscv_code_decoder(0x557E, 2, 0x1000, 64) == ("lw", 10, 2, 252)
    assert riscv_code_decoder(0x757E, 2, 0x1000, 64) == ("ld", 10, 2, 504)
    assert riscv_code_decoder(0xDF7E, 2, 0x1000, 64) == ("sw", 31, 2, 188)
    assert riscv_code_decoder(0xDFFE, 2, 0x1000, 64) == ("sw", 31, 2, 252)
    assert riscv_code_decoder(0xFF7E, 2, 0x1000, 64) == ("sd", 31, 2, 440)
    assert riscv_code_decoder(0xFFFE, 2, 0x1000, 64) == ("sd", 31, 2, 504)
    assert riscv_code_decoder(0x1FE8, 2, 0x1000, 64) == ("addi", 10, 2, 1020)
    assert riscv_code_decoder(0x5CE8, 2, 0x1000, 64) == ("lw", 10, 9, 124)
    assert riscv_code_decoder(0x7CE8, 2, 0x1000, 64) == ("ld", 10, 9, 248)
    assert riscv_code_decoder(0xDCE8, 2, 0x1000, 64) == ("sw", 10, 9, 124)
    assert riscv_code_decoder(0xFCE8, 2, 0x1000, 64) == ("sd", 10, 9, 248)
    with pytest.raises(EvidenceError):
        riscv_code_decoder(0x0502, 2, 0x1000, 64)  # c.slli shamt==0
    with pytest.raises(EvidenceError):
        riscv_code_decoder(0x1502, 2, 0x1000, 32)  # c.slli shamt>=32 on rv32
    with pytest.raises(EvidenceError):
        riscv_code_decoder(0x9501, 2, 0x1000, 32)  # c.srai on rv32

    # riscv_written_register covers every mnemonic and rd==0
    for mnemonic in (
        "lw",
        "ld",
        "addi",
        "addiw",
        "andi",
        "ori",
        "xori",
        "slli",
        "srli",
        "srai",
        "add",
        "sub",
        "sltu",
        "xor",
        "or",
        "and",
        "mul",
        "auipc",
        "lui",
        "csrr",
        "jal",
        "jalr",
    ):
        assert riscv_written_register((mnemonic, 5, 0, 0)) == 5
        assert riscv_written_register((mnemonic, 0, 0, 0)) is None
    assert riscv_written_register(("sw", 5, 2, 0)) is None
    assert riscv_written_register(("nop",)) is None

    # Frame helpers with 32-bit sw/lw and boundary checks
    code32 = {
        0x1000: ("addi", 2, 2, -16),
        0x1004: ("sw", 1, 2, 4),
        0x1008: ("lw", 5, 2, 8),
        0x100C: ("sw", 8, 3, 12),
    }
    assert riscv_frame_accesses(code32, "store", 2) == {4: {1}}
    assert riscv_frame_accesses(code32, "load", 2) == {8: {5}}
    assert riscv_all_store_offsets(code32, 2) == {4}
    assert (
        riscv_stack_frame_size(
            {0x1000: ("addi", 2, 3, -16), 0x1004: ("addi", 2, 2, 16)}
        )
        is None
    )

    # Helper functions: initial_const_addrs, target_loads, update_const_addr, store_completion_slots, cfg, sp_loads, epc_store, decode_until_return
    elf64 = ElfImage(
        pointer_size=8,
        endian="little",
        machine=243,
        sections=(
            ElfSection(
                ".text",
                0x1000,
                (0x00000517).to_bytes(4, "little") + (0x00008067).to_bytes(4, "little"),
                0x4,
                1,
            ),
        ),
        symbols=(CodeSymbol("fn", 0x1000, 8),),
        anchors=(
            ("fn", 0x1000),
            ("__global_pointer$", 0x1_0000_0000 + 0x2000),
            ("sym", 0x2000),
        ),
    )
    assert riscv_initial_const_addrs(elf64) == {3: 0x1_0000_2000}
    assert riscv_initial_const_addrs(elf64, gp_addr=0x4000) == {3: 0x4000}
    assert riscv_target_loads(elf64, {0x1000: ("ld", 5, 3, -0x1_0000_0000)}) == {
        5: "sym"
    }

    ca: dict[int, int] = {}
    riscv_update_const_addr(("auipc", 5, 0x1000), 0x1000, 0xFFFFFFFF, ca)
    assert ca == {5: 0x2000}
    riscv_update_const_addr(("addi", 5, 5, -4), 0x1004, 0xFFFFFFFF, ca)
    assert ca == {5: 0x1FFC}
    riscv_update_const_addr(("add", 6, 5, 0), 0x1008, 0xFFFFFFFF, ca)
    assert ca == {5: 0x1FFC, 6: 0x1FFC}
    riscv_update_const_addr(("lw", 5, 2, 0), 0x100C, 0xFFFFFFFF, ca)
    assert ca == {6: 0x1FFC}

    assert (
        riscv_store_completion_slots(
            {0x1000: ("sw", 1, 2, 4), 0x1004: ("sw", 8, 2, 12)},
            "sw",
            expected_offsets={1: 4, 8: 8},
        )
        is None
    )
    assert riscv_store_completion_slots(
        {0x1000: ("sw", 1, 2, 4), 0x1004: ("addi", 1, 0, 0)},
        "sw",
        expected_offsets={1: 4},
    ) == ((1, 4, 0x1004),)

    cfg_code = {
        0x1000: ("beq", 5, 0, 0x9999),  # branch target outside code
        0x1004: ("jal", 0, 0x9999),  # jump outside code
        0x1008: ("jalr", 0, 1, 0),
        0x100C: ("mret",),
        0x1010: ("nop",),
    }
    assert riscv_cfg_successors(cfg_code) == {
        0x1000: (0x1004,),
        0x1004: (),
        0x1008: (),
        0x100C: (),
        0x1010: (),
    }
    assert riscv_reachable_pcs(cfg_code, 0x9999) == set()
    pre, post = riscv_partition_by_sp_loads(
        {0x1000: ("nop",), 0x1004: ("lw", 2, 3, 0), 0x1008: ("beq", 5, 0, 0x1000)},
        0x1000,
        {0x1004},
    )
    assert pre == {0x1000, 0x1004} and post == {0x1000, 0x1004, 0x1008}

    assert riscv_find_sp_loads_from_symbol(
        {0x1000: ("ld", 2, 3, 0x10)},
        symbol_addr=0x2010,
        word=8,
        mask=0xFFFFFFFFFFFFFFFF,
        gp_addr=0x2000,
    ) == {0x1000}
    assert (
        riscv_route_epc_store(
            {
                0x1000: ("addi", 6, 5, 4),
                0x1004: ("sw", 6, 3, 0),  # base != 2
                0x1008: ("sw", 6, 2, 4),  # offset != 0
                0x100C: ("sd", 6, 2, 0),
            },
            mepc_register=5,
            addend=4,
            store_ops=("sd",),
        )
        == 0x100C
    )

    # decode_until_return: jalr terminal, start == section end rejected, start == section start works
    with pytest.raises(EvidenceError, match="code anchor unavailable"):
        riscv_decode_until_return(elf64, 0x1008)
    ret_map = riscv_decode_until_return(elf64, 0x1000, limit=2)
    assert list(ret_map) == [0x1000, 0x1004]

    # RiscvCodeParser: end_symbol, 2048-instruction limit boundary, load_symbol after cursor advance
    p2 = RiscvCodeParser(elf64, "fn")
    assert p2.end == 0x1008
    two_syms = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".text", 0x1000, b"\x01\x00" * 2048, 0x4, 1),),
        anchors=(("fn", 0x1000), ("end_fn", 0x1000 + 4096)),
    )
    p2048 = RiscvCodeParser(two_syms, "fn", "end_fn")
    assert len(p2048.instructions()) == 2048

    # Kill remaining mutants: exact 32-bit/compressed opcodes, xlen boundaries, exact error strings,
    # non-exec sections, default limit=128, and clobbering tracked registers.
    assert riscv_code_decoder(_r(51, 5, 0, 6, 7, 0), 4, 0x1000, 64) == ("add", 5, 6, 7)
    assert riscv_code_decoder(_r(51, 5, 4, 6, 7, 0), 4, 0x1000, 64) == ("xor", 5, 6, 7)
    assert riscv_code_decoder(_r(51, 5, 6, 6, 7, 0), 4, 0x1000, 64) == ("or", 5, 6, 7)
    assert riscv_code_decoder(_r(51, 5, 7, 6, 7, 0), 4, 0x1000, 64) == ("and", 5, 6, 7)
    assert riscv_code_decoder(0x800002B7, 4, 0x1000, 64) == ("lui", 5, -0x80000000)
    assert riscv_code_decoder(0x30200073, 4, 0x1000, 64) == ("mret",)
    assert riscv_code_decoder(_s(35, 2, 5, 16, 3), 4, 0x1000, 64) == ("sd", 5, 2, 16)
    assert riscv_code_decoder(_b(5, 6, 0x820, 0), 4, 0x1000, 64) == (
        "beq",
        5,
        6,
        0x1820,
    )
    assert riscv_code_decoder(0x2021, 2, 0x1000, 32) == ("jal", 1, 0x1008)
    assert riscv_code_decoder(0x0005, 2, 0x1000, 64) == ("nop",)
    assert riscv_code_decoder(0x0281, 2, 0x1000, 64) == ("nop",)
    assert riscv_code_decoder(0xA401, 2, 0x1000, 64) == ("jal", 0, 0x1200)
    assert riscv_code_decoder(0x6125, 2, 0x1000, 64) == ("addi", 2, 2, 96)
    assert riscv_code_decoder(0x6109, 2, 0x1000, 64) == ("addi", 2, 2, 128)

    for fn_call, expected_msg in (
        (
            lambda: riscv_code_decoder(_i(19, 5, 1, 6, 32), 4, 0x1000, 32),
            "unsupported instruction",
        ),
        (
            lambda: riscv_code_decoder(_i(19, 5, 5, 6, 32), 4, 0x1000, 32),
            "unsupported instruction",
        ),
        (lambda: riscv_code_decoder(0, 3, 0x1000, 64), "invalid instruction size"),
        (
            lambda: riscv_code_decoder(0x6005, 2, 0x1000, 64),
            "unsupported compressed instruction",
        ),
        (
            lambda: riscv_code_decoder(0x1502, 2, 0x1000, 32),
            "unsupported compressed instruction",
        ),
    ):
        with pytest.raises(EvidenceError) as exc_info:
            fn_call()
        assert str(exc_info.value) == expected_msg

    # Non-executable section rejected by RiscvCodeParser and riscv_decode_until_return
    non_exec = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(ElfSection(".rodata", 0x1000, b"\x01\x00\x67\x80\x00\x00", 0x2, 1),),
        anchors=(("fn", 0x1000),),
    )
    for fn_call, expected_msg in (
        (lambda: RiscvCodeParser(non_exec, "fn"), "code anchor unavailable"),
        (
            lambda: riscv_decode_until_return(non_exec, 0x1000),
            "code anchor unavailable",
        ),
    ):
        with pytest.raises(EvidenceError) as exc_info:
            fn_call()
        assert str(exc_info.value) == expected_msg

    # riscv_decode_until_return default limit=128 (127 nops + ret passes, 128 nops + ret fails)
    nops_128 = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(
            ElfSection(
                ".text", 0x1000, b"\x01\x00" * 127 + b"\x67\x80\x00\x00", 0x4, 1
            ),
        ),
    )
    assert len(riscv_decode_until_return(nops_128, 0x1000)) == 128
    nops_129 = ElfImage(
        pointer_size=4,
        endian="little",
        machine=243,
        sections=(
            ElfSection(
                ".text", 0x1000, b"\x01\x00" * 128 + b"\x67\x80\x00\x00", 0x4, 1
            ),
        ),
    )
    with pytest.raises(EvidenceError) as exc_info:
        riscv_decode_until_return(nops_129, 0x1000)
    assert str(exc_info.value) == "instruction budget exceeded"

    # Clobbering tracked const_addrs and mepc values actually deletes the entry
    consts_clobber: dict[int, int] = {7: 0x1000, 8: 0x2000}
    riscv_update_const_addr(("addi", 7, 9, 4), 0x1000, 0xFFFFFFFF, consts_clobber)
    assert 7 not in consts_clobber
    riscv_update_const_addr(("add", 8, 9, 10), 0x1004, 0xFFFFFFFF, consts_clobber)
    assert 8 not in consts_clobber
    riscv_update_const_addr(
        ("add", 11, 0, 3), 0x1008, 0xFFFFFFFF, consts_clobber, gp_addr=0x3000
    )
    riscv_update_const_addr(
        ("add", 12, 3, 0), 0x100C, 0xFFFFFFFF, consts_clobber, gp_addr=0x3000
    )
    assert consts_clobber[11] == 0x3000 and consts_clobber[12] == 0x3000

    assert (
        riscv_route_epc_store(
            {
                0x1000: ("addi", 6, 5, 4),
                0x1004: ("nop",),
                0x1008: ("sw", 6, 2, 0),
            },
            mepc_register=5,
            addend=4,
        )
        == 0x1008
    )
    assert (
        riscv_route_epc_store(
            {
                0x1000: ("addi", 6, 5, 4),
                0x1004: ("addi", 6, 9, 0),
                0x1008: ("sw", 6, 2, 0),
            },
            mepc_register=5,
            addend=4,
        )
        is None
    )


def test_riscv_fp_load_store_decoding_and_frame_accesses():
    import pytest

    from core.insn_riscv import (
        EvidenceError,
        riscv_code_decoder,
        riscv_fp_frame_accesses,
        riscv_frame_accesses,
        riscv_written_register,
    )

    def _i(op: int, rd: int, fn: int, rs: int, imm: int) -> int:
        return ((imm & 0xFFF) << 20) | (rs << 15) | (fn << 12) | (rd << 7) | op

    def _s(op: int, rs1: int, rs2: int, imm: int, fn: int) -> int:
        return (
            (((imm >> 5) & 0x7F) << 25)
            | (rs2 << 20)
            | (rs1 << 15)
            | (fn << 12)
            | ((imm & 0x1F) << 7)
            | op
        )

    def _q0(fn: int, dest: int, base: int, offset: int) -> int:
        dest_bits, base_bits = dest - 8, base - 8
        if fn in (1, 5):
            imm_bits = ((offset >> 3) & 7) << 10 | ((offset >> 6) & 3) << 5
        else:
            imm_bits = (
                ((offset >> 3) & 7) << 10
                | ((offset >> 2) & 1) << 6
                | ((offset >> 6) & 1) << 5
            )
        return (fn << 13) | imm_bits | (base_bits << 7) | (dest_bits << 2)

    def _q2_ci(fn: int, rd: int, offset: int) -> int:
        if fn == 1:
            imm_bits = (
                ((offset >> 5) & 1) << 12
                | ((offset >> 3) & 3) << 5
                | ((offset >> 6) & 7) << 2
            )
        else:
            imm_bits = (
                ((offset >> 5) & 1) << 12
                | ((offset >> 2) & 7) << 4
                | ((offset >> 6) & 3) << 2
            )
        return (fn << 13) | imm_bits | ((rd & 31) << 7) | 2

    def _q2_css(fn: int, rs2: int, offset: int) -> int:
        if fn == 5:
            imm_bits = ((offset >> 3) & 7) << 10 | ((offset >> 6) & 7) << 7
        else:
            imm_bits = ((offset >> 2) & 15) << 9 | ((offset >> 6) & 3) << 7
        return (fn << 13) | imm_bits | ((rs2 & 31) << 2) | 2

    for xlen in (32, 64):
        assert riscv_code_decoder(_i(7, 1, 2, 2, 8), 4, 0x1000, xlen) == (
            "flw",
            1,
            2,
            8,
        )
        assert riscv_code_decoder(_i(7, 31, 2, 9, -16), 4, 0x1000, xlen) == (
            "flw",
            31,
            9,
            -16,
        )
        assert riscv_code_decoder(_i(7, 0, 2, 10, 2047), 4, 0x1000, xlen) == (
            "flw",
            0,
            10,
            2047,
        )
        assert riscv_code_decoder(_i(7, 3, 3, 2, -2048), 4, 0x1000, xlen) == (
            "fld",
            3,
            2,
            -2048,
        )
        assert riscv_code_decoder(_i(7, 30, 3, 9, 1024), 4, 0x1000, xlen) == (
            "fld",
            30,
            9,
            1024,
        )
        assert riscv_code_decoder(_s(39, 2, 5, 12, 2), 4, 0x1000, xlen) == (
            "fsw",
            5,
            2,
            12,
        )
        assert riscv_code_decoder(_s(39, 10, 0, 2047, 2), 4, 0x1000, xlen) == (
            "fsw",
            0,
            10,
            2047,
        )
        assert riscv_code_decoder(_s(39, 2, 31, -2048, 2), 4, 0x1000, xlen) == (
            "fsw",
            31,
            2,
            -2048,
        )
        assert riscv_code_decoder(_s(39, 2, 7, -24, 3), 4, 0x1000, xlen) == (
            "fsd",
            7,
            2,
            -24,
        )
        assert riscv_code_decoder(_s(39, 9, 31, 2047, 3), 4, 0x1000, xlen) == (
            "fsd",
            31,
            9,
            2047,
        )
        assert riscv_code_decoder(_s(39, 10, 0, -2048, 3), 4, 0x1000, xlen) == (
            "fsd",
            0,
            10,
            -2048,
        )
        for op in (7, 39):
            for fn in (0, 1, 4, 5, 6, 7):
                with pytest.raises(EvidenceError, match="unsupported instruction"):
                    riscv_code_decoder(_i(op, 3, fn, 4, -8), 4, 0x1000, xlen)

        assert riscv_code_decoder(_q0(1, 10, 9, 248), 2, 0x1000, xlen) == (
            "fld",
            10,
            9,
            248,
        )
        assert riscv_code_decoder(_q0(1, 15, 8, 8), 2, 0x1000, xlen) == (
            "fld",
            15,
            8,
            8,
        )
        assert riscv_code_decoder(_q0(1, 9, 10, 64), 2, 0x1000, xlen) == (
            "fld",
            9,
            10,
            64,
        )
        assert riscv_code_decoder(_q0(5, 12, 9, 72), 2, 0x1000, xlen) == (
            "fsd",
            12,
            9,
            72,
        )
        assert riscv_code_decoder(_q0(5, 8, 8, 248), 2, 0x1000, xlen) == (
            "fsd",
            8,
            8,
            248,
        )
        assert riscv_code_decoder(_q2_ci(1, 0, 504), 2, 0x1000, xlen) == (
            "fld",
            0,
            2,
            504,
        )
        assert riscv_code_decoder(_q2_ci(1, 31, 0), 2, 0x1000, xlen) == (
            "fld",
            31,
            2,
            0,
        )
        for offset in (8, 16, 32, 64, 128, 256):
            assert riscv_code_decoder(_q2_ci(1, 14, offset), 2, 0x1000, xlen) == (
                "fld",
                14,
                2,
                offset,
            )
        assert riscv_code_decoder(_q2_css(5, 0, 504), 2, 0x1000, xlen) == (
            "fsd",
            0,
            2,
            504,
        )
        assert riscv_code_decoder(_q2_css(5, 31, 8), 2, 0x1000, xlen) == (
            "fsd",
            31,
            2,
            8,
        )
        assert riscv_code_decoder(_q2_css(5, 10, 64), 2, 0x1000, xlen) == (
            "fsd",
            10,
            2,
            64,
        )

    assert riscv_code_decoder(_q0(3, 10, 9, 124), 2, 0x1000, 32) == (
        "flw",
        10,
        9,
        124,
    )
    assert riscv_code_decoder(_q0(3, 10, 9, 124), 2, 0x1000, 64) == (
        "ld",
        10,
        9,
        248,
    )
    assert riscv_code_decoder(_q0(7, 11, 10, 124), 2, 0x1000, 32) == (
        "fsw",
        11,
        10,
        124,
    )
    assert riscv_code_decoder(_q0(7, 11, 10, 124), 2, 0x1000, 64) == (
        "sd",
        11,
        10,
        248,
    )
    assert riscv_code_decoder(_q0(3, 10, 9, 4), 2, 0x1000, 32) == (
        "flw",
        10,
        9,
        4,
    )
    assert riscv_code_decoder(_q0(3, 10, 9, 64), 2, 0x1000, 32) == (
        "flw",
        10,
        9,
        64,
    )
    assert riscv_code_decoder(_q0(3, 10, 9, 4), 2, 0x1000, 64) == (
        "ld",
        10,
        9,
        128,
    )
    assert riscv_code_decoder(_q0(7, 10, 9, 64), 2, 0x1000, 64) == (
        "sd",
        10,
        9,
        64,
    )

    word_flwsp_f0 = _q2_ci(3, 0, 252)
    word_flwsp_f31 = _q2_ci(3, 31, 252)
    word_fswsp = _q2_css(7, 0, 252)
    assert riscv_code_decoder(word_flwsp_f0, 2, 0x1000, 32) == (
        "flw",
        0,
        2,
        252,
    )
    assert riscv_code_decoder(word_flwsp_f31, 2, 0x1000, 32) == (
        "flw",
        31,
        2,
        252,
    )
    for offset in (4, 8, 16, 32, 64, 128):
        assert riscv_code_decoder(_q2_ci(3, 14, offset), 2, 0x1000, 32) == (
            "flw",
            14,
            2,
            offset,
        )
    with pytest.raises(EvidenceError, match="unsupported compressed"):
        riscv_code_decoder(word_flwsp_f0, 2, 0x1000, 64)
    assert riscv_code_decoder(word_flwsp_f31, 2, 0x1000, 64) == (
        "ld",
        31,
        2,
        504,
    )
    assert riscv_code_decoder(word_fswsp, 2, 0x1000, 32) == (
        "fsw",
        0,
        2,
        252,
    )
    for offset in (4, 8, 16, 32, 64, 128):
        assert riscv_code_decoder(_q2_css(7, 14, offset), 2, 0x1000, 32) == (
            "fsw",
            14,
            2,
            offset,
        )
    assert riscv_code_decoder(word_fswsp, 2, 0x1000, 64) == (
        "sd",
        0,
        2,
        504,
    )
    assert riscv_code_decoder(_q2_css(7, 14, 64), 2, 0x1000, 64) == (
        "sd",
        14,
        2,
        64,
    )

    for mnemonic in ("flw", "fld", "fsw", "fsd"):
        assert riscv_written_register((mnemonic, 5, 2, 8)) is None

    code = {
        0x1000: ("fsw", 1, 2, 8),
        0x1004: ("fsd", 3, 2, 16),
        0x1008: ("flw", 5, 2, 16),
        0x100C: ("fld", 7, 2, 24),
        0x1010: ("sw", 9, 2, 32),
        0x1014: ("fsw", 11, 3, 8),
    }
    assert riscv_fp_frame_accesses(code, "store", 2) == {8: {1}, 16: {3}}
    assert riscv_fp_frame_accesses(code, "load", 2) == {16: {5}, 24: {7}}
    assert riscv_frame_accesses(code, "store", 2) == {32: {9}}
    assert riscv_frame_accesses(code, "load", 2) == {}
