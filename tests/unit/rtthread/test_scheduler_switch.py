"""RT-Thread ARM M-profile scheduler-switch profile and seed unit tests."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from core.backtrace.scheduler_seed import SchedulerSeed
from core.elf import SHF_EXECINSTR, CodeSymbol, ElfImage, ElfSection
from core.stack_frame_parser import StackContextSelection
from rtthread.backtrace.arm_scheduler_switch import (
    build_profile,
    classify_stage,
)
from rtthread.backtrace.scheduler_seed_arm import build_stage_seed
from rtthread.backtrace.unwind import (
    ARMV6M_INTEGER,
    ARMV7EM_FPU,
    ARMV7EM_INTEGER,
    ARMV7M_INTEGER,
    ARMV8M_MAINLINE_FPU,
    ARMV8M_MAINLINE_INTEGER,
)
from tests.support.loader import cached_elfs, fixture_cache_root
from tests.unit.core.oracle_support import attributes_blob

# Compiled RT-Thread context_gcc.S switch + literal pools per ARM M-profile port.
_CM0_SWITCH = bytes.fromhex(
    "2d4a1368012b03d0012313602b4a10602b4a11602b482b4901607047eff3108272b62448"
    "016800291dd0002101602248016800290ad0eff30981203900680160f0c144464d465646"
    "5f46f0c11c4909680968f0c9f0b4f0c9a046a946b246bb46f0bc81f3098882f310880320"
    "40420047134908601149002008600e4901200860124812490268114301600d480e490160"
    "c0460f4800680068c04680f3088862b67047c046eff3098000b500f05af800bdeff30580"
    "7047045f0020fc5e0020005f002004ed00e00000001020ed00e00000ffff08ed00e0"
)
_CM3_SWITCH = bytes.fromhex(
    "354a1368012b04d04ff001031360324a1060324a116032484ff0805101607047eff31082"
    "72b62b48016891b14ff0000101602948016829b1eff3098121e9f00f0068016026490968"
    "0968b1e8f00f81f3098882f310884ef0040e7047204908601e494ff0000008601b494ff0"
    "010008601d481d49d0f8002041ea0201016018484ff08051016019480068006800bf80f3"
    "088861b662b6704700bfeff308801ef0040f01d0eff3098020e9f00f40f804ed1ef0040f"
    "02d080f3098801e080f3088800b5fff7e4fe5df804eb4ef0040e7047eff305807047045f"
    "0020fc5e0020005f002004ed00e020ed00e00000ffff08ed00e0"
)
_CM4F_SWITCH = bytes.fromhex(
    "444a1368012b04d04ff001031360414a1060414a116041484ff0805101607047eff31082"
    "72b63a48016851b34ff0000101603848016891b1eff309811ef0100f08bf21ed108b21e9"
    "f00f4ff000041ef0100f08bf012441f8044d006801602e490968096808c9b1e8f00f002b"
    "18bfb1ec108b81f309884ef0100e002b18bf2ef0100e82f310884ef0040e704723490860"
    "eff3148222f0040282f314881e494ff0000008601b494ff0010008601d481d49d0f80020"
    "41ea0201016018484ff08051016019480068006800bf80f3088861b662b6704700bfeff3"
    "08801ef0040f01d0eff3098020e9f00f40f804ed40f804ed1ef0040f02d080f3098801e0"
    "80f3088800b500f05af85df804eb4ef0040e70470000a0630020986300209c63002004ed"
    "00e020ed00e00000ffff08ed00e0"
)
_CM33_INT_SWITCH = bytes.fromhex(
    "544a1368012b04d04ff001031360514a1060514a116051484ff0805101607047eff31082"
    "72b64a480168002902d182f31088704704b44ff0000101604648016831b347490968a1b1"
    "03b50846fff757ffbde80340724612f0400f0ad0eff30b83eff31484eff3098525e91e00"
    "006805600ee0eff3098121e9f00f394a12687346eff30b84eff3148521e93c0000680160"
    "3249096809683cc984f30b8885f314889e462f4e3260104640b10ab4fff732ff0abc9e46"
    "13f0400f00d001e0b1e8f00f81f3098804bc82f3108870472349086021494ff000000860"
    "1e494ff00100086021482149d0f8002041ea020101601b484ff0805101601d4800680068"
    "00bf80f3088861b662b6704700bfeff308801ef0040f01d0eff3098020e9f00f114a1268"
    "7346eff30b84eff3148520e93c0040f804ed1ef0040f02d080f3098801e080f3088800b5"
    "fff7edfd5df804eb4ef0040e7047688a0028608a0028648a002804ed00e0708a002820ed"
    "00e00000ffff08ed00e0"
)
_CM33_FPU_SWITCH = bytes.fromhex(
    "5c4a1368012b04d04ff001031360594a1060594a116059484ff0805101607047eff31082"
    "72b652480168002902d182f31088704704b44ff0000101604e48016859b34f490968a1b1"
    "03b50846fff757ffbde80340724612f0400f0ad0eff30b83eff31484eff3098525e91e00"
    "0068056013e0eff309811ef0100f08bf21ed108b21e9f00f3f4a12687346eff30b84eff3"
    "148521e93c00006801603749096809683cc984f30b8885f314889e46354e3260104640b1"
    "0ab4fff72dff0abc9e4613f0400f00d006e0b1e8f00f1ef0100f08bfb1ec108b81f30988"
    "04bc82f31088704726490860eff3148222f0040282f3148821494ff0000008601e494ff0"
    "0100086021482149d0f8002041ea020101601b484ff0805101601d480068006800bf80f3"
    "088861b662b6704700bfeff308801ef0040f01d0eff3098020e9f00f114a12687346eff3"
    "0b84eff3148520e93c0040f804ed1ef0040f02d080f3098801e080f3088800b5fff7ddfd"
    "5df804eb4ef0040e704748930028409300284493002804ed00e05093002820ed00e00000"
    "ffff08ed00e0"
)


@dataclass(frozen=True)
class _PortFixture:
    name: str
    arch: str
    blob: bytes
    base: int
    pendsv_off: int
    switch_to_off: int
    flag: int
    from_ptr: int
    to_ptr: int
    tz: int | None
    selection: StackContextSelection


_FIXTURES = (
    _PortFixture(
        name="armv6-m",
        arch="armv6-m",
        blob=_CM0_SWITCH,
        base=0x5B2A,
        pendsv_off=0x1C,
        switch_to_off=0x70,
        flag=0x20005F04,
        from_ptr=0x20005EFC,
        to_ptr=0x20005F00,
        tz=None,
        selection=StackContextSelection(
            "armv6-m", "arm", ARMV6M_INTEGER, "ok", abi="aapcs32"
        ),
    ),
    _PortFixture(
        name="armv7-m",
        arch="armv7-m",
        blob=_CM3_SWITCH,
        base=0x583E,
        pendsv_off=0x20,
        switch_to_off=0x5C,
        flag=0x20005F04,
        from_ptr=0x20005EFC,
        to_ptr=0x20005F00,
        tz=None,
        selection=StackContextSelection(
            "armv7-m", "arm", ARMV7M_INTEGER, "ok", abi="aapcs32"
        ),
    ),
    _PortFixture(
        name="armv7e-m-fpu",
        arch="armv7e-m",
        blob=_CM4F_SWITCH,
        base=0x57DE,
        pendsv_off=0x20,
        switch_to_off=0x8C,
        flag=0x200063A0,
        from_ptr=0x20006398,
        to_ptr=0x2000639C,
        tz=None,
        selection=StackContextSelection(
            "armv7e-m",
            "arm",
            ARMV7EM_INTEGER,
            "ok",
            abi="aapcs32-fpu",
            alt_context=ARMV7EM_FPU,
        ),
    ),
    _PortFixture(
        name="armv8m-integer",
        arch="armv8-m.mainline",
        blob=_CM33_INT_SWITCH,
        base=0x10005752,
        pendsv_off=0x20,
        switch_to_off=0xCC,
        flag=0x28008A68,
        from_ptr=0x28008A60,
        to_ptr=0x28008A64,
        tz=0x28008A70,
        selection=StackContextSelection(
            "armv8-m.mainline", "arm", ARMV8M_MAINLINE_INTEGER, "ok", abi="aapcs32"
        ),
    ),
    _PortFixture(
        name="armv8m-fpu",
        arch="armv8-m.mainline",
        blob=_CM33_FPU_SWITCH,
        base=0x10005876,
        pendsv_off=0x20,
        switch_to_off=0xE0,
        flag=0x28009348,
        from_ptr=0x28009340,
        to_ptr=0x28009344,
        tz=0x28009350,
        selection=StackContextSelection(
            "armv8-m.mainline",
            "arm",
            ARMV8M_MAINLINE_INTEGER,
            "ok",
            abi="aapcs32-fpu",
            alt_context=ARMV8M_MAINLINE_FPU,
        ),
    ),
)


_CPU_ARCH_TAG = {
    "armv6-m": 12,
    "armv7-m": 10,
    "armv7e-m": 13,
    "armv8-m.mainline": 17,
}


def _elf_for(fix: _PortFixture, *, blob: bytes | None = None) -> ElfImage:
    code = fix.blob if blob is None else blob
    base = fix.base
    attrs = [(6, _CPU_ARCH_TAG[fix.arch]), (7, "M")]
    if fix.name.endswith("-fpu"):
        attrs.append((10, 6))  # FPv4/FPv5 D16
    anchors: list[tuple[str, int]] = [
        ("rt_hw_context_switch", base),
        ("PendSV_Handler", base + fix.pendsv_off),
        ("rt_hw_context_switch_to", base + fix.switch_to_off),
        ("rt_thread_switch_interrupt_flag", fix.flag),
        ("rt_interrupt_from_thread", fix.from_ptr),
        ("rt_interrupt_to_thread", fix.to_ptr),
    ]
    if fix.tz is not None:
        anchors.append(("rt_trustzone_current_context", fix.tz))
    return ElfImage(
        endian="little",
        pointer_size=4,
        machine=40,
        sections=(
            ElfSection(".text", base, code, SHF_EXECINSTR, 1),
            ElfSection(
                ".ARM.attributes",
                0,
                attributes_blob(b"aeabi", tuple(attrs)),
                0,
                0x70000003,
            ),
        ),
        symbols=(
            CodeSymbol("rt_hw_context_switch", base, fix.pendsv_off),
            CodeSymbol(
                "PendSV_Handler",
                base + fix.pendsv_off,
                fix.switch_to_off - fix.pendsv_off,
            ),
            CodeSymbol("rt_hw_context_switch_to", base + fix.switch_to_off, 0x40),
        ),
        anchors=tuple(anchors),
    )


def _memory_reader(
    mem: bytearray, base: int, *, tz_addr: int | None = None, tz: int = 0
):
    def read(addr: int, size: int) -> bytes | None:
        if tz_addr is not None and addr == tz_addr and size == 4:
            return tz.to_bytes(4, "little")
        off = addr - base
        if off < 0 or off + size > len(mem):
            return None
        return bytes(mem[off : off + size])

    return read


def _write_u32(mem: bytearray, base: int, addr: int, val: int) -> None:
    off = addr - base
    mem[off : off + 4] = val.to_bytes(4, "little")


def _present(value: int | None) -> int:
    """Return a profile stage address the compiled fixture is known to provide."""
    assert value is not None
    return value


def _build_saved_frame(
    mem: bytearray,
    base: int,
    *,
    top: int,
    fix: _PortFixture,
    fpu: bool,
    pc: int,
    lr: int,
    fill: int = 0x11110000,
) -> tuple[int, dict[int, int]]:
    regs = {r: (fill if fill == 0xDEADBEEF else fill + r) for r in range(4, 12)}
    if fix.arch in ("armv6-m", "armv7-m"):
        sw_size = 32
        for r in range(4, 12):
            _write_u32(mem, base, top + (r - 4) * 4, regs[r])
    elif fix.arch == "armv7e-m":
        flag = 1 if fpu else 0
        sw_size = 100 if fpu else 36
        _write_u32(mem, base, top, flag)
        for r in range(4, 12):
            _write_u32(mem, base, top + 4 + (r - 4) * 4, regs[r])
    else:
        exc_ret = 0xFFFFFFED if fpu else 0xFFFFFFFD
        sw_size = 112 if fpu else 48
        _write_u32(mem, base, top, 0)
        _write_u32(mem, base, top + 4, exc_ret)
        _write_u32(mem, base, top + 8, 0)
        _write_u32(mem, base, top + 12, 2)
        for r in range(4, 12):
            _write_u32(mem, base, top + 16 + (r - 4) * 4, regs[r])
    hw = top + sw_size
    for idx, val in enumerate((0xA0, 0xA1, 0xA2, 0xA3, 0xAC, lr | 1, pc, 0x01000000)):
        _write_u32(mem, base, hw + idx * 4, val)
    return hw, regs


@pytest.mark.parametrize("fix", _FIXTURES, ids=lambda f: f.name)
def test_build_profile_accepts_all_five_ports_and_rejects_mutations(fix: _PortFixture):
    prof = build_profile(_elf_for(fix))
    assert prof is not None
    assert prof.port == fix.name
    assert classify_stage(prof, prof.pendsv_entry).name == "pendsv-entry"
    assert classify_stage(prof, prof.switch_return).name == "switch-return"
    assert (
        classify_stage(prof, prof.pendsv_exception_return).name
        == "pendsv-exception-return"
    )
    assert classify_stage(prof, prof.pendsv_entry + 2).name == "ambiguous"
    assert classify_stage(prof, prof.switch_start + 2).name == "ambiguous"
    assert classify_stage(prof, prof.switch_to_start).name == "ambiguous"
    assert classify_stage(prof, 0x80000) is None

    # Mutate one instruction byte inside PendSV_Handler -> must refuse.
    mutated = bytearray(fix.blob)
    mutated[fix.pendsv_off] ^= 0x01
    mutated[fix.pendsv_off + 1] ^= 0x20
    assert build_profile(_elf_for(fix, blob=bytes(mutated))) is None

    # Mutate literal word pointing to rt_thread_switch_interrupt_flag -> must refuse.
    bad_sym = bytearray(fix.blob)
    flag_bytes = fix.flag.to_bytes(4, "little")
    idx = bad_sym.find(flag_bytes)
    assert idx != -1
    bad_sym[idx] ^= 0x10
    assert build_profile(_elf_for(fix, blob=bytes(bad_sym))) is None


@pytest.mark.parametrize("fix", _FIXTURES, ids=lambda f: f.name)
def test_stage_seeds_old_new_and_first_start_for_each_port(fix: _PortFixture):
    prof = build_profile(_elf_for(fix))
    assert prof is not None
    stack_base = 0x20000000
    mem = bytearray(0x2000)
    sp_offset = 128
    old_tcb = stack_base + 0x100
    new_tcb = stack_base + 0x200
    other_tcb = stack_base + 0x300
    old_low, old_high = stack_base + 0x400, stack_base + 0x800
    new_low, new_high = stack_base + 0x800, stack_base + 0xC00
    other_low, other_high = stack_base + 0xC00, stack_base + 0x1000

    fpu_mode = fix.name.endswith("-fpu")
    old_sp = old_high - 256
    new_sp = new_high - 256
    other_sp = other_high - 256
    old_hw, old_regs = _build_saved_frame(
        mem, stack_base, top=old_sp, fix=fix, fpu=fpu_mode, pc=0x4020, lr=0x4010
    )
    new_hw, new_regs = _build_saved_frame(
        mem, stack_base, top=new_sp, fix=fix, fpu=fpu_mode, pc=0x5020, lr=0x5010
    )
    _build_saved_frame(
        mem, stack_base, top=other_sp, fix=fix, fpu=False, pc=0x6020, lr=0x6010
    )
    read = _memory_reader(mem, stack_base, tz_addr=fix.tz, tz=0)

    def resolve(
        tcb: int,
        t_sp: int,
        entry: int | None,
        low: int,
        high: int,
        *,
        flag: int,
        from_ptr: int,
        pc: int,
        psp: int,
        exc: int,
        regs: dict[int, int],
        tz_override: int | None = None,
        control: int | None = None,
    ):
        r_fn = _memory_reader(
            mem,
            stack_base,
            tz_addr=fix.tz,
            tz=0 if tz_override is None else tz_override,
        )
        return build_stage_seed(
            prof,
            fix.selection,
            flag_value=flag,
            from_ptr=from_ptr,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=tcb,
            thread_sp=t_sp,
            thread_entry=entry,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=r_fn,
            live_pc=pc,
            live_sp=0x20001800 if exc else psp,
            live_psp=psp,
            live_exc=exc,
            live_regs=regs,
            live_psplim=0,
            live_control=(6 if fpu_mode else 2) if control is None else control,
        )

    # Idle outside switch -> None.
    assert (
        resolve(
            new_tcb,
            new_sp,
            0x5000,
            new_low,
            new_high,
            flag=0,
            from_ptr=old_tcb + sp_offset,
            pc=0x4020,
            psp=old_hw,
            exc=0,
            regs={**old_regs, 13: old_hw, 14: 0x4011},
        )
        is None
    )

    # Active IRQ calling rt_hw_context_switch -> old keeps exception_number=19, new stays saved.
    old_irq = resolve(
        old_tcb,
        old_high - 120,
        0x4000,
        old_low,
        old_high,
        flag=1,
        from_ptr=old_tcb + sp_offset,
        pc=prof.switch_return,
        psp=old_hw,
        exc=19,
        regs={**old_regs, 14: 0xFFFFFFFD},
    )
    assert isinstance(old_irq, SchedulerSeed)
    assert old_irq.stage == "switch-return" and old_irq.owner == "old"
    assert old_irq.seed.exception_number == 19 and old_irq.seed.process_sp == old_hw

    new_irq = resolve(
        new_tcb,
        new_sp,
        0x5000,
        new_low,
        new_high,
        flag=1,
        from_ptr=old_tcb + sp_offset,
        pc=prof.switch_return,
        psp=old_hw,
        exc=19,
        regs={**old_regs, 14: 0xFFFFFFFD},
    )
    assert isinstance(new_irq, SchedulerSeed)
    assert new_irq.owner == "new" and new_irq.seed.source == "saved"
    assert new_irq.seed.pc == 0x5020

    # PendSV entry -> old decodes live HW frame on PSP; third thread decodes saved.
    entry_lr = 0xFFFFFFED if fpu_mode else 0xFFFFFFFD
    old_entry = resolve(
        old_tcb,
        old_high - 120,
        0x4000,
        old_low,
        old_high,
        flag=1,
        from_ptr=old_tcb + sp_offset,
        pc=prof.pendsv_entry,
        psp=old_hw,
        exc=14,
        regs={**old_regs, 14: entry_lr},
    )
    assert isinstance(old_entry, SchedulerSeed)
    assert old_entry.stage == "pendsv-entry" and old_entry.seed.pc == 0x4020
    assert (
        old_entry.seed.source == "current" and old_entry.seed.exception_number is None
    )

    other_entry = resolve(
        other_tcb,
        other_sp,
        0x6000,
        other_low,
        other_high,
        flag=1,
        from_ptr=old_tcb + sp_offset,
        pc=prof.pendsv_entry,
        psp=old_hw,
        exc=14,
        regs={**old_regs, 14: entry_lr},
    )
    assert isinstance(other_entry, SchedulerSeed)
    assert other_entry.owner == "other" and other_entry.seed.pc == 0x6020

    # pendsv-save-written where present -> old uses saved-buffer at r1, mismatch fails closed.
    if prof.pendsv_save_written is not None:
        save_written_regs = {**old_regs, 0: old_tcb + sp_offset, 1: old_sp}
        bad_reg = 4
        if fix.arch == "armv7e-m":
            save_written_regs[4] = 1 if fpu_mode else 0
            bad_reg = 5
        elif fix.arch == "armv8-m.mainline":
            save_written_regs[2] = 0
            save_written_regs[3] = 0xFFFFFFED if fpu_mode else 0xFFFFFFFD
            save_written_regs[4] = 0
            save_written_regs[5] = 2
            bad_reg = 6
        buf_res = resolve(
            old_tcb,
            old_high - 120,
            0x4000,
            old_low,
            old_high,
            flag=0,
            from_ptr=old_tcb + sp_offset,
            pc=prof.pendsv_save_written,
            psp=old_hw,
            exc=14,
            regs=save_written_regs,
        )
        assert isinstance(buf_res, SchedulerSeed)
        assert buf_res.stage == "pendsv-save-written"
        assert buf_res.seed.source == "saved-buffer" and buf_res.seed.pc == 0x4020

        bad_buf = resolve(
            old_tcb,
            old_high - 120,
            0x4000,
            old_low,
            old_high,
            flag=0,
            from_ptr=old_tcb + sp_offset,
            pc=prof.pendsv_save_written,
            psp=old_hw,
            exc=14,
            regs={**save_written_regs, bad_reg: 0x12345678},
        )
        assert bad_buf == "scheduler-save-window-inconsistent"
        if fix.arch in ("armv7e-m", "armv8-m.mainline"):
            header_reg = 4 if fix.arch == "armv7e-m" else 3
            bad_hdr = resolve(
                old_tcb,
                old_high - 120,
                0x4000,
                old_low,
                old_high,
                flag=0,
                from_ptr=old_tcb + sp_offset,
                pc=prof.pendsv_save_written,
                psp=old_hw,
                exc=14,
                regs={**save_written_regs, header_reg: 0x12345678},
            )
            assert bad_hdr == "scheduler-save-window-inconsistent"

    # pendsv-restored-pending-psp -> new decodes live from r1; r4 mismatch refuses.
    restored_regs = {**new_regs, 1: new_hw}
    if fix.arch == "armv7e-m":
        restored_regs[3] = 1 if fpu_mode else 0
    if fix.arch == "armv8-m.mainline":
        restored_regs[14] = 0xFFFFFFED if fpu_mode else 0xFFFFFFFD
    restored_ok = resolve(
        new_tcb,
        new_sp,
        0x5000,
        new_low,
        new_high,
        flag=0,
        from_ptr=old_tcb + sp_offset,
        pc=prof.pendsv_restored_pending_psp,
        psp=old_hw,
        exc=14,
        regs=restored_regs,
        control=0 if fix.arch == "armv8-m.mainline" else 2,
    )
    assert isinstance(restored_ok, SchedulerSeed)
    assert restored_ok.stage == "pendsv-restored-pending-psp"
    assert restored_ok.seed.source == "current" and restored_ok.seed.pc == 0x5020

    bad_restored = resolve(
        new_tcb,
        new_sp,
        0x5000,
        new_low,
        new_high,
        flag=0,
        from_ptr=old_tcb + sp_offset,
        pc=prof.pendsv_restored_pending_psp,
        psp=old_hw,
        exc=14,
        regs={**restored_regs, 4: 0x99999999},
    )
    assert bad_restored == "scheduler-restore-window-inconsistent"

    # pendsv-exception-return + unstarted first-start (from_ptr == 0; rt_hw_stack_init keeps Thumb bit 0).
    unstarted_hw, unstarted_regs = _build_saved_frame(
        mem,
        stack_base,
        top=new_sp,
        fix=fix,
        fpu=fpu_mode,
        pc=0x5001,
        lr=0xFFFFFFFE,
        fill=0xDEADBEEF,
    )
    ret_regs = {**unstarted_regs}
    if fix.arch == "armv6-m":
        ret_regs[0] = 0xFFFFFFFD
    elif fix.arch == "armv7-m":
        ret_regs[14] = 0xFFFFFFFD
    elif fix.arch == "armv7e-m":
        ret_regs[3] = 1 if fpu_mode else 0
        ret_regs[14] = 0xFFFFFFED if fpu_mode else 0xFFFFFFFD
    else:
        ret_regs[14] = 0xFFFFFFED if fpu_mode else 0xFFFFFFFD
    first_ret = resolve(
        new_tcb,
        new_sp,
        0x5000,
        new_low,
        new_high,
        flag=0,
        from_ptr=0,
        pc=prof.pendsv_exception_return,
        psp=unstarted_hw,
        exc=14,
        regs=ret_regs,
    )
    assert isinstance(first_ret, SchedulerSeed)
    assert first_ret.seed.source == "unstarted" and first_ret.seed.pc == 0x5000

    # Thumb bit 0 on a non-unstarted frame (missing fill pattern) refuses.
    bad_pc = resolve(
        new_tcb,
        new_sp,
        0x9999,
        new_low,
        new_high,
        flag=0,
        from_ptr=0,
        pc=prof.pendsv_exception_return,
        psp=unstarted_hw,
        exc=14,
        regs=ret_regs,
    )
    assert bad_pc == "scheduler-frame-pc-invalid"

    # TrustZone non-zero on CM33 fails closed.
    if fix.tz is not None:
        tz_err = resolve(
            new_tcb,
            new_sp,
            0x5000,
            new_low,
            new_high,
            flag=1,
            from_ptr=old_tcb + sp_offset,
            pc=prof.pendsv_entry,
            psp=old_hw,
            exc=14,
            regs={**old_regs, 14: entry_lr},
            tz_override=1,
        )
        assert tz_err == "scheduler-trustzone-unsupported"

    # Ambiguous instruction inside PendSV fails closed.
    ambiguous = resolve(
        new_tcb,
        new_sp,
        0x5000,
        new_low,
        new_high,
        flag=1,
        from_ptr=old_tcb + sp_offset,
        pc=prof.pendsv_entry + 2,
        psp=old_hw,
        exc=14,
        regs=old_regs,
    )
    assert ambiguous == "scheduler-stage-ambiguous:PendSV_Handler"
    assert read is not None


_CACHED_RTT_M_ELFS = tuple(
    path
    for path in cached_elfs()
    if path.name == "rtthread.elf"
    and path.relative_to(fixture_cache_root()).parts[:2]
    in {
        ("rtthread", "microbit"),
        ("rtthread", "mps2-an385"),
        ("rtthread", "mps2-an386"),
        ("rtthread", "mps2-an505"),
    }
)


@pytest.mark.skipif(
    not _CACHED_RTT_M_ELFS, reason="no cached RT-Thread ARM M-profile ELFs"
)
@pytest.mark.parametrize(
    "path",
    _CACHED_RTT_M_ELFS,
    ids=lambda p: "/".join(p.relative_to(fixture_cache_root()).parts[:4]),
)
def test_cached_rtthread_m_profile_elfs_build_scheduler_profile(path):
    elf = ElfImage.from_path(path)
    assert elf is not None
    profile = build_profile(elf)
    assert profile is not None
    assert classify_stage(profile, profile.switch_return).name == "switch-return"
    assert classify_stage(profile, profile.pendsv_entry).name == "pendsv-entry"
    assert (
        classify_stage(profile, profile.pendsv_exception_return).name
        == "pendsv-exception-return"
    )


def test_armv7em_soft_float_uses_22_insn_pendsv_and_integer_seeds():
    soft_fix = _PortFixture(
        name="armv7e-m-soft",
        arch="armv7e-m",
        blob=_CM3_SWITCH,
        base=0x583E,
        pendsv_off=0x20,
        switch_to_off=0x5C,
        flag=0x20005F04,
        from_ptr=0x20005EFC,
        to_ptr=0x20005F00,
        tz=None,
        selection=StackContextSelection(
            "armv7e-m", "arm", ARMV7M_INTEGER, "ok", abi="aapcs32"
        ),
    )
    prof = build_profile(_elf_for(soft_fix))
    assert prof is not None
    assert prof.port == "armv7-m"
    assert prof.isa == "armv7e-m"
    assert prof.fpu is False

    stack_base = 0x20004000
    mem = bytearray(b"\x00" * 0x1000)
    sp_offset = 16
    old_tcb = 0x20000100
    new_tcb = 0x20000200
    old_low, old_high = stack_base, stack_base + 0x400
    new_low, new_high = stack_base + 0x400, stack_base + 0x800
    cm3_fix = _FIXTURES[1]
    old_hw, old_regs = _build_saved_frame(
        mem,
        stack_base,
        top=old_high - 120,
        fix=cm3_fix,
        fpu=False,
        pc=0x4020,
        lr=0x4004,
    )
    new_sp = new_high - 120
    new_hw, new_regs = _build_saved_frame(
        mem,
        stack_base,
        top=new_sp,
        fix=cm3_fix,
        fpu=False,
        pc=0x5020,
        lr=0x5004,
    )
    read = _memory_reader(mem, stack_base)

    def resolve(
        thread_addr, thread_sp, entry, low, high, *, flag, from_ptr, pc, psp, exc, regs
    ):
        return build_stage_seed(
            prof,
            soft_fix.selection,
            flag_value=flag,
            from_ptr=from_ptr,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=thread_addr,
            thread_sp=thread_sp,
            thread_entry=entry,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=read,
            live_pc=pc,
            live_sp=0x20001000,
            live_psp=psp,
            live_exc=exc,
            live_regs=regs,
        )

    save_res = resolve(
        old_tcb,
        old_high - 120,
        0x4000,
        old_low,
        old_high,
        flag=0,
        from_ptr=old_tcb + sp_offset,
        pc=prof.pendsv_save_written,
        psp=old_hw,
        exc=14,
        regs={**old_regs, 0: old_tcb + sp_offset, 1: old_high - 120},
    )
    assert isinstance(save_res, SchedulerSeed)
    assert save_res.seed.source == "saved-buffer" and save_res.seed.pc == 0x4020

    restored_res = resolve(
        new_tcb,
        new_sp,
        0x5000,
        new_low,
        new_high,
        flag=0,
        from_ptr=old_tcb + sp_offset,
        pc=prof.pendsv_restored_pending_psp,
        psp=old_hw,
        exc=14,
        regs={**new_regs, 1: new_hw},
    )
    assert isinstance(restored_res, SchedulerSeed)
    assert restored_res.seed.source == "current" and restored_res.seed.pc == 0x5020

    ret_res = resolve(
        new_tcb,
        new_sp,
        0x5000,
        new_low,
        new_high,
        flag=0,
        from_ptr=old_tcb + sp_offset,
        pc=prof.pendsv_exception_return,
        psp=new_hw,
        exc=14,
        regs={**new_regs, 14: 0xFFFFFFFD},
    )
    assert isinstance(ret_res, SchedulerSeed)
    assert ret_res.seed.pc == 0x5020


@pytest.mark.parametrize(
    "fix",
    [f for f in _FIXTURES if f.arch == "armv8-m.mainline"],
    ids=lambda f: f.name,
)
def test_armv8m_scheduler_stages_admit_valid_nonzero_psplim_and_reject_invalid(
    fix: _PortFixture,
):
    prof = build_profile(_elf_for(fix))
    assert prof is not None
    fpu_mode = fix.name.endswith("-fpu")
    stack_base = 0x20004000
    mem = bytearray(b"\x00" * 0x1000)
    sp_offset = 16
    old_tcb, new_tcb = 0x20000100, 0x20000200
    old_low, old_high = stack_base, stack_base + 0x400
    new_low, new_high = stack_base + 0x400, stack_base + 0x800
    old_sp = old_high - (240 if fpu_mode else 120)
    new_sp = new_high - (240 if fpu_mode else 120)
    old_hw, old_regs = _build_saved_frame(
        mem, stack_base, top=old_sp, fix=fix, fpu=fpu_mode, pc=0x4020, lr=0x4004
    )
    new_hw, new_regs = _build_saved_frame(
        mem, stack_base, top=new_sp, fix=fix, fpu=fpu_mode, pc=0x5020, lr=0x5004
    )
    _write_u32(mem, stack_base, old_sp + 8, old_low)
    _write_u32(mem, stack_base, new_sp + 8, new_low)
    read = _memory_reader(mem, stack_base, tz_addr=fix.tz, tz=0)

    def resolve(tcb, t_sp, low, high, *, flag, pc, psp, regs, psplim):
        return build_stage_seed(
            prof,
            fix.selection,
            flag_value=flag,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=tcb,
            thread_sp=t_sp,
            thread_entry=0x5000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=read,
            live_pc=pc,
            live_sp=0x20001800,
            live_psp=psp,
            live_exc=14,
            live_regs=regs,
            live_psplim=psplim,
            live_control=6 if fpu_mode else 2,
        )

    exc_ret = 0xFFFFFFED if fpu_mode else 0xFFFFFFFD
    save_regs = {
        **old_regs,
        0: old_tcb + sp_offset,
        1: old_sp,
        2: 0,
        3: exc_ret,
        4: old_low,
        5: 2,
    }
    save_ok = resolve(
        old_tcb,
        old_sp,
        old_low,
        old_high,
        flag=0,
        pc=prof.pendsv_save_written,
        psp=old_hw,
        regs=save_regs,
        psplim=0,
    )
    assert isinstance(save_ok, SchedulerSeed) and save_ok.seed.pc == 0x4020

    save_bad = resolve(
        old_tcb,
        old_sp,
        old_low,
        old_high,
        flag=0,
        pc=prof.pendsv_save_written,
        psp=old_hw,
        regs={**save_regs, 4: old_low + 8},
        psplim=0,
    )
    assert save_bad == "scheduler-save-window-inconsistent"

    restored_ok = resolve(
        new_tcb,
        new_sp,
        new_low,
        new_high,
        flag=0,
        pc=prof.pendsv_restored_pending_psp,
        psp=old_hw,
        regs={**new_regs, 1: new_hw, 14: exc_ret},
        psplim=new_low,
    )
    assert isinstance(restored_ok, SchedulerSeed) and restored_ok.seed.pc == 0x5020

    for bad_psplim in (0, new_low - 8, new_low + 4, new_sp + 0x100):
        bad_restored = resolve(
            new_tcb,
            new_sp,
            new_low,
            new_high,
            flag=0,
            pc=prof.pendsv_restored_pending_psp,
            psp=old_hw,
            regs={**new_regs, 1: new_hw, 14: exc_ret},
            psplim=bad_psplim,
        )
        assert bad_restored == "unsupported-extension-context"

    _write_u32(mem, stack_base, new_sp + 8, new_low - 8)
    bad_saved_hdr = resolve(
        new_tcb,
        new_sp,
        new_low,
        new_high,
        flag=0,
        pc=prof.pendsv_switch_to,
        psp=old_hw,
        regs={**new_regs, 14: exc_ret},
        psplim=new_low - 8,
    )
    assert bad_saved_hdr == "unsupported-extension-context"


@pytest.mark.parametrize(
    "fpu,control,accepted",
    [
        pytest.param(True, 0x0E, True, id="sfpa-fpca-spsel"),
        pytest.param(True, 0x0C, True, id="sfpa-fpca-handler"),
        pytest.param(True, 0x0F, False, id="unprivileged"),
        pytest.param(True, 0x0A, False, id="sfpa-without-fpca"),
        pytest.param(False, 0x0E, False, id="sfpa-on-integer-port"),
        pytest.param(True, 0x16, False, id="reserved-bit"),
    ],
)
def test_armv8m_scheduler_stages_validate_control(fpu, control, accepted):
    port = "armv8m-fpu" if fpu else "armv8m-integer"
    fix = next(f for f in _FIXTURES if f.name == port)
    profile = build_profile(_elf_for(fix))
    assert profile is not None
    assert profile.pendsv_save_written is not None
    assert profile.pendsv_restored_pending_psp is not None
    low, high = 0x20004000, 0x20004400
    top = high - 240
    task_pc = 0x4020
    mem = bytearray(high - low)
    psp, regs = _build_saved_frame(
        mem, low, top=top, fix=fix, fpu=fpu, pc=task_pc, lr=0x4004
    )
    _write_u32(mem, low, top + 8, low)
    exc_return = 0xFFFFFFED if fpu else 0xFFFFFFFD
    old_tcb, new_tcb = 0x20000100, 0x20000200
    sp_offset = 16

    for pc, tcb, saved_control, live_regs, failure in (
        (
            profile.pendsv_save_written,
            old_tcb,
            control,
            {
                **regs,
                0: old_tcb + sp_offset,
                1: top,
                2: 0,
                3: exc_return,
                4: low,
                5: control,
            },
            "unsupported-extension-context"
            if control & 1
            else "scheduler-save-window-inconsistent",
        ),
        (
            profile.pendsv_restored_pending_psp,
            new_tcb,
            6 if fpu else 2,
            {**regs, 1: psp, 14: exc_return},
            "unsupported-extension-context",
        ),
    ):
        _write_u32(mem, low, top + 12, saved_control)
        outcome = build_stage_seed(
            profile,
            fix.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=tcb,
            thread_sp=top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=_memory_reader(mem, low, tz_addr=fix.tz),
            live_pc=pc,
            live_sp=0x20001800,
            live_psp=psp,
            live_exc=14,
            live_regs=live_regs,
            live_psplim=low,
            live_control=control,
        )
        if accepted:
            assert isinstance(outcome, SchedulerSeed) and outcome.seed.pc == task_pc
        else:
            assert outcome == failure


def test_build_profile_accepts_non_adjacent_sized_assembly_symbols():
    import struct

    fx = _FIXTURES[1]  # armv7-m
    attrs = attributes_blob(b"aeabi", ((5, "7-M"), (6, 10), (7, "M"), (9, 2)))
    switch_len = fx.pendsv_off
    pendsv_len = fx.switch_to_off - fx.pendsv_off
    # Keep rt_hw_context_switch + PendSV_Handler + trailing pool intact at fx.base,
    # and place rt_hw_context_switch_to in a distant non-adjacent section at 0x7000.
    pool_off = 0xBC
    main_blob = (
        fx.blob[: fx.switch_to_off]
        + (b"\x00" * (pool_off - fx.switch_to_off))
        + fx.blob[pool_off:]
    )
    switch_to_addr = 0x7000
    switch_to_blob = struct.pack(
        "<10H4I",
        0x4804,
        0x4905,
        0x4A05,
        0x4B06,
        0xF380,
        0x8808,
        0x4770,
        0xBF00,
        0xBF00,
        0xBF00,
        fx.to_ptr,
        fx.from_ptr,
        fx.flag,
        0xE000ED04,
    )
    switch_addr = fx.base
    pendsv_addr = fx.base + fx.pendsv_off
    elf = ElfImage(
        pointer_size=4,
        endian="little",
        machine=40,
        sections=(
            ElfSection(".text", fx.base, main_blob, SHF_EXECINSTR, 1),
            ElfSection(
                ".text.switch_to", switch_to_addr, switch_to_blob, SHF_EXECINSTR, 1
            ),
            ElfSection(".ARM.attributes", 0, attrs, 0x70000003, 0),
        ),
        symbols=(
            CodeSymbol("rt_hw_context_switch", switch_addr, switch_len, True),
            CodeSymbol("PendSV_Handler", pendsv_addr, pendsv_len, True),
            CodeSymbol(
                "rt_hw_context_switch_to", switch_to_addr, len(switch_to_blob), True
            ),
        ),
        anchors=(
            ("rt_hw_context_switch", switch_addr),
            ("PendSV_Handler", pendsv_addr),
            ("rt_hw_context_switch_to", switch_to_addr),
            ("rt_thread_switch_interrupt_flag", fx.flag),
            ("rt_interrupt_from_thread", fx.from_ptr),
            ("rt_interrupt_to_thread", fx.to_ptr),
        ),
    )
    profile = build_profile(elf)
    assert profile is not None
    assert profile.pendsv_start == pendsv_addr and profile.switch_start == switch_addr
    assert profile.switch_to_start == switch_to_addr


def test_arm_scheduler_switch_fail_closed_helpers_and_rejections():
    """Cover every fail-closed rejection path in arm_scheduler_switch."""
    import struct
    from dataclasses import replace

    from core.insn_thumb import ThumbInstruction
    from rtthread.backtrace import arm_scheduler_switch as sw

    # _literal_word & _expect_literal edge cases
    elf_cm3 = _elf_for(_FIXTURES[1])
    non_ldr = ThumbInstruction(address=0x1000, size=2, mnemonic="nop", operands={})
    missing_lit = ThumbInstruction(
        address=0x1000, size=2, mnemonic="ldr_literal", operands={"rt": 0}
    )
    oob_lit = ThumbInstruction(
        address=0x1000,
        size=2,
        mnemonic="ldr_literal",
        operands={"rt": 1, "literal": 0x9999_0000},
    )
    assert sw._literal_word(elf_cm3, non_ldr) is None
    assert sw._literal_word(elf_cm3, missing_lit) is None
    assert sw._literal_word(elf_cm3, oob_lit) is None
    assert not sw._expect_literal(elf_cm3, oob_lit, 0, rt=0)

    # _verify_context_switch length != 14 and check failure
    syms_cm3 = sw._resolve_symbols(elf_cm3)
    assert syms_cm3 is not None
    assert (
        sw._verify_context_switch(elf_cm3, (non_ldr,), syms_cm3, isa="armv7-m") is None
    )

    # build_profile: unsupported ISA, missing symbols, switch_return=None
    elf_a9 = ElfImage(
        endian="little",
        pointer_size=4,
        machine=40,
        sections=(
            ElfSection(".text", 0x1000, b"\x00" * 16, SHF_EXECINSTR, 1),
            ElfSection(
                ".ARM.attributes",
                0,
                attributes_blob(b"aeabi", ((6, 10), (7, "A"))),
                0,
                0x70000003,
            ),
        ),
        symbols=(),
        anchors=(),
    )
    assert build_profile(elf_a9) is None
    assert build_profile(replace(elf_cm3, anchors=())) is None

    # Mutate rt_hw_context_switch instruction -> switch_return=None
    fix_cm3 = _FIXTURES[1]
    bad_sw_blob = bytearray(fix_cm3.blob)
    bad_sw_blob[2:4] = struct.pack("<H", 0xBF00)  # replace ldr r3,[r2,#0] with nop
    assert build_profile(_elf_for(fix_cm3, blob=bytes(bad_sw_blob))) is None

    # Short rt_hw_context_switch (bx lr immediately) -> len != 14
    short_sw_blob = bytearray(fix_cm3.blob)
    short_sw_blob[0:2] = struct.pack("<H", 0x4770)
    assert build_profile(_elf_for(fix_cm3, blob=bytes(short_sw_blob))) is None

    # _verify_context_switch_to: missing symbol, undecodable/other insn, >40 insns without bx lr, missing msr msp
    assert (
        sw._verify_context_switch_to(
            replace(elf_cm3, anchors=()),
            sw._resolve_symbols(elf_cm3),  # type: ignore[arg-type]
        )
        is None
    )
    syms_cm3 = sw._resolve_symbols(elf_cm3)
    assert syms_cm3 is not None

    # 1) "other" instruction (udf #0 -> 0xDE00) in switch_to
    other_sw_to = bytearray(fix_cm3.blob)
    other_sw_to[fix_cm3.switch_to_off : fix_cm3.switch_to_off + 2] = struct.pack(
        "<H", 0xDE00
    )
    assert (
        sw._verify_context_switch_to(
            _elf_for(fix_cm3, blob=bytes(other_sw_to)), syms_cm3
        )
        is None
    )

    # 2) > 40 NOPs in switch_to (no bx lr) -> loop finishes without bx lr
    nop_blob = fix_cm3.blob[: fix_cm3.switch_to_off] + (b"\x00\xbf" * 45)
    assert (
        sw._verify_context_switch_to(_elf_for(fix_cm3, blob=nop_blob), syms_cm3) is None
    )

    # 3) valid bx lr + all 4 literals, but missing `msr msp, r0`
    no_msp_blob = bytearray(fix_cm3.blob)
    # 0x80f3 0888 in CM3 is at switch_to_off + 0x16 -> replace 0xf380 0x8808 with nop; nop
    msr_off = fix_cm3.blob.find(bytes.fromhex("80f30888"))
    assert msr_off != -1
    no_msp_blob[msr_off : msr_off + 4] = struct.pack("<HH", 0xBF00, 0xBF00)
    assert (
        sw._verify_context_switch_to(
            _elf_for(fix_cm3, blob=bytes(no_msp_blob)), syms_cm3
        )
        is None
    )

    # Direct matcher checks for wrong lengths & check failures across all 4 matchers
    p_cm3 = sw._port_instructions(
        elf_cm3, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm3 is not None
    sw_span = (fix_cm3.base, fix_cm3.base + fix_cm3.pendsv_off)
    ps_span = (fix_cm3.base + fix_cm3.pendsv_off, fix_cm3.base + fix_cm3.switch_to_off)
    st_span = (
        fix_cm3.base + fix_cm3.switch_to_off,
        fix_cm3.base + fix_cm3.switch_to_off + 32,
    )
    sw_ret = sw_span[1] - 2

    # armv6-m: wrong length and failed check
    assert (
        sw._match_armv6m(elf_cm3, (), syms_cm3, sw_span, sw_ret, ps_span, st_span)
        is None
    )
    elf_cm0 = _elf_for(_FIXTURES[0])
    p_cm0 = sw._port_instructions(
        elf_cm0, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm0 is not None
    assert (
        sw._match_armv6m(
            elf_cm0, (non_ldr, *p_cm0[1:]), syms_cm3, sw_span, sw_ret, ps_span, st_span
        )
        is None
    )
    # armv6-m build_profile with wrong PendSV length (truncated by adding extra nop before switch_to)
    cm0_bad_len = (
        _FIXTURES[0].blob[: _FIXTURES[0].switch_to_off]
        + b"\x00\xbf"
        + _FIXTURES[0].blob[_FIXTURES[0].switch_to_off :]
    )
    assert (
        build_profile(
            replace(
                _elf_for(_FIXTURES[0], blob=cm0_bad_len),
                symbols=(
                    CodeSymbol(
                        "rt_hw_context_switch",
                        _FIXTURES[0].base,
                        _FIXTURES[0].pendsv_off,
                    ),
                    CodeSymbol(
                        "PendSV_Handler",
                        _FIXTURES[0].base + _FIXTURES[0].pendsv_off,
                        _FIXTURES[0].switch_to_off - _FIXTURES[0].pendsv_off + 2,
                    ),
                    CodeSymbol(
                        "rt_hw_context_switch_to",
                        _FIXTURES[0].base + _FIXTURES[0].switch_to_off + 2,
                        0x40,
                    ),
                ),
            )
        )
        is None
    )

    # armv7-m: wrong length and failed check
    assert (
        sw._match_armv7m(elf_cm3, (), syms_cm3, sw_span, sw_ret, ps_span, st_span)
        is None
    )
    assert (
        sw._match_armv7m(
            elf_cm3, (non_ldr, *p_cm3[1:]), syms_cm3, sw_span, sw_ret, ps_span, st_span
        )
        is None
    )

    # armv7e-m: wrong length directly and via build_profile (neither 38 nor 22)
    assert (
        sw._match_armv7em_fpu(elf_cm3, (), syms_cm3, sw_span, sw_ret, ps_span, st_span)
        is None
    )
    elf_cm4f = _elf_for(_FIXTURES[2])
    p_cm4f = sw._port_instructions(
        elf_cm4f, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm4f is not None
    assert (
        sw._match_armv7em_fpu(
            elf_cm4f,
            (non_ldr, *p_cm4f[1:]),
            syms_cm3,
            sw_span,
            sw_ret,
            ps_span,
            st_span,
        )
        is None
    )
    fix_cm4f = _FIXTURES[2]
    cm4f_bad_len = replace(
        elf_cm4f,
        symbols=(
            CodeSymbol(
                "rt_hw_context_switch", fix_cm4f.base, fix_cm4f.pendsv_off, True
            ),
            CodeSymbol(
                "PendSV_Handler",
                fix_cm4f.base + fix_cm4f.pendsv_off,
                fix_cm4f.switch_to_off - fix_cm4f.pendsv_off - 2,
                True,
            ),
            CodeSymbol(
                "rt_hw_context_switch_to",
                fix_cm4f.base + fix_cm4f.switch_to_off,
                0x40,
                True,
            ),
        ),
    )
    assert build_profile(cm4f_bad_len) is None

    # armv8-m: missing trustzone, wrong length via build_profile and direct, plus prefix/save/body/tail/tail_common failures
    fix_cm33_int = _FIXTURES[3]
    elf_cm33_int = _elf_for(fix_cm33_int)
    syms_cm33 = sw._resolve_symbols(elf_cm33_int)
    assert syms_cm33 is not None
    p_cm33_int = sw._port_instructions(
        elf_cm33_int, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm33_int is not None

    fix_cm33_fpu = _FIXTURES[4]
    elf_cm33_fpu = _elf_for(fix_cm33_fpu)
    syms_cm33_fpu = sw._resolve_symbols(elf_cm33_fpu)
    assert syms_cm33_fpu is not None
    p_cm33_fpu = sw._port_instructions(
        elf_cm33_fpu, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm33_fpu is not None

    # build_profile with armv8-m PendSV length != 64 and != 70
    cm33_bad_len = replace(
        elf_cm33_int,
        symbols=(
            CodeSymbol(
                "rt_hw_context_switch", fix_cm33_int.base, fix_cm33_int.pendsv_off, True
            ),
            CodeSymbol(
                "PendSV_Handler",
                fix_cm33_int.base + fix_cm33_int.pendsv_off,
                fix_cm33_int.switch_to_off - fix_cm33_int.pendsv_off - 2,
                True,
            ),
            CodeSymbol(
                "rt_hw_context_switch_to",
                fix_cm33_int.base + fix_cm33_int.switch_to_off,
                0x40,
                True,
            ),
        ),
    )
    assert build_profile(cm33_bad_len) is None

    # trustzone is None
    assert (
        sw._match_armv8m(
            elf_cm33_int,
            p_cm33_int,
            replace(syms_cm33, trustzone=None),
            sw_span,
            sw_ret,
            ps_span,
            st_span,
            fpu=False,
        )
        is None
    )
    # wrong length
    assert (
        sw._match_armv8m(
            elf_cm33_int, (), syms_cm33, sw_span, sw_ret, ps_span, st_span, fpu=False
        )
        is None
    )
    # prefix_ok fails (idx 0)
    assert (
        sw._match_armv8m(
            elf_cm33_int,
            (non_ldr, *p_cm33_int[1:]),
            syms_cm33,
            sw_span,
            sw_ret,
            ps_span,
            st_span,
            fpu=False,
        )
        is None
    )
    # save_ok fails for fpu=False (idx 32) and fpu=True (idx 32)
    bad_save_int = list(p_cm33_int)
    bad_save_int[32] = non_ldr
    assert (
        sw._match_armv8m(
            elf_cm33_int,
            tuple(bad_save_int),
            syms_cm33,
            sw_span,
            sw_ret,
            ps_span,
            st_span,
            fpu=False,
        )
        is None
    )
    bad_save_fpu = list(p_cm33_fpu)
    bad_save_fpu[32] = non_ldr
    assert (
        sw._match_armv8m(
            elf_cm33_fpu,
            tuple(bad_save_fpu),
            syms_cm33_fpu,
            sw_span,
            sw_ret,
            ps_span,
            st_span,
            fpu=True,
        )
        is None
    )
    # body_ok fails (idx 33 for non-fpu)
    bad_body = list(p_cm33_int)
    bad_body[33] = non_ldr
    assert (
        sw._match_armv8m(
            elf_cm33_int,
            tuple(bad_body),
            syms_cm33,
            sw_span,
            sw_ret,
            ps_span,
            st_span,
            fpu=False,
        )
        is None
    )
    # tail_ok fails (fpu=True, idx 63)
    bad_tail_fpu = list(p_cm33_fpu)
    bad_tail_fpu[63] = non_ldr
    assert (
        sw._match_armv8m(
            elf_cm33_fpu,
            tuple(bad_tail_fpu),
            syms_cm33_fpu,
            sw_span,
            sw_ret,
            ps_span,
            st_span,
            fpu=True,
        )
        is None
    )
    # tail_common_ok fails (idx 60 for non-fpu)
    bad_tail_common = list(p_cm33_int)
    bad_tail_common[60] = non_ldr
    assert (
        sw._match_armv8m(
            elf_cm33_int,
            tuple(bad_tail_common),
            syms_cm33,
            sw_span,
            sw_ret,
            ps_span,
            st_span,
            fpu=False,
        )
        is None
    )


def test_arm_scheduler_switch_operand_and_stage_contracts():
    """Verify every instruction operand check, unsized assembly fallback, and stage field."""
    import struct
    from dataclasses import replace

    from core.insn_thumb import ThumbInstruction
    from rtthread.backtrace import arm_scheduler_switch as sw

    elf_cm3 = _elf_for(_FIXTURES[1])
    syms_cm3 = sw._resolve_symbols(elf_cm3)
    assert syms_cm3 is not None

    # _expect_literal with rt=None and _expect failing on first of multiple operands
    ldr_insn = ThumbInstruction(
        0x1000, 2, "ldr_literal", {"rt": 2, "literal": _FIXTURES[1].base}
    )
    assert not sw._expect_literal(elf_cm3, ldr_insn, 0x9999_9999, rt=None)
    assert not sw._expect(
        ThumbInstruction(0x1000, 2, "ldr_imm", {"rt": 9, "rn": 2, "imm": 0}),
        "ldr_imm",
        rt=3,
        rn=2,
        imm=0,
    )

    # _resolve_symbols requires all three core pointers independently
    assert (
        sw._resolve_symbols(
            replace(
                elf_cm3,
                anchors=tuple(
                    a for a in elf_cm3.anchors if a[0] != "rt_interrupt_to_thread"
                ),
            )
        )
        is None
    )
    assert (
        sw._resolve_symbols(
            replace(
                elf_cm3,
                anchors=tuple(
                    a for a in elf_cm3.anchors if a[0] != "rt_interrupt_from_thread"
                ),
            )
        )
        is None
    )

    # Unsized assembly symbols (symbols=()) + padding after rt_hw_context_switch bx lr
    fix_cm3 = _FIXTURES[1]
    padded_blob = (
        fix_cm3.blob[: fix_cm3.pendsv_off]
        + b"\x00\xbf"
        + fix_cm3.blob[fix_cm3.pendsv_off :]
    )
    unsized_cm3 = ElfImage(
        endian="little",
        pointer_size=4,
        machine=40,
        sections=(
            ElfSection(".text", fix_cm3.base, padded_blob, SHF_EXECINSTR, 1),
            ElfSection(
                ".ARM.attributes",
                0,
                attributes_blob(b"aeabi", ((6, 10), (7, "M"))),
                0,
                0x70000003,
            ),
        ),
        symbols=(),
        anchors=(
            ("rt_hw_context_switch", fix_cm3.base),
            ("PendSV_Handler", fix_cm3.base + fix_cm3.pendsv_off + 2),
            ("rt_hw_context_switch_to", fix_cm3.base + fix_cm3.switch_to_off + 2),
            ("rt_thread_switch_interrupt_flag", fix_cm3.flag),
            ("rt_interrupt_from_thread", fix_cm3.from_ptr),
            ("rt_interrupt_to_thread", fix_cm3.to_ptr),
        ),
    )
    # Branch target offsets shifted by +2 in PendSV/switch_to won't affect ldr pc-relative? Wait:
    # Unsized ELF without inserting bytes inside text verifies end_name fallback directly:
    unsized_exact = replace(elf_cm3, symbols=())
    prof_unsized = build_profile(unsized_exact)
    assert prof_unsized is not None
    # Trailing nop after bx lr inside rt_hw_context_switch exercises stop_at_return=True:
    sw_end = fix_cm3.base + fix_cm3.pendsv_off
    # Use direct _verify_context_switch / _port_instructions with stop_at_return=True on padded section:
    padded_sw_elf = replace(
        unsized_cm3,
        anchors=(
            ("rt_hw_context_switch", fix_cm3.base),
            ("PendSV_Handler", sw_end + 2),
        ),
    )
    assert (
        sw._port_instructions(
            padded_sw_elf,
            "rt_hw_context_switch",
            "PendSV_Handler",
            sw._decode_thumb,
            stop_at_return=True,
        )
        is not None
    )

    # Helper: perturb every checked operand and mnemonic for checked instruction indices
    _CHECKED_KEYS = frozenset(
        {
            "rd",
            "rn",
            "rm",
            "rt",
            "imm",
            "sysm",
            "cond",
            "target",
            "flag",
            "reglist",
            "first",
            "count",
        }
    )

    def _assert_checked_operands_enforced(insns, checked_indices, match_fn):
        for idx in checked_indices:
            orig = insns[idx]
            bad_mnem = list(insns)
            bad_mnem[idx] = replace(orig, mnemonic="__bad__")
            assert match_fn(tuple(bad_mnem)) is None, f"idx {idx} mnemonic"
            for key, val in orig.operands.items():
                if key not in _CHECKED_KEYS:
                    continue
                if orig.mnemonic == "ldr_literal" and key != "rt":
                    continue
                if orig.mnemonic == "rsbs" and key == "rm":
                    continue
                bad_op = list(insns)
                perturbed = -999 if isinstance(val, int) else "__bad__"
                bad_op[idx] = replace(orig, operands={**orig.operands, key: perturbed})
                assert match_fn(tuple(bad_op)) is None, f"idx {idx} op {key}"

    # 1. _verify_context_switch (all 14 instructions)
    sw_insns_cm3 = sw._port_instructions(
        elf_cm3,
        "rt_hw_context_switch",
        "PendSV_Handler",
        sw._decode_thumb,
        stop_at_return=True,
    )
    assert sw_insns_cm3 is not None
    _assert_checked_operands_enforced(
        sw_insns_cm3,
        range(14),
        lambda ins: sw._verify_context_switch(elf_cm3, ins, syms_cm3, isa="armv7-m"),
    )
    # Also test CM0 literal _PENDSVSET_VALUE at index 11
    elf_cm0 = _elf_for(_FIXTURES[0])
    syms_cm0 = sw._resolve_symbols(elf_cm0)
    assert syms_cm0 is not None
    sw_insns_cm0 = sw._port_instructions(
        elf_cm0,
        "rt_hw_context_switch",
        "PendSV_Handler",
        sw._decode_thumb,
        stop_at_return=True,
    )
    assert sw_insns_cm0 is not None
    _assert_checked_operands_enforced(
        sw_insns_cm0,
        (11,),
        lambda ins: sw._verify_context_switch(elf_cm0, ins, syms_cm0, isa="armv6-m"),
    )

    # 2. _match_armv6m, _match_armv7m, _match_armv7em_fpu, _match_armv8m (int & fpu)
    sw_span = (fix_cm3.base, fix_cm3.base + fix_cm3.pendsv_off)
    ps_span = (fix_cm3.base + fix_cm3.pendsv_off, fix_cm3.base + fix_cm3.switch_to_off)
    st_span = (
        fix_cm3.base + fix_cm3.switch_to_off,
        fix_cm3.base + fix_cm3.switch_to_off + 32,
    )
    sw_ret = sw_span[1] - 2

    p_cm0 = sw._port_instructions(
        elf_cm0, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm0 is not None
    _assert_checked_operands_enforced(
        p_cm0,
        (
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            16,
            21,
            22,
            23,
            24,
            25,
            26,
            27,
            32,
            33,
            34,
            35,
            36,
            37,
        ),
        lambda p: sw._match_armv6m(
            elf_cm0, p, syms_cm0, sw_span, sw_ret, ps_span, st_span
        ),
    )

    p_cm3 = sw._port_instructions(
        elf_cm3, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm3 is not None
    _assert_checked_operands_enforced(
        p_cm3,
        range(22),
        lambda p: sw._match_armv7m(
            elf_cm3, p, syms_cm3, sw_span, sw_ret, ps_span, st_span
        ),
    )

    elf_cm4f = _elf_for(_FIXTURES[2])
    syms_cm4f = sw._resolve_symbols(elf_cm4f)
    assert syms_cm4f is not None
    p_cm4f = sw._port_instructions(
        elf_cm4f, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm4f is not None
    _assert_checked_operands_enforced(
        p_cm4f,
        (
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            19,
            20,
            21,
            22,
            23,
            24,
            25,
            26,
            27,
            28,
            29,
            30,
            31,
            34,
            35,
            36,
            37,
        ),
        lambda p: sw._match_armv7em_fpu(
            elf_cm4f, p, syms_cm4f, sw_span, sw_ret, ps_span, st_span
        ),
    )

    elf_cm33_int = _elf_for(_FIXTURES[3])
    syms_cm33_int = sw._resolve_symbols(elf_cm33_int)
    assert syms_cm33_int is not None
    p_cm33_int = sw._port_instructions(
        elf_cm33_int, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm33_int is not None
    _assert_checked_operands_enforced(
        p_cm33_int,
        (
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            16,
            31,
            32,
            33,
            34,
            35,
            36,
            37,
            38,
            39,
            40,
            41,
            42,
            43,
            44,
            45,
            46,
            47,
            48,
            49,
            50,
            51,
            59,
            60,
            61,
            62,
            63,
        ),
        lambda p: sw._match_armv8m(
            elf_cm33_int, p, syms_cm33_int, sw_span, sw_ret, ps_span, st_span, fpu=False
        ),
    )

    elf_cm33_fpu = _elf_for(_FIXTURES[4])
    syms_cm33_fpu = sw._resolve_symbols(elf_cm33_fpu)
    assert syms_cm33_fpu is not None
    p_cm33_fpu = sw._port_instructions(
        elf_cm33_fpu, "PendSV_Handler", "rt_hw_context_switch_to", sw._decode_thumb
    )
    assert p_cm33_fpu is not None
    _assert_checked_operands_enforced(
        p_cm33_fpu,
        (
            13,
            16,
            32,
            33,
            34,
            35,
            36,
            37,
            38,
            39,
            40,
            41,
            42,
            43,
            44,
            45,
            46,
            47,
            48,
            49,
            50,
            51,
            52,
            53,
            54,
            62,
            63,
            64,
            65,
            66,
            67,
            68,
            69,
        ),
        lambda p: sw._match_armv8m(
            elf_cm33_fpu, p, syms_cm33_fpu, sw_span, sw_ret, ps_span, st_span, fpu=True
        ),
    )

    # 3. Verify all stage entries (name, function, detail) and classify_stage exact bounds
    for fix in _FIXTURES:
        prof = build_profile(_elf_for(fix))
        assert prof is not None
        expected_stages = {
            prof.switch_return: (
                "switch-return",
                "rt_hw_context_switch",
                "rt_hw_context_switch completed setting PendSV and returns",
            ),
            prof.pendsv_entry: (
                "pendsv-entry",
                "PendSV_Handler",
                "PendSV entry before disabling interrupts or modifying stack state",
            ),
            prof.pendsv_save_pending: (
                "pendsv-save-pending",
                "PendSV_Handler",
                "PendSV read PSP before saving outgoing task registers",
            ),
            prof.pendsv_switch_to: (
                "pendsv-switch-to",
                "PendSV_Handler",
                "PendSV outgoing state settled; preparing to load incoming task",
            ),
            prof.pendsv_saved_sp: (
                "pendsv-saved-sp",
                "PendSV_Handler",
                "PendSV holds incoming task saved SP before register restore",
            ),
            prof.pendsv_restored_pending_psp: (
                "pendsv-restored-pending-psp",
                "PendSV_Handler",
                "PendSV restored incoming software registers; PSP write is pending",
            ),
            prof.pendsv_psp_written: (
                "pendsv-psp-written",
                "PendSV_Handler",
                "PendSV updated PSP to incoming task hardware frame",
            ),
            prof.pendsv_exception_return: (
                "pendsv-exception-return",
                "PendSV_Handler",
                "PendSV is at exception-return instruction with restored registers",
            ),
        }
        if prof.pendsv_save_written is not None:
            expected_stages[prof.pendsv_save_written] = (
                "pendsv-save-written",
                "PendSV_Handler",
                "PendSV wrote outgoing software context buffer prior to sp writeback",
            )
        assert len(prof.stages) == len(expected_stages)
        for pc, (name, fn, detail) in expected_stages.items():
            st = classify_stage(prof, pc | 1)
            assert st is not None
            assert (st.name, st.function, st.detail) == (name, fn, detail)

        # Boundary checks for ambiguous spans (start inclusive, end exclusive)
        s_sw = classify_stage(prof, prof.switch_start)
        assert s_sw is not None and s_sw.name == "ambiguous"
        assert s_sw.function == "rt_hw_context_switch"
        assert s_sw.detail == "pc is inside rt_hw_context_switch before completion"
        assert (
            classify_stage(prof, prof.switch_end) is not None
        )  # start of pendsv (entry)
        s_ps = classify_stage(prof, prof.pendsv_entry + 2)
        assert s_ps is not None and s_ps.name == "ambiguous"
        assert s_ps.function == "PendSV_Handler"
        assert (
            s_ps.detail
            == "pc is at an unverified or mid-transition PendSV_Handler instruction"
        )
        s_to = classify_stage(prof, prof.switch_to_start)
        assert s_to is not None and s_to.name == "ambiguous"
        assert s_to.function == "rt_hw_context_switch_to"
        assert s_to.detail == "pc is inside rt_hw_context_switch_to before first PendSV"
        assert classify_stage(prof, prof.switch_to_end) is None
        assert classify_stage(prof, prof.switch_start - 2) is None

    # Disjoint spans verify exclusive upper bound on switch_end and pendsv_end
    disjoint = replace(
        prof_unsized,
        switch_end=prof_unsized.switch_start + 4,
        pendsv_end=prof_unsized.pendsv_start + 4,
        stages={},
    )
    assert classify_stage(disjoint, disjoint.switch_end) is None
    assert classify_stage(disjoint, disjoint.pendsv_end) is None

    # Verify _verify_context_switch_to exact 40-instruction limit vs 41-instruction refusal
    sw_to_40_blob = (
        struct.pack(
            "<4H", 0x4814, 0x4915, 0x4A15, 0x4B16
        )  # 4 ldr_literal (pool at +0x54)
        + struct.pack("<2H", 0xF380, 0x8808)  # msr msp, r0 (1 insn)
        + (b"\x00\xbf" * 34)  # 34 nops -> total 39 insns before bx lr
        + struct.pack("<H", 0x4770)  # 40th insn: bx lr -> passes len < 40
        + b"\x00\x00"  # pad to 4-byte aligned pool at +0x54
        + struct.pack("<4I", fix_cm3.to_ptr, fix_cm3.from_ptr, fix_cm3.flag, 0xE000ED04)
    )
    elf_40 = ElfImage(
        endian="little",
        pointer_size=4,
        machine=40,
        sections=(ElfSection(".text", 0x2000, sw_to_40_blob, SHF_EXECINSTR, 1),),
        symbols=(),
        anchors=(("rt_hw_context_switch_to", 0x2000),),
    )
    assert sw._verify_context_switch_to(elf_40, syms_cm3) is not None
    sw_to_41_blob = (
        struct.pack("<4H", 0x4814, 0x4915, 0x4A15, 0x4B16)
        + struct.pack("<2H", 0xF380, 0x8808)
        + (b"\x00\xbf" * 35)  # 35 nops -> 41st insn would be bx lr -> refused
        + struct.pack("<H", 0x4770)
        + struct.pack("<4I", fix_cm3.to_ptr, fix_cm3.from_ptr, fix_cm3.flag, 0xE000ED04)
    )
    elf_41 = replace(
        elf_40, sections=(ElfSection(".text", 0x2000, sw_to_41_blob, SHF_EXECINSTR, 1),)
    )
    assert sw._verify_context_switch_to(elf_41, syms_cm3) is None


def test_build_stage_seed_arm_fail_closed_and_edge_branches():
    """Cover every fail-closed guard, context selection branch, and edge path in build_stage_seed."""
    from dataclasses import replace

    from core.stack_frame_parser import StackContextSelection

    stack_base = 0x20000000
    sp_offset = 16
    old_tcb = 0x20000100
    new_tcb = 0x20000200
    other_tcb = 0x20000300
    low, high = stack_base, stack_base + 0x400

    # --- 1. ARMv7-M baseline: top-level guards, _resolve_old_thread, _resolve_new_thread, _decode_hw_frame ---
    fix_cm3 = _FIXTURES[1]
    prof_cm3 = build_profile(_elf_for(fix_cm3))
    assert prof_cm3 is not None
    mem = bytearray(0x400)
    top = high - 128
    hw, regs = _build_saved_frame(
        mem, stack_base, top=top, fix=fix_cm3, fpu=False, pc=0x4020, lr=0x4010
    )
    read = _memory_reader(mem, stack_base)

    def call_cm3(
        *,
        tcb=old_tcb,
        t_sp=top,
        entry: int | None = 0x4000,
        flag: int | None = 1,
        from_ptr: int | None = old_tcb + sp_offset,
        to_ptr: int | None = new_tcb + sp_offset,
        current: int | None = new_tcb,
        sp_off: int | None = sp_offset,
        pc=prof_cm3.pendsv_entry,
        sp=0x20001800,
        psp: int | None = hw,
        exc=14,
        live_regs=None,
        sel=fix_cm3.selection,
        reader=read,
        stkalign=True,
        prof=prof_cm3,
        low=low,
        high=high,
    ):
        return build_stage_seed(
            prof,
            sel,
            flag_value=flag,
            from_ptr=from_ptr,
            to_ptr=to_ptr,
            sp_offset=sp_off,
            thread_addr=tcb,
            thread_sp=t_sp,
            thread_entry=entry,
            current_addr=current,
            low=low,
            high=high,
            endian="little",
            stkalign=stkalign,
            read=reader,
            live_pc=pc,
            live_sp=sp,
            live_psp=psp,
            live_exc=exc,
            live_regs={**regs, 14: 0xFFFFFFFD} if live_regs is None else live_regs,
        )

    # Top-level guards in build_stage_seed
    assert call_cm3(flag=None) == "scheduler-state-unavailable"
    assert call_cm3(from_ptr=None) == "scheduler-state-unavailable"
    assert call_cm3(to_ptr=None) == "scheduler-state-unavailable"
    assert call_cm3(sp_off=None) == "scheduler-state-unavailable"
    assert call_cm3(to_ptr=0) == "scheduler-transition-unproven"
    assert call_cm3(current=None) == "scheduler-owner-inconsistent"
    assert call_cm3(current=old_tcb) == "scheduler-owner-inconsistent"
    assert (
        call_cm3(tcb=new_tcb, from_ptr=new_tcb + sp_offset)
        == "scheduler-owner-inconsistent"
    )

    # other thread with failing _decode_saved_thread and selection.context is None
    assert (
        call_cm3(
            tcb=other_tcb,
            sel=StackContextSelection("armv7-m", "arm", None, "unsupported"),
        )
        == "unsupported-port"
    )
    mem_bad_pc = bytearray(mem)
    _write_u32(mem_bad_pc, stack_base, hw + 24, 0)
    read_bad_pc = _memory_reader(mem_bad_pc, stack_base)
    assert call_cm3(tcb=other_tcb, reader=read_bad_pc) == "no-saved-context"

    # _stage_detail(stage=None) -> pending-before-pendsv (outside handler, flag=1)
    pending_old = call_cm3(pc=0x4020, flag=1, exc=0, sp=hw, psp=hw)
    assert isinstance(pending_old, SchedulerSeed)
    assert pending_old.stage == "pending-before-pendsv"
    assert pending_old.seed.pc == 0x4020 and pending_old.seed.source == "current"

    # switch-return edge cases on old thread
    assert (
        call_cm3(pc=prof_cm3.switch_return, flag=0) == "scheduler-transition-unproven"
    )
    assert (
        call_cm3(pc=prof_cm3.switch_return, flag=1, exc=14)
        == "scheduler-stage-ambiguous:PendSV_Handler"
    )
    assert (
        call_cm3(pc=prof_cm3.switch_return, flag=1, exc=0, sp=low - 4, psp=low - 4)
        == "scheduler-psp-inconsistent"
    )
    assert (
        call_cm3(pc=prof_cm3.switch_return, flag=1, exc=0, sp=hw + 4, psp=hw)
        == "scheduler-psp-inconsistent"
    )
    ok_sw_ret = call_cm3(pc=prof_cm3.switch_return, flag=1, exc=0, sp=hw, psp=hw)
    assert isinstance(ok_sw_ret, SchedulerSeed) and ok_sw_ret.owner == "old"
    ok_sw_ret_no_entry = call_cm3(
        pc=prof_cm3.switch_return, flag=1, exc=0, sp=hw, psp=hw, entry=None
    )
    assert isinstance(ok_sw_ret_no_entry, SchedulerSeed)
    assert ok_sw_ret_no_entry.seed.root_pc is None
    assert (
        call_cm3(pc=prof_cm3.switch_return, flag=1, exc=11, psp=None)
        == "exception-task-context-conflict"
    )
    assert (
        call_cm3(pc=prof_cm3.switch_return, flag=1, exc=11, psp=low - 4)
        == "exception-task-context-conflict"
    )

    # PendSV stages on old thread
    assert (
        call_cm3(pc=prof_cm3.pendsv_entry, flag=1, exc=0)
        == "scheduler-transition-unproven"
    )
    assert call_cm3(pc=prof_cm3.pendsv_entry, flag=0) == "scheduler-transition-unproven"
    assert (
        call_cm3(pc=prof_cm3.pendsv_save_pending, flag=1)
        == "scheduler-transition-unproven"
    )
    assert (
        call_cm3(pc=prof_cm3.pendsv_entry, flag=1, live_regs={**regs, 14: 0xFFFFFFE1})
        == "scheduler-exc-return-inconsistent"
    )
    assert (
        call_cm3(pc=prof_cm3.pendsv_entry, flag=1, psp=None)
        == "scheduler-psp-inconsistent"
    )

    # _decode_hw_frame failures via pendsv_entry
    assert (
        call_cm3(pc=prof_cm3.pendsv_entry, flag=1, psp=high - 16)
        == "scheduler-frame-outside-task-stack"
    )
    assert (
        call_cm3(pc=prof_cm3.pendsv_entry, flag=1, live_regs={14: 0xFFFFFFFD})
        == "live-registers-unavailable"
    )

    def _drop_addr_reader(drop_addr: int):
        def _r(addr: int, size: int) -> bytes | None:
            if addr <= drop_addr < addr + size or (drop_addr <= addr < drop_addr + 4):
                return None
            return read(addr, size)

        return _r

    assert (
        call_cm3(
            pc=prof_cm3.pendsv_entry,
            flag=1,
            reader=_drop_addr_reader(hw + 8),
        )
        == "scheduler-context-unreadable"
    )
    assert (
        call_cm3(
            pc=prof_cm3.pendsv_entry,
            flag=1,
            reader=_drop_addr_reader(hw + 24),
        )
        == "scheduler-context-unreadable"
    )
    mem_no_t = bytearray(mem)
    _write_u32(mem_no_t, stack_base, hw + 28, 0)
    assert (
        call_cm3(
            pc=prof_cm3.pendsv_entry,
            flag=1,
            reader=_memory_reader(mem_no_t, stack_base),
        )
        == "scheduler-frame-not-thumb"
    )
    mem_ipsr = bytearray(mem)
    _write_u32(mem_ipsr, stack_base, hw + 28, 0x01000003)
    assert (
        call_cm3(
            pc=prof_cm3.pendsv_entry,
            flag=1,
            reader=_memory_reader(mem_ipsr, stack_base),
        )
        == "scheduler-frame-ipsr-invalid"
    )
    # stkalign pushes caller_sp past high when hw = high - 32 and STKALIGN bit set
    edge_hw = high - 32
    _build_saved_frame(
        mem_ipsr,
        stack_base,
        top=edge_hw - 32,
        fix=fix_cm3,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    _write_u32(mem_ipsr, stack_base, edge_hw + 28, 0x01000200)
    assert (
        call_cm3(
            pc=prof_cm3.pendsv_entry,
            flag=1,
            psp=edge_hw,
            stkalign=True,
            reader=_memory_reader(mem_ipsr, stack_base),
        )
        == "scheduler-frame-outside-task-stack"
    )

    # pendsv-save-written on old thread (use armv7-m soft-float fixture with save_written=None vs cm0/cm4f below;
    # and post-switch stages on old thread for cm3)
    assert (
        call_cm3(pc=prof_cm3.pendsv_switch_to, flag=1)
        == "scheduler-transition-unproven"
    )
    assert (
        call_cm3(
            pc=prof_cm3.pendsv_switch_to,
            flag=0,
            sel=StackContextSelection("armv7-m", "arm", None, "bad"),
        )
        == "unsupported-port"
    )
    assert (
        call_cm3(pc=prof_cm3.pendsv_switch_to, flag=0, psp=hw + 4)
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        call_cm3(pc=prof_cm3.pendsv_psp_written, flag=0, reader=read_bad_pc)
        == "no-saved-context"
    )

    # _check_restored_state armv7-m and armv6-m pendsv-exception-return lr/r0 checks + _resolve_new_thread guards
    assert (
        call_cm3(tcb=new_tcb, pc=prof_cm3.switch_return, flag=0)
        == "scheduler-transition-unproven"
    )
    assert (
        call_cm3(tcb=new_tcb, pc=prof_cm3.pendsv_save_pending, flag=0, exc=0)
        == "scheduler-transition-unproven"
    )
    assert (
        call_cm3(
            tcb=new_tcb,
            pc=prof_cm3.pendsv_saved_sp,
            flag=0,
            live_regs={**regs, 1: top + 4},
        )
        == "scheduler-restore-window-inconsistent"
    )
    assert (
        call_cm3(
            tcb=new_tcb,
            pc=prof_cm3.pendsv_saved_sp,
            flag=0,
            live_regs={**regs, 1: top},
            reader=read_bad_pc,
        )
        == "no-saved-context"
    )
    assert (
        call_cm3(tcb=new_tcb, pc=prof_cm3.pendsv_restored_pending_psp, flag=1)
        == "scheduler-transition-unproven"
    )
    assert (
        call_cm3(tcb=new_tcb, pc=prof_cm3.pendsv_restored_pending_psp, flag=0, exc=0)
        == "scheduler-transition-unproven"
    )
    assert (
        call_cm3(
            tcb=new_tcb,
            pc=prof_cm3.pendsv_restored_pending_psp,
            flag=0,
            live_regs={**regs, 1: hw, 14: 0xFFFFFFFD},
            sel=StackContextSelection("armv7-m", "arm", None, "bad"),
        )
        == "unsupported-port"
    )
    assert (
        call_cm3(
            tcb=new_tcb,
            pc=prof_cm3.pendsv_restored_pending_psp,
            flag=0,
            live_regs={**regs, 1: hw + 4},
        )
        == "scheduler-restore-window-inconsistent"
    )
    assert (
        call_cm3(tcb=new_tcb, pc=prof_cm3.pendsv_psp_written, flag=0, psp=hw + 4)
        == "scheduler-psp-inconsistent"
    )
    assert (
        call_cm3(
            tcb=new_tcb,
            pc=prof_cm3.pendsv_exception_return,
            flag=0,
            psp=hw,
            live_regs={**regs, 14: 0xFFFFFFE1},
        )
        == "scheduler-exc-return-inconsistent"
    )

    # armv6-m r0 exc-return check
    fix_cm0 = _FIXTURES[0]
    prof_cm0 = build_profile(_elf_for(fix_cm0))
    assert prof_cm0 is not None
    mem0 = bytearray(0x400)
    hw0, regs0 = _build_saved_frame(
        mem0, stack_base, top=top, fix=fix_cm0, fpu=False, pc=0x4020, lr=0x4010
    )
    assert (
        build_stage_seed(
            prof_cm0,
            fix_cm0.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=new_tcb,
            thread_sp=top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=_memory_reader(mem0, stack_base),
            live_pc=prof_cm0.pendsv_exception_return,
            live_sp=0x20001800,
            live_psp=hw0,
            live_exc=14,
            live_regs={**regs0, 0: 0},
        )
        == "scheduler-exc-return-inconsistent"
    )

    # --- 2. armv7e-m FPU: flag=0, flag unreadable, invalid flag, r4/r3/r1 mismatches, lr mismatch ---
    fix_cm4f = _FIXTURES[2]
    prof_cm4f = build_profile(_elf_for(fix_cm4f))
    assert prof_cm4f is not None
    assert prof_cm4f.pendsv_save_written is not None
    assert prof_cm4f.pendsv_restored_pending_psp is not None
    mem_4f_basic = bytearray(0x400)
    top4 = high - 160
    hw4_basic, regs4_basic = _build_saved_frame(
        mem_4f_basic,
        stack_base,
        top=top4,
        fix=fix_cm4f,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    read_4f_basic = _memory_reader(mem_4f_basic, stack_base)

    # flag == 0 on armv7e-m FPU works across pendsv-save-written and pendsv-restored-pending-psp
    seed_4f_save0 = build_stage_seed(
        prof_cm4f,
        fix_cm4f.selection,
        flag_value=0,
        from_ptr=old_tcb + sp_offset,
        to_ptr=new_tcb + sp_offset,
        sp_offset=sp_offset,
        thread_addr=old_tcb,
        thread_sp=top4,
        thread_entry=0x4000,
        current_addr=new_tcb,
        low=low,
        high=high,
        endian="little",
        stkalign=True,
        read=read_4f_basic,
        live_pc=prof_cm4f.pendsv_save_written,
        live_sp=0x20001800,
        live_psp=hw4_basic,
        live_exc=14,
        live_regs={**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 0},
    )
    assert isinstance(seed_4f_save0, SchedulerSeed) and seed_4f_save0.seed.pc == 0x4020

    # pendsv-save-written failure branches
    def call_4f_save(
        live_regs,
        *,
        sel=fix_cm4f.selection,
        reader=read_4f_basic,
        flag=0,
        psp: int | None = hw4_basic,
    ):
        return build_stage_seed(
            prof_cm4f,
            sel,
            flag_value=flag,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=top4,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=reader,
            live_pc=_present(prof_cm4f.pendsv_save_written),
            live_sp=0x20001800,
            live_psp=psp,
            live_exc=14,
            live_regs=live_regs,
        )

    assert (
        call_4f_save({**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 0}, flag=1)
        == "scheduler-save-window-inconsistent"
    )
    assert (
        call_4f_save({**regs4_basic, 0: 0, 1: top4, 4: 0})
        == "scheduler-save-window-inconsistent"
    )
    assert (
        call_4f_save({**regs4_basic, 0: old_tcb + sp_offset, 4: 0})
        == "scheduler-save-window-inconsistent"
    )
    assert (
        call_4f_save({**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 0}, psp=None)
        == "scheduler-save-window-inconsistent"
    )
    assert (
        call_4f_save(
            {**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 0}, psp=hw4_basic + 4
        )
        == "scheduler-save-window-inconsistent"
    )
    assert (
        call_4f_save({**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 99})
        == "scheduler-save-window-inconsistent"
    )
    assert (
        call_4f_save(
            {**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 0},
            reader=lambda _a, _s: None,
        )
        == "saved-context-unreadable"
    )
    mem_bad_flag = bytearray(mem_4f_basic)
    _write_u32(mem_bad_flag, stack_base, top4, 2)
    assert (
        call_4f_save(
            {**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 2},
            reader=_memory_reader(mem_bad_flag, stack_base),
        )
        == "unsupported-extension-context"
    )
    _write_u32(mem_bad_flag, stack_base, top4, 1)
    assert (
        call_4f_save(
            {**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 1},
            sel=replace(fix_cm4f.selection, alt_context=None),
            reader=_memory_reader(mem_bad_flag, stack_base),
        )
        == "unsupported-extension-context"
    )
    mem_bad_sw_pc = bytearray(mem_4f_basic)
    _write_u32(mem_bad_sw_pc, stack_base, hw4_basic + 24, 0)
    assert (
        call_4f_save(
            {**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 0},
            reader=_memory_reader(mem_bad_sw_pc, stack_base),
        )
        == "no-saved-context"
    )

    # _check_restored_state armv7e-m FPU r3 mismatch & pendsv_exception_return lr mismatch
    assert (
        build_stage_seed(
            prof_cm4f,
            fix_cm4f.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=new_tcb,
            thread_sp=top4,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=read_4f_basic,
            live_pc=prof_cm4f.pendsv_restored_pending_psp,
            live_sp=0x20001800,
            live_psp=hw4_basic,
            live_exc=14,
            live_regs={**regs4_basic, 1: hw4_basic, 3: 1},
        )
        == "scheduler-restore-window-inconsistent"
    )
    mem_4f_ext = bytearray(0x400)
    top4e = high - 240
    hw4_ext, regs4_ext = _build_saved_frame(
        mem_4f_ext, stack_base, top=top4e, fix=fix_cm4f, fpu=True, pc=0x4020, lr=0x4010
    )
    assert (
        build_stage_seed(
            prof_cm4f,
            fix_cm4f.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=new_tcb,
            thread_sp=top4e,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=_memory_reader(mem_4f_ext, stack_base),
            live_pc=prof_cm4f.pendsv_exception_return,
            live_sp=0x20001800,
            live_psp=hw4_ext,
            live_exc=14,
            live_regs={**regs4_ext, 3: 1, 14: 0xFFFFFFFD},
        )
        == "scheduler-exc-return-inconsistent"
    )

    # --- 3. armv8-m.mainline: TrustZone symbol unreadable, unreadable header, bad lr in _check_restored_state ---
    fix_cm33 = _FIXTURES[3]
    prof_cm33 = build_profile(_elf_for(fix_cm33))
    assert prof_cm33 is not None
    assert prof_cm33.trustzone_symbol is not None
    assert prof_cm33.pendsv_restored_pending_psp is not None
    mem33 = bytearray(0x400)
    top33 = high - 160
    hw33, regs33 = _build_saved_frame(
        mem33, stack_base, top=top33, fix=fix_cm33, fpu=False, pc=0x4020, lr=0x4010
    )
    _write_u32(mem33, stack_base, top33 + 8, low)

    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=1,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=top33,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=_memory_reader(mem33, stack_base, tz_addr=None),
            live_pc=prof_cm33.pendsv_entry,
            live_sp=0x20001800,
            live_psp=hw33,
            live_exc=14,
            live_regs={**regs33, 14: 0xFFFFFFFD},
        )
        == "scheduler-state-unavailable"
    )
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=top33,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=lambda addr, _size: (
                b"\x00\x00\x00\x00" if addr == prof_cm33.trustzone_symbol else None
            ),
            live_pc=prof_cm33.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=hw33,
            live_exc=14,
            live_regs={**regs33, 14: 0xFFFFFFFD},
        )
        == "saved-context-unreadable"
    )
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=new_tcb,
            thread_sp=top33,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=_memory_reader(mem33, stack_base, tz_addr=fix_cm33.tz, tz=0),
            live_pc=prof_cm33.pendsv_restored_pending_psp,
            live_sp=0x20001800,
            live_psp=hw33,
            live_exc=14,
            live_regs={**regs33, 1: hw33, 14: 0xFFFFFFED},
            live_psplim=low,
            live_control=2,
        )
        == "scheduler-exc-return-inconsistent"
    )

    # --- 4. Mutant-killer invariants: bounds leakage, exact SeedFrame fields, stkalign/FPU/entry, Core checks ---
    # 4a. Backing memory wider than [sub_low, sub_high] must fail closed when slots sit outside [sub_low, sub_high]
    wide_base = stack_base
    wide_mem = bytearray(0x600)
    sub_low, sub_high = wide_base + 0x100, wide_base + 0x300
    sub_read = _memory_reader(wide_mem, wide_base, tz_addr=fix_cm33.tz, tz=0)
    oob_top_low = sub_low - 4
    oob_hw_low, oob_regs_low = _build_saved_frame(
        wide_mem,
        wide_base,
        top=oob_top_low,
        fix=fix_cm3,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    assert (
        build_stage_seed(
            prof_cm3,
            fix_cm3.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=other_tcb,
            thread_sp=oob_top_low,
            thread_entry=0x4001,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm3.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=oob_hw_low,
            live_exc=14,
            live_regs=oob_regs_low,
        )
        == "saved-context-unreadable"
    )

    # armv7e-m FPU save_written & restored bounds leakage when top < sub_low and top > sub_high - 100
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=oob_top_low,
        fix=fix_cm4f,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    assert (
        build_stage_seed(
            prof_cm4f,
            fix_cm4f.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=oob_top_low,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm4f.pendsv_save_written,
            live_sp=0x20001800,
            live_psp=oob_top_low + 36,
            live_exc=14,
            live_regs={**oob_regs_low, 0: old_tcb + sp_offset, 1: oob_top_low, 4: 0},
        )
        == "saved-context-unreadable"
    )
    # _save_written_core_matches armv8-m psplim/ctrl bounds & field checks
    cm33_in_top = sub_low + 0x40
    _hw33_in, regs33_in = _build_saved_frame(
        wide_mem,
        wide_base,
        top=cm33_in_top,
        fix=fix_cm33,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    _write_u32(wide_mem, wide_base, cm33_in_top + 8, sub_low)
    _write_u32(wide_mem, wide_base, cm33_in_top + 12, 2)
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=oob_top_low,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm33.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=oob_top_low + 48,
            live_exc=14,
            live_regs=regs33_in,
        )
        == "saved-context-unreadable"
    )
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=cm33_in_top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=_present(prof_cm33.pendsv_save_written),
            live_sp=0x20001800,
            live_psp=cm33_in_top + 48,
            live_exc=14,
            live_regs={
                **regs33_in,
                0: old_tcb + sp_offset,
                1: cm33_in_top,
                2: 1,
                3: 0xFFFFFFFD,
                4: sub_low,
                5: 2,
            },
        )
        == "scheduler-save-window-inconsistent"
    )
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=cm33_in_top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=_present(prof_cm33.pendsv_save_written),
            live_sp=0x20001800,
            live_psp=cm33_in_top + 48,
            live_exc=14,
            live_regs={
                **regs33_in,
                0: old_tcb + sp_offset,
                1: cm33_in_top,
                2: 0,
                3: 0xFFFFFFFD,
                4: sub_low,
                5: 99,
            },
        )
        == "scheduler-save-window-inconsistent"
    )

    # _check_restored_state armv8m-fpu with basic frame + live_control SFPA+FPCA must reject
    fix_cm33_fpu = _FIXTURES[4]
    prof_cm33_fpu = build_profile(_elf_for(fix_cm33_fpu))
    assert prof_cm33_fpu is not None
    assert prof_cm33_fpu.pendsv_restored_pending_psp is not None
    assert (
        build_stage_seed(
            prof_cm33_fpu,
            fix_cm33_fpu.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=new_tcb,
            thread_sp=cm33_in_top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=_memory_reader(wide_mem, wide_base, tz_addr=fix_cm33_fpu.tz, tz=0),
            live_pc=prof_cm33_fpu.pendsv_restored_pending_psp,
            live_sp=0x20001800,
            live_psp=_hw33_in,
            live_exc=14,
            live_regs={**regs33_in, 1: _hw33_in, 14: 0xFFFFFFFD},
            live_psplim=sub_low,
            live_control=0x0E,
        )
        == "unsupported-extension-context"
    )

    # 4b. Exact SeedFrame fields: caller_sp == high, stkalign False with STKALIGN bit, entry & ~1, live_pc & ~1, FPU hw_frame
    exact_hw = high - 32
    _build_saved_frame(
        mem, stack_base, top=exact_hw - 32, fix=fix_cm3, fpu=False, pc=0x4021, lr=0x4010
    )
    _write_u32(mem, stack_base, exact_hw + 28, 0x01000200)  # STKALIGN set
    assert (
        call_cm3(
            pc=prof_cm3.pendsv_entry, flag=1, psp=exact_hw, stkalign=False, entry=0x4001
        )
        == "scheduler-frame-pc-invalid"
    )
    _write_u32(mem, stack_base, exact_hw + 24, 0x4020)
    seed_exact = call_cm3(
        pc=prof_cm3.pendsv_entry,
        flag=1,
        psp=exact_hw,
        stkalign=False,
        entry=0x4001,
    )
    assert isinstance(seed_exact, SchedulerSeed)
    assert seed_exact.seed.pc == 0x4020
    assert seed_exact.seed.sp == high
    assert seed_exact.seed.regs[13] == high and seed_exact.seed.regs[15] == 0x4020
    assert seed_exact.seed.source == "current" and seed_exact.seed.root_pc == 0x4000
    assert seed_exact.stage == "pendsv-entry" and seed_exact.owner == "old"
    assert (
        seed_exact.evidence
        == "PendSV entry before disabling interrupts or modifying stack state"
    )

    # unstarted=True vs unstarted=False on odd hw pc at new_tcb pendsv_exception_return
    un_top = high - 128
    un_hw, un_regs = _build_saved_frame(
        mem,
        stack_base,
        top=un_top,
        fix=fix_cm3,
        fpu=False,
        pc=0x5001,
        lr=0xFFFFFFFD,
        fill=0xDEADBEEF,
    )
    seed_un = call_cm3(
        tcb=new_tcb,
        t_sp=un_top,
        entry=0x5001,
        flag=0,
        pc=prof_cm3.pendsv_exception_return,
        psp=un_hw,
        live_regs={**un_regs, 14: 0xFFFFFFFD},
    )
    assert isinstance(seed_un, SchedulerSeed)
    assert (
        seed_un.seed.source == "unstarted"
        and seed_un.seed.root_pc == 0x5000
        and seed_un.seed.pc == 0x5000
    )
    assert seed_un.seed.regs[13] == un_hw + 32 and seed_un.seed.regs[15] == 0x5000
    assert (
        call_cm3(
            tcb=new_tcb,
            t_sp=un_top,
            entry=0x5001,
            flag=0,
            pc=prof_cm3.pendsv_exception_return,
            psp=un_hw,
            live_regs={**un_regs, 4: 0x1, 14: 0xFFFFFFFD},
        )
        == "scheduler-restore-window-inconsistent"
    )

    # switch-return exc=11 and stage=None exact detail + regs[13]/process_sp/exception_number
    seed_exc = call_cm3(
        pc=0x4021,
        flag=1,
        exc=11,
        sp=0x20001800,
        psp=hw,
        entry=0x4001,
    )
    assert isinstance(seed_exc, SchedulerSeed)
    assert seed_exc.stage == "pending-before-pendsv"
    assert seed_exc.evidence == "interrupt active prior to PendSV entry"
    assert seed_exc.seed.pc == 0x4020 and seed_exc.seed.root_pc == 0x4000
    assert seed_exc.seed.exception_number == 11 and seed_exc.seed.process_sp == hw
    assert seed_exc.seed.regs[13] == 0x20001800

    # armv7e-m soft-float rejects FPU exc_return in pendsv-entry
    soft_fix2 = _PortFixture(
        name="armv7e-m-soft2",
        arch="armv7e-m",
        blob=_CM3_SWITCH,
        base=0x583E,
        pendsv_off=0x20,
        switch_to_off=0x5C,
        flag=0x20005F04,
        from_ptr=0x20005EFC,
        to_ptr=0x20005F00,
        tz=None,
        selection=StackContextSelection(
            "armv7e-m", "arm", ARMV7M_INTEGER, "ok", abi="aapcs32"
        ),
    )
    prof_soft2 = build_profile(_elf_for(soft_fix2))
    assert prof_soft2 is not None
    assert (
        build_stage_seed(
            prof_soft2,
            soft_fix2.selection,
            flag_value=1,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=low,
            high=high,
            endian="little",
            stkalign=True,
            read=read,
            live_pc=prof_soft2.pendsv_entry,
            live_sp=0x20001800,
            live_psp=hw,
            live_exc=14,
            live_regs={**regs, 14: 0xFFFFFFED},
        )
        == "scheduler-exc-return-inconsistent"
    )

    # pendsv_entry with extended FPU hw frame checks caller_sp == hw + 104
    hw4e, regs4e = _build_saved_frame(
        mem_4f_ext, stack_base, top=top4e, fix=fix_cm4f, fpu=True, pc=0x4020, lr=0x4010
    )
    seed_4f_entry = build_stage_seed(
        prof_cm4f,
        fix_cm4f.selection,
        flag_value=1,
        from_ptr=old_tcb + sp_offset,
        to_ptr=new_tcb + sp_offset,
        sp_offset=sp_offset,
        thread_addr=old_tcb,
        thread_sp=top4e,
        thread_entry=0x4000,
        current_addr=new_tcb,
        low=low,
        high=high,
        endian="little",
        stkalign=True,
        read=_memory_reader(mem_4f_ext, stack_base),
        live_pc=prof_cm4f.pendsv_entry,
        live_sp=0x20001800,
        live_psp=hw4e,
        live_exc=14,
        live_regs={**regs4e, 14: 0xFFFFFFED},
    )
    assert (
        isinstance(seed_4f_entry, SchedulerSeed) and seed_4f_entry.seed.sp == hw4e + 104
    )

    # pendsv-save-written exact SeedFrame fields + other/from_ptr=1 edge case
    save_full = call_4f_save({**regs4_basic, 0: old_tcb + sp_offset, 1: top4, 4: 0})
    assert isinstance(save_full, SchedulerSeed)
    assert save_full.stage == "pendsv-save-written" and save_full.owner == "old"
    assert save_full.seed.sp == hw4_basic + 32 and save_full.seed.root_pc == 0x4000
    assert (
        save_full.seed.regs[13] == hw4_basic + 32 and save_full.seed.regs[15] == 0x4020
    )
    assert "outgoing software context buffer" in save_full.evidence

    # from_ptr == 1 matches thread_addr=1, sp_offset=0 (kills from_ptr != 0 -> from_ptr != 1)
    from_one = build_stage_seed(
        prof_cm3,
        fix_cm3.selection,
        flag_value=1,
        from_ptr=1,
        to_ptr=new_tcb + sp_offset,
        sp_offset=0,
        thread_addr=1,
        thread_sp=top,
        thread_entry=0x4000,
        current_addr=new_tcb + sp_offset,
        low=low,
        high=high,
        endian="little",
        stkalign=True,
        read=read,
        live_pc=prof_cm3.switch_return,
        live_sp=hw,
        live_psp=hw,
        live_exc=0,
        live_regs=regs,
    )
    assert isinstance(from_one, SchedulerSeed) and from_one.owner == "old"

    # 4c. Kill remaining ARM mutants: high-bound checks in wide_mem, other thread fields, stkalign=True valid,
    # exc_return/header[0] separate checks, saved_psplim > top - sp_offset, armv7e-m basic exc_return, new_tcb stkalign=False
    oob_top_high = sub_high - 12
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=oob_top_high - 88,
        fix=fix_cm3,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    # Place saved frame spanning past sub_high
    assert (
        build_stage_seed(
            prof_cm3,
            fix_cm3.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=other_tcb,
            thread_sp=oob_top_high,
            thread_entry=0x6001,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm3.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=oob_top_high + 32,
            live_exc=14,
            live_regs=regs,
        )
        == "no-saved-context"
    )
    # Valid "other" thread with stage=None checks stage, owner, evidence, root_pc, and entry=None
    other_in_top = sub_low + 0xC0
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=other_in_top,
        fix=fix_cm3,
        fpu=False,
        pc=0x6020,
        lr=0x6010,
    )
    seed_other_pending = build_stage_seed(
        prof_cm3,
        fix_cm3.selection,
        flag_value=1,
        from_ptr=old_tcb + sp_offset,
        to_ptr=new_tcb + sp_offset,
        sp_offset=sp_offset,
        thread_addr=other_tcb,
        thread_sp=other_in_top,
        thread_entry=0x6001,
        current_addr=new_tcb,
        low=sub_low,
        high=sub_high,
        endian="little",
        stkalign=True,
        read=sub_read,
        live_pc=0x4020,
        live_sp=0x20001800,
        live_psp=other_in_top + 32,
        live_exc=0,
        live_regs=regs,
    )
    assert isinstance(seed_other_pending, SchedulerSeed)
    assert seed_other_pending.owner == "other"
    assert seed_other_pending.stage == "pending-before-pendsv"
    assert seed_other_pending.evidence == "interrupt active prior to PendSV entry"
    assert seed_other_pending.seed.root_pc == 0x6000
    seed_other_no_entry = build_stage_seed(
        prof_cm3,
        fix_cm3.selection,
        flag_value=1,
        from_ptr=old_tcb + sp_offset,
        to_ptr=new_tcb + sp_offset,
        sp_offset=sp_offset,
        thread_addr=other_tcb,
        thread_sp=other_in_top,
        thread_entry=None,
        current_addr=new_tcb,
        low=sub_low,
        high=sub_high,
        endian="little",
        stkalign=True,
        read=sub_read,
        live_pc=prof_cm3.pendsv_entry,
        live_sp=0x20001800,
        live_psp=other_in_top + 32,
        live_exc=14,
        live_regs=regs,
    )
    assert (
        isinstance(seed_other_no_entry, SchedulerSeed)
        and seed_other_no_entry.seed.root_pc is None
    )
    assert (
        seed_other_no_entry.stage == "pendsv-entry"
        and seed_other_no_entry.owner == "other"
    )

    # armv7e-m FPU spanning past sub_high + flag at sub_high - 2 unreadable under high bound + save_written high=None
    assert (
        build_stage_seed(
            prof_cm4f,
            fix_cm4f.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=sub_high,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm4f.pendsv_save_written,
            live_sp=0x20001800,
            live_psp=sub_high + 36,
            live_exc=14,
            live_regs={**oob_regs_low, 0: old_tcb + sp_offset, 1: sub_high, 4: 0},
        )
        == "saved-context-unreadable"
    )
    # armv7e-m FPU at pendsv_exception_return with basic context (flag=0, fpu=False) checks LR == 0xFFFFFFFD
    seed_4f_ret_basic = build_stage_seed(
        prof_cm4f,
        fix_cm4f.selection,
        flag_value=0,
        from_ptr=old_tcb + sp_offset,
        to_ptr=new_tcb + sp_offset,
        sp_offset=sp_offset,
        thread_addr=new_tcb,
        thread_sp=top4,
        thread_entry=0x4000,
        current_addr=new_tcb,
        low=low,
        high=high,
        endian="little",
        stkalign=True,
        read=read_4f_basic,
        live_pc=prof_cm4f.pendsv_exception_return,
        live_sp=0x20001800,
        live_psp=hw4_basic,
        live_exc=14,
        live_regs={**regs4_basic, 3: 0, 14: 0xFFFFFFFD},
    )
    assert (
        isinstance(seed_4f_ret_basic, SchedulerSeed)
        and seed_4f_ret_basic.seed.pc == 0x4020
    )

    # armv8m _select_effective_context & _save_written_core_matches: header >= sub_high, bad header[0]=1, bad header[1]=0x1234,
    # saved_psplim = top + 16 (> top - sp_offset, <= top + sp_offset), saved_ctrl = 0x0E on armv8m-fpu basic frame
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=sub_high - 8,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm33.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=sub_high - 8 + 48,
            live_exc=14,
            live_regs=regs33_in,
        )
        == "saved-context-unreadable"
    )
    _write_u32(
        wide_mem, wide_base, cm33_in_top + 4, 0x1234
    )  # invalid exc_return, valid header[0]==0
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=cm33_in_top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm33.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=cm33_in_top + 48,
            live_exc=14,
            live_regs=regs33_in,
        )
        == "unsupported-extension-context"
    )
    _write_u32(wide_mem, wide_base, cm33_in_top + 4, 0xFFFFFFFD)
    _write_u32(wide_mem, wide_base, cm33_in_top, 1)  # invalid header[0]!=0
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=cm33_in_top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm33.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=cm33_in_top + 48,
            live_exc=14,
            live_regs=regs33_in,
        )
        == "unsupported-extension-context"
    )
    _write_u32(wide_mem, wide_base, cm33_in_top, 0)
    # psplim = cm33_in_top + 16 (> top - sp_offset, <= top + sp_offset) succeeds at pendsv_save_written
    _write_u32(wide_mem, wide_base, cm33_in_top + 8, cm33_in_top + 16)
    seed_cm33_psplim_hi = build_stage_seed(
        prof_cm33,
        fix_cm33.selection,
        flag_value=0,
        from_ptr=old_tcb + sp_offset,
        to_ptr=new_tcb + sp_offset,
        sp_offset=sp_offset,
        thread_addr=old_tcb,
        thread_sp=cm33_in_top,
        thread_entry=0x4000,
        current_addr=new_tcb,
        low=sub_low,
        high=sub_high,
        endian="little",
        stkalign=True,
        read=sub_read,
        live_pc=_present(prof_cm33.pendsv_save_written),
        live_sp=0x20001800,
        live_psp=cm33_in_top + 48,
        live_exc=14,
        live_regs={
            **regs33_in,
            0: old_tcb + sp_offset,
            1: cm33_in_top,
            2: 0,
            3: 0xFFFFFFFD,
            4: cm33_in_top + 16,
            5: 2,
        },
    )
    assert (
        isinstance(seed_cm33_psplim_hi, SchedulerSeed)
        and seed_cm33_psplim_hi.seed.pc == 0x4020
    )
    # armv8m-fpu basic frame with saved_ctrl=0x0E and r5=0x0E must fail _save_written_core_matches
    _write_u32(wide_mem, wide_base, cm33_in_top + 12, 0x0E)
    assert (
        build_stage_seed(
            prof_cm33_fpu,
            fix_cm33_fpu.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=cm33_in_top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=_memory_reader(wide_mem, wide_base, tz_addr=fix_cm33_fpu.tz, tz=0),
            live_pc=_present(prof_cm33_fpu.pendsv_save_written),
            live_sp=0x20001800,
            live_psp=cm33_in_top + 48,
            live_exc=14,
            live_regs={
                **regs33_in,
                0: old_tcb + sp_offset,
                1: cm33_in_top,
                2: 0,
                3: 0xFFFFFFFD,
                4: cm33_in_top + 16,
                5: 0x0E,
            },
        )
        == "scheduler-save-window-inconsistent"
    )

    # _decode_hw_frame stkalign=True valid (+36, not +37) + all _HW_FRAME_SLOTS regs + entry=None + new_tcb stkalign=False
    stk_hw = high - 36
    _build_saved_frame(
        mem, stack_base, top=stk_hw - 32, fix=fix_cm3, fpu=False, pc=0x4020, lr=0x4010
    )
    _write_u32(mem, stack_base, stk_hw + 28, 0x01000200)
    seed_stk_ok = call_cm3(
        pc=prof_cm3.pendsv_entry, flag=1, psp=stk_hw, stkalign=True, entry=None
    )
    assert isinstance(seed_stk_ok, SchedulerSeed)
    assert seed_stk_ok.seed.sp == high and seed_stk_ok.seed.regs[13] == high
    assert seed_stk_ok.seed.root_pc is None
    assert seed_stk_ok.seed.regs[0] == 0xA0 and seed_stk_ok.seed.regs[14] == 0x4011

    # new_tcb with stkalign=False, exact_hw == high - 32, STKALIGN bit set -> succeeds only when build_stage_seed forwards stkalign=False
    _build_saved_frame(
        mem, stack_base, top=exact_hw - 32, fix=fix_cm3, fpu=False, pc=0x4020, lr=0x4010
    )
    _write_u32(mem, stack_base, exact_hw + 28, 0x01000200)
    nostk_seed = call_cm3(
        pc=prof_cm3.pendsv_entry, flag=1, psp=exact_hw, stkalign=False, entry=None
    )
    assert isinstance(nostk_seed, SchedulerSeed) and nostk_seed.seed.regs[0] == 0xA0
    seed_new_stkfalse = call_cm3(
        tcb=new_tcb,
        t_sp=exact_hw - 32,
        flag=0,
        pc=prof_cm3.pendsv_exception_return,
        psp=exact_hw,
        stkalign=False,
        entry=0x4001,
        live_regs={**regs, 14: 0xFFFFFFFD},
    )
    assert isinstance(seed_new_stkfalse, SchedulerSeed)
    assert (
        seed_new_stkfalse.seed.sp == high and seed_new_stkfalse.seed.root_pc == 0x4000
    )
    assert (
        seed_new_stkfalse.stage == "pendsv-exception-return"
        and seed_new_stkfalse.owner == "new"
    )
    assert "exception-return instruction" in seed_new_stkfalse.evidence

    # 4d. Final mutant killers for ARM build_stage_seed / _resolve_* / _select_effective_context / _save_written_core_matches
    # other thread high-bound enforcement (kills build_stage_seed__mutmut_72 & _decode_saved_thread high=None)
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=sub_high - 16,
        fix=fix_cm3,
        fpu=False,
        pc=0x6020,
        lr=0x6010,
    )
    assert (
        call_cm3(
            tcb=other_tcb,
            t_sp=sub_high - 16,
            low=sub_low,
            high=sub_high,
            reader=sub_read,
        )
        == "no-saved-context"
    )
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=sub_high - 56,
        fix=fix_cm3,
        fpu=False,
        pc=0x6020,
        lr=0x6010,
    )
    assert (
        call_cm3(
            tcb=other_tcb,
            t_sp=sub_high - 56,
            low=sub_low,
            high=sub_high,
            reader=sub_read,
        )
        == "no-saved-context"
    )

    # new_tcb with stkalign=True at pendsv_exception_return (kills build_stage_seed__mutmut_143 & _resolve_new_thread__mutmut_191)
    _build_saved_frame(
        mem, stack_base, top=stk_hw - 32, fix=fix_cm3, fpu=False, pc=0x4020, lr=0x4010
    )
    _write_u32(mem, stack_base, stk_hw + 28, 0x01000200)
    seed_new_stktrue = call_cm3(
        tcb=new_tcb,
        t_sp=stk_hw - 32,
        flag=0,
        pc=prof_cm3.pendsv_exception_return,
        psp=stk_hw,
        stkalign=True,
        entry=0x4001,
        live_regs={**regs, 14: 0xFFFFFFFD},
    )
    assert (
        isinstance(seed_new_stktrue, SchedulerSeed) and seed_new_stktrue.seed.sp == high
    )

    # _resolve_old_thread live_exc == 0 (all fields + frame_in_bounds(..., 0) at sp=high) and live_exc == 11 (all fields + sp=high)
    live_full_regs = {
        **regs,
        0: 0x10,
        1: 0x11,
        2: 0x12,
        3: 0x13,
        12: 0x1C,
        13: hw,
        14: 0x4011,
    }
    seed_exc0 = call_cm3(
        pc=0x4023, flag=1, exc=0, sp=hw, psp=hw, entry=0x4003, live_regs=live_full_regs
    )
    assert isinstance(seed_exc0, SchedulerSeed)
    assert (
        seed_exc0.seed.pc == 0x4022
        and seed_exc0.seed.sp == hw
        and seed_exc0.seed.regs == live_full_regs
    )
    assert seed_exc0.seed.source == "current" and seed_exc0.seed.root_pc == 0x4002
    assert seed_exc0.evidence == "interrupt active prior to PendSV entry"
    seed_exc0_none = call_cm3(
        pc=0x4023,
        flag=1,
        exc=0,
        sp=high,
        psp=high,
        entry=None,
        live_regs=live_full_regs,
    )
    assert (
        isinstance(seed_exc0_none, SchedulerSeed)
        and seed_exc0_none.seed.sp == high
        and seed_exc0_none.seed.root_pc is None
    )
    seed_exc11 = call_cm3(
        pc=0x4023,
        flag=1,
        exc=11,
        sp=0x20001800,
        psp=high,
        entry=0x4003,
        live_regs=live_full_regs,
    )
    assert (
        isinstance(seed_exc11, SchedulerSeed)
        and seed_exc11.seed.sp == 0x20001800
        and seed_exc11.seed.source == "current"
    )
    assert (
        seed_exc11.seed.root_pc == 0x4002
        and seed_exc11.evidence == "interrupt active prior to PendSV entry"
    )
    exc11_no_entry = call_cm3(
        pc=0x4023,
        flag=1,
        exc=11,
        sp=0x20001800,
        psp=high,
        entry=None,
        live_regs=live_full_regs,
    )
    assert isinstance(exc11_no_entry, SchedulerSeed)
    assert exc11_no_entry.seed.root_pc is None

    # _resolve_old_thread at pendsv_save_pending, pendsv_save_written bounds, pendsv_saved_sp, pendsv_restored_pending_psp, pendsv_switch_to fields
    _build_saved_frame(
        mem, stack_base, top=top, fix=fix_cm3, fpu=False, pc=0x4020, lr=0x4010
    )
    assert prof_cm3.pendsv_save_pending is not None
    seed_old_sp = call_cm3(pc=prof_cm3.pendsv_save_pending, flag=0, psp=hw)
    assert (
        isinstance(seed_old_sp, SchedulerSeed)
        and seed_old_sp.stage == "pendsv-save-pending"
        and seed_old_sp.owner == "old"
    )
    assert seed_old_sp.seed.source == "current"
    seed_new_sp = call_cm3(
        tcb=new_tcb, pc=prof_cm3.pendsv_save_pending, flag=0, psp=hw, entry=None
    )
    assert (
        isinstance(seed_new_sp, SchedulerSeed)
        and seed_new_sp.stage == "pendsv-save-pending"
        and seed_new_sp.owner == "new"
    )
    assert (
        seed_new_sp.evidence == "PendSV read PSP before saving outgoing task registers"
    )
    assert (
        prof_cm4f.pendsv_save_written is not None
        and prof_cm3.pendsv_saved_sp is not None
        and prof_cm3.pendsv_restored_pending_psp is not None
    )
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=sub_high - 16,
        fix=fix_cm4f,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    assert (
        build_stage_seed(
            prof_cm4f,
            fix_cm4f.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=sub_high - 16,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm4f.pendsv_save_written,
            live_sp=0x20001800,
            live_psp=sub_high - 16 + 36,
            live_exc=14,
            live_regs={**regs, 0: old_tcb + sp_offset, 1: sub_high - 16, 4: 0},
        )
        == "scheduler-save-window-inconsistent"
    )
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=sub_high - 36,
        fix=fix_cm4f,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    assert (
        build_stage_seed(
            prof_cm4f,
            fix_cm4f.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=sub_high - 36,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm4f.pendsv_save_written,
            live_sp=0x20001800,
            live_psp=sub_high,
            live_exc=14,
            live_regs={**regs, 0: old_tcb + sp_offset, 1: sub_high - 36, 4: 0},
        )
        == "no-saved-context"
    )
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=sub_high - 16,
        fix=fix_cm4f,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    assert (
        build_stage_seed(
            prof_cm4f,
            fix_cm4f.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=sub_high - 16,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm4f.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=sub_high - 16 + 36,
            live_exc=14,
            live_regs=regs,
        )
        == "no-saved-context"
    )
    assert (
        build_stage_seed(
            prof_cm4f,
            fix_cm4f.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=new_tcb,
            thread_sp=sub_high - 16,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=prof_cm4f.pendsv_save_written,
            live_sp=0x20001800,
            live_psp=sub_high - 16 + 36,
            live_exc=14,
            live_regs=regs,
        )
        == "no-saved-context"
    )
    assert (
        call_cm3(pc=prof_cm3.pendsv_saved_sp, flag=0, psp=hw + 4)
        == "scheduler-saved-sp-inconsistent"
    )
    assert (
        call_cm3(pc=prof_cm3.pendsv_restored_pending_psp, flag=0, psp=hw + 4)
        == "scheduler-saved-sp-inconsistent"
    )
    seed_old_sw = call_cm3(pc=prof_cm3.pendsv_switch_to, flag=0, psp=hw, entry=0x4001)
    assert (
        isinstance(seed_old_sw, SchedulerSeed)
        and seed_old_sw.stage == "pendsv-switch-to"
        and seed_old_sw.owner == "old"
    )
    assert (
        seed_old_sw.seed.root_pc == 0x4000
        and seed_old_sw.evidence
        == "PendSV outgoing state settled; preparing to load incoming task"
    )
    seed_new_sw_written = call_cm3(
        tcb=new_tcb, pc=_present(prof_cm3.pendsv_save_written), flag=0, psp=hw
    )
    assert (
        isinstance(seed_new_sw_written, SchedulerSeed)
        and seed_new_sw_written.stage == "pendsv-save-written"
    )
    seed_new_sw_to = call_cm3(tcb=new_tcb, pc=prof_cm3.pendsv_switch_to, flag=0, psp=hw)
    assert (
        isinstance(seed_new_sw_to, SchedulerSeed)
        and seed_new_sw_to.stage == "pendsv-switch-to"
    )
    assert seed_new_sw_to.seed.source == "saved"
    assert (
        call_cm3(
            tcb=new_tcb,
            t_sp=sub_low - 4,
            low=sub_low,
            high=sub_high,
            reader=sub_read,
            pc=prof_cm3.pendsv_save_pending,
            flag=0,
            psp=sub_low + 28,
        )
        == "saved-context-unreadable"
    )
    assert (
        call_cm3(
            tcb=new_tcb,
            t_sp=sub_high - 16,
            low=sub_low,
            high=sub_high,
            reader=sub_read,
            pc=prof_cm3.pendsv_exception_return,
            flag=0,
            psp=sub_high - 16 + 32,
        )
        == "scheduler-restore-window-inconsistent"
    )
    # new_tcb ARMv7-M FPU at pendsv_exception_return with FPU extended frame verifies seed.sp == hw4_ext + 104 (kills fpu_extended=None)
    assert prof_cm4f.pendsv_exception_return is not None
    seed_new_4f_ext = build_stage_seed(
        prof_cm4f,
        fix_cm4f.selection,
        flag_value=0,
        from_ptr=old_tcb + sp_offset,
        to_ptr=new_tcb + sp_offset,
        sp_offset=sp_offset,
        thread_addr=new_tcb,
        thread_sp=top4e,
        thread_entry=0x4000,
        current_addr=new_tcb,
        low=low,
        high=high,
        endian="little",
        stkalign=True,
        read=_memory_reader(mem_4f_ext, stack_base),
        live_pc=prof_cm4f.pendsv_exception_return,
        live_sp=0x20001800,
        live_psp=hw4_ext,
        live_exc=14,
        live_regs={**regs4_ext, 3: 1, 14: 0xFFFFFFED},
    )
    assert (
        isinstance(seed_new_4f_ext, SchedulerSeed)
        and seed_new_4f_ext.seed.sp == hw4_ext + 104
    )

    # _select_effective_context: armv8m-fpu bad exc_return=0x1234 (kills or True), bad psplim=sub_low-8 (kills and None),
    # new_tcb expected_sp=thread_sp + sp_offset, and sub_high - 12 bounds on new_tcb
    cm33_fpu_top = sub_low + 0x40
    _hw33_fpu_ok, regs33_fpu_ok = _build_saved_frame(
        wide_mem,
        wide_base,
        top=cm33_fpu_top,
        fix=fix_cm33_fpu,
        fpu=True,
        pc=0x4020,
        lr=0x4010,
    )
    _write_u32(wide_mem, wide_base, cm33_fpu_top + 4, 0x1234)
    assert (
        build_stage_seed(
            prof_cm33_fpu,
            fix_cm33_fpu.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=cm33_fpu_top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=_memory_reader(wide_mem, wide_base, tz_addr=fix_cm33_fpu.tz, tz=0),
            live_pc=prof_cm33_fpu.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=cm33_fpu_top + 112,
            live_exc=14,
            live_regs=regs33_fpu_ok,
        )
        == "unsupported-extension-context"
    )
    _write_u32(wide_mem, wide_base, cm33_fpu_top + 4, 0xFFFFFFFD)
    _write_u32(wide_mem, wide_base, cm33_fpu_top + 8, sub_low - 8)
    assert (
        build_stage_seed(
            prof_cm33_fpu,
            fix_cm33_fpu.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=cm33_fpu_top,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=_memory_reader(wide_mem, wide_base, tz_addr=fix_cm33_fpu.tz, tz=0),
            live_pc=prof_cm33_fpu.pendsv_switch_to,
            live_sp=0x20001800,
            live_psp=cm33_fpu_top + 48,
            live_exc=14,
            live_regs=regs33_fpu_ok,
        )
        == "unsupported-extension-context"
    )
    # Valid cm33 new_tcb with saved_psplim = cm33_fpu_top + 16 (> top - sp_offset, <= top + sp_offset) succeeds (kills thread_sp - sp_offset)
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=cm33_fpu_top,
        fix=fix_cm33,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    _write_u32(wide_mem, wide_base, cm33_fpu_top + 8, cm33_fpu_top + 16)
    seed_cm33_new_ok = build_stage_seed(
        prof_cm33,
        fix_cm33.selection,
        flag_value=0,
        from_ptr=old_tcb + sp_offset,
        to_ptr=new_tcb + sp_offset,
        sp_offset=sp_offset,
        thread_addr=new_tcb,
        thread_sp=cm33_fpu_top,
        thread_entry=0x4000,
        current_addr=new_tcb,
        low=sub_low,
        high=sub_high,
        endian="little",
        stkalign=True,
        read=sub_read,
        live_pc=prof_cm33.pendsv_exception_return,
        live_sp=0x20001800,
        live_psp=cm33_fpu_top + 48,
        live_exc=14,
        live_regs={**regs33_in, 3: 0xFFFFFFFD, 14: 0xFFFFFFFD},
        live_psplim=cm33_fpu_top + 16,
        live_control=2,
    )
    assert (
        isinstance(seed_cm33_new_ok, SchedulerSeed)
        and seed_cm33_new_ok.seed.pc == 0x4020
    )

    # A cm3 saved frame whose 64-byte context crosses sub_high fails closed on the
    # PC slot (offset 56) read; a leaked `high` bound instead yields a full seed.
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=sub_high - 16,
        fix=fix_cm3,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    assert (
        call_cm3(
            tcb=old_tcb,
            t_sp=sub_high - 16,
            low=sub_low,
            high=sub_high,
            reader=sub_read,
            flag=0,
            pc=prof_cm3.pendsv_switch_to,
            psp=sub_high - 16 + 32,
        )
        == "no-saved-context"
    )
    # On prof_cm33 at pendsv_save_written with header inside [sub_low, sub_high] and r4..r11 past sub_high
    _build_saved_frame(
        wide_mem,
        wide_base,
        top=sub_high - 24,
        fix=fix_cm33,
        fpu=False,
        pc=0x4020,
        lr=0x4010,
    )
    assert (
        build_stage_seed(
            prof_cm33,
            fix_cm33.selection,
            flag_value=0,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=old_tcb,
            thread_sp=sub_high - 24,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=sub_read,
            live_pc=_present(prof_cm33.pendsv_save_written),
            live_sp=0x20001800,
            live_psp=sub_high - 24 + 48,
            live_exc=14,
            live_regs={
                **regs33_in,
                0: old_tcb + sp_offset,
                1: sub_high - 24,
                2: 0,
                3: 0xFFFFFFFD,
                4: 0,
                5: 2,
            },
        )
        == "scheduler-save-window-inconsistent"
    )


def test_build_stage_seed_arm_context_selection_guards_and_bounds():
    """Pin Arm context-selection guards, window bounds, and seed provenance."""
    stack_base = 0x20000000
    sp_offset = 16
    old_tcb, new_tcb = 0x20000100, 0x20000200
    sub_low, sub_high = stack_base + 0x100, stack_base + 0x300
    fix_cm3, fix_cm4f, fix_cm33 = _FIXTURES[1], _FIXTURES[2], _FIXTURES[3]
    prof_cm3 = build_profile(_elf_for(fix_cm3))
    prof_cm4f = build_profile(_elf_for(fix_cm4f))
    prof_cm33 = build_profile(_elf_for(fix_cm33))
    assert prof_cm3 is not None and prof_cm4f is not None and prof_cm33 is not None

    wide_mem = bytearray(0x600)
    read_integer = _memory_reader(wide_mem, stack_base)
    read_cm33 = _memory_reader(wide_mem, stack_base, tz_addr=fix_cm33.tz, tz=0)

    def seed(prof, sel, *, thread, thread_sp, psp, pc, flag, live_regs, reader):
        return build_stage_seed(
            prof,
            sel,
            flag_value=flag,
            from_ptr=old_tcb + sp_offset,
            to_ptr=new_tcb + sp_offset,
            sp_offset=sp_offset,
            thread_addr=thread,
            thread_sp=thread_sp,
            thread_entry=0x4000,
            current_addr=new_tcb,
            low=sub_low,
            high=sub_high,
            endian="little",
            stkalign=True,
            read=reader,
            live_pc=pc,
            live_sp=0x20001800,
            live_psp=psp,
            live_exc=14,
            live_regs=live_regs,
        )

    def header(top, words):
        for index, value in enumerate(words):
            _write_u32(wide_mem, stack_base, top + index * 4, value)

    # The Armv8-M reserved header word rejects the frame on its own: PSPLIM 0 and
    # CONTROL 2 are individually valid, and the mismatched PSP proves selection ran.
    top = sub_low + 0x40
    header(top, (1, 0xFFFFFFFD, 0, 2))
    assert (
        seed(
            prof_cm33,
            fix_cm33.selection,
            thread=old_tcb,
            thread_sp=top,
            psp=0,
            pc=prof_cm33.pendsv_switch_to,
            flag=0,
            live_regs={},
            reader=read_cm33,
        )
        == "unsupported-extension-context"
    )
    # An invalid PSPLIM rejects even with an even CONTROL word.
    header(top, (0, 0xFFFFFFFD, 3, 2))
    assert (
        seed(
            prof_cm33,
            fix_cm33.selection,
            thread=old_tcb,
            thread_sp=top,
            psp=0,
            pc=prof_cm33.pendsv_switch_to,
            flag=0,
            live_regs={},
            reader=read_cm33,
        )
        == "unsupported-extension-context"
    )
    # Only the four header words are read: a frame whose fifth word falls outside
    # the task window still selects its context and fails later on the PC slot.
    edge_top = sub_high - 16
    header(edge_top, (0, 0xFFFFFFFD, 0, 2))
    assert (
        seed(
            prof_cm33,
            fix_cm33.selection,
            thread=old_tcb,
            thread_sp=edge_top,
            psp=edge_top + 48,
            pc=prof_cm33.pendsv_switch_to,
            flag=0,
            live_regs={},
            reader=read_cm33,
        )
        == "no-saved-context"
    )
    # An Armv7E-M extension flag outside the task window fails closed unread.
    assert (
        seed(
            prof_cm4f,
            fix_cm4f.selection,
            thread=old_tcb,
            thread_sp=sub_low - 4,
            psp=0,
            pc=prof_cm4f.pendsv_switch_to,
            flag=0,
            live_regs={},
            reader=read_integer,
        )
        == "saved-context-unreadable"
    )

    # A new thread pending before PendSV keeps the stage-less default evidence.
    _build_saved_frame(
        wide_mem, stack_base, top=top, fix=fix_cm3, fpu=False, pc=0x4020, lr=0x4010
    )
    pending_new = seed(
        prof_cm3,
        fix_cm3.selection,
        thread=new_tcb,
        thread_sp=top,
        psp=top + 32,
        pc=0x4020,
        flag=1,
        live_regs={
            **{register: 0x11110000 + register for register in range(4, 12)},
            14: 0xFFFFFFFD,
        },
        reader=read_integer,
    )
    assert isinstance(pending_new, SchedulerSeed) and pending_new.owner == "new"
    assert pending_new.stage == "pending-before-pendsv"
    assert pending_new.evidence == "interrupt active prior to PendSV entry"
